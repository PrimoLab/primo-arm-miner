/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 PrimoLab (primolab.dev)
 * Part of Primo ARM Miner. Additional terms under section 7 of the GNU GPL
 * version 3 apply to this file: see the NOTICE file.
 */
/*
 * Dev fee scheduling for Primo ARM Miner.
 *
 * See include/dev_fee.h for the model. All state lives here and is only
 * mutated from the single stratum service thread; reads from the message
 * loop happen on the same thread, so no locking is needed.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "dev_fee.h"
#include "stratum_internal.h"  /* stratum_set_url — keep sctx->url in step
                                * with the retargeted dev slot */

/* Dev fee targets per algorithm, in failover order: the PrimoLab proxy
 * first (fee.primolab.dev — wallet/pool routing is SERVER config, the
 * binary carries no wallet for it; login = a non-identifying
 * <version>-<platform> tag, disclosed in README/SECURITY.md), then the
 * direct pool+wallet the fee used before the proxy existed. A slice tries
 * them in order and is skipped when all fail — the proxy can only ever add
 * a fallback attempt, never cost the user time. An empty URL in [0]
 * disables the fee for that algorithm; percent is read from [0]. The
 * wallets/accounts below are the developer's; if you fork this miner,
 * change them or set the URLs empty.
 *
 * Scrypt mines to a litecoinpool.org account worker (account login, not
 * wallet) — LTC payout address is configured pool-side. */
/* Verus carries 2% (this miner is ~10%+ faster than the ccminer ARM builds,
 * and field testers called 1-2% reasonable for a release); the other
 * algorithms stay at 1%. */
static const struct dev_fee_target k_dev_fee_targets[ALGO_COUNT][DEVFEE_MAX_TARGETS] = {
    /* ALGO_VERUS   */ {
        { "stratum+tcp://fee.primolab.dev:9101", "", "x", 2.0 },
        { "stratum+tcp://pool.verus.io:9998",
          "RDArJkrPSKPhX8zwUJHLu2SJWrL4GwCgKz.devfee", "x", 2.0 },
    },
    /* ALGO_SHA256D */ {
        { "stratum+tcp://fee.primolab.dev:9102", "", "x", 1.0 },
        { "stratum+tcp://public-pool.io:3333",
          "15nR6PuUkjTyjv9dnkYd2GbjbgiMxs4dLi.devfee", "x", 1.0 },
    },
    /* ALGO_SCRYPT  */ {
        /* The proxy is WHY the scrypt fee works at all: litecoinpool's
         * diff-256 floor means ~11 min/share at phone rates vs the 60 s
         * slice, but the proxy's persistent aggregated upstream session
         * lands shares continuously. */
        { "stratum+tcp://fee.primolab.dev:9103", "", "x", 1.0 },
        { "stratum+tcp://us.litecoinpool.org:3333",
          /* ",d=16" asks for a CPU-scale share difficulty —
           * litecoinpool's adaptive vardiff starts at ASIC
           * levels and can't converge within a 60s slice. */
          "PrimoDev.1", "x,d=16", 1.0 },
    },
    /* ALGO_RANDOMX */ {
        { "stratum+tcp://fee.primolab.dev:9104", "", "devfee", 1.0 },
        { "stratum+tcp://gulf.moneroocean.stream:10001",
          /* MoneroOcean port 10001 starts at share diff 10000
           * (~14 s/share at phone rates) so a 60 s slice lands
           * shares — supportxmr was tried first and clamped the
           * dev login to diff 75000 (+5000 suffix ignored),
           * which starves a 60 s slice; same failure class as
           * litecoinpool's diff floor above. "+5000" kept in
           * the login: harmless where unsupported, honored
           * where it is. Pass = worker label (XMR dialect).
           * 1% (xmrig donate norm). */
          "42oukEEbeW8ippUDnUrexGS53QZ5gi28ELofq8KPgEoya1yghHACvNwbr9fJHGQWJUPz16cyJeFXcEexLuy7pBcdBzrzxvZ+5000",
          "devfee", 1.0 },
    },
};

/* The slice is always 60s; the per-algo percent sets the cycle length
 * (1% = one slice per 100 min, 2% = one per 50). In test-hook builds only,
 * PRIMO_DEVFEE_TEST=1 runs a 20 s slice per 120 s cycle (16.7%: a different
 * duty ratio, for functional tests of the pool switch); release builds
 * ignore it, so no environment variable changes a release's fee. */
static const int k_slice_seconds_default = 60;

/* Every slice deadline lives on CLOCK_MONOTONIC, never the wall clock: a
 * backward NTP/RTC step during a slice would otherwise stretch it (and the
 * setup clamp below with it). */
static time_t devfee_now(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec;
}

struct devfee_state {
    bool enabled;
    bool in_slice;
    int dev_pool_index;
    int user_pool_index;     /* return target while a slice runs */
    time_t next_transition;  /* CLOCK_MONOTONIC s: slice start when !in_slice, slice end when in_slice */
    int slice_seconds;
    int cycle_seconds;
    double percent;          /* active algo's duty cycle, for logging */
    int cur_target;          /* index into the algo's target list (0 = proxy) */
    int num_targets;         /* valid entries for the active algo */
};

static struct devfee_state g_devfee = { false, false, -1, -1, 0, 0, 0, 0.0, 0, 0 };

#ifdef PRIMO_TEST_HOOKS
/* Test-hook builds ONLY (`make test` links a separate binary with
 * -DPRIMO_TEST_HOOKS; release builds never compile this): the dev slot can be
 * pointed at a local mock pool and the slice timing pinned, so the harness can
 * drive a real slice offline. Release binaries keep the rule that no
 * environment variable can change a dev-fee target.
 *   PRIMO_TEST_DEVFEE_URL=<url>            the only dev target (no fallback)
 *   PRIMO_TEST_DEVFEE_URL2=<url>           with it: a second target, the
 *                                          fallback after the first fails
 *   PRIMO_TEST_DEVFEE_SLICE=<first>,<len>  first slice <first> s after start,
 *                                          <len> s long, one per hour after */
static const char *devfee_test_url_n(int t)
{
    const char *url = getenv(t == 0 ? "PRIMO_TEST_DEVFEE_URL" : "PRIMO_TEST_DEVFEE_URL2");
    return url && url[0] ? url : NULL;
}

static const char *devfee_test_url(void)
{
    return devfee_test_url_n(0);
}

static int g_devfee_test_first = -1;
#endif

/* True when the list entry is usable. user == "" is the client-tag sentinel
 * (valid); only a missing/empty URL disables an entry. */
static bool devfee_target_valid(const struct dev_fee_target *target)
{
    return target->url && target->url[0] && target->user &&
           target->percent > 0.0;
}

static int devfee_count_targets(algo_t algo)
{
    int n = 0;
    while (n < DEVFEE_MAX_TARGETS &&
           devfee_target_valid(&k_dev_fee_targets[algo][n]))
        n++;
    return n;
}

const struct dev_fee_target *dev_fee_target_for_algo(algo_t algo)
{
    if (algo < 0 || algo >= ALGO_COUNT)
        return NULL;

    const struct dev_fee_target *target = &k_dev_fee_targets[algo][0];
    if (!devfee_target_valid(target))
        return NULL;

    return target;
}

/* The proxy login: a non-identifying <version>-<platform> tag (e.g.
 * "1.0.8-cli"). The proxy substitutes the real wallet server-side; the tag
 * doubles as version-distribution telemetry, disclosed in SECURITY.md.
 * Platform comes from PRIMO_PLATFORM (MinerService sets "apk"); anything
 * else is a CLI run. */
static void devfee_client_tag(char *buf, size_t len)
{
    const char *platform = getenv("PRIMO_PLATFORM");
    if (!platform || strcmp(platform, "apk") != 0)
        platform = "cli";
    snprintf(buf, len, "%s-%s", PACKAGE_VERSION, platform);
}

/* Write target t's url/user/pass into the hidden dev pool slot. Only called
 * from the service thread while the slot is disconnected (install time, a
 * slice start, or an in-slice failover), so rewriting in place is safe —
 * the next stratum_open_pool_connection reads the fields fresh. */
static void devfee_set_pool_target(int t)
{
    const struct dev_fee_target *target = &k_dev_fee_targets[opt_algo][t];
    struct pool_infos *pool = &pools[g_devfee.dev_pool_index];
    char tag[64];

    devfee_client_tag(tag, sizeof(tag));
    /* Under stratum_work_lock: the API copies these strings under it. */
    pthread_mutex_lock(&stratum_work_lock);
    snprintf(pool->url, sizeof(pool->url), "%s", target->url);
#ifdef PRIMO_TEST_HOOKS
    if (devfee_test_url() && devfee_test_url_n(t))
        snprintf(pool->url, sizeof(pool->url), "%s", devfee_test_url_n(t));
#endif
    if (target->user[0])
        snprintf(pool->user, sizeof(pool->user), "%s", target->user);
    else
        snprintf(pool->user, sizeof(pool->user), "%s", tag);
    snprintf(pool->pass, sizeof(pool->pass), "%s",
             target->pass && target->pass[0] ? target->pass : "x");
    pthread_mutex_unlock(&stratum_work_lock);
    /* stratum_open_pool_connection caches sctx->url and only reads pool->url
     * when it is empty, so a retarget of pool->url alone would reconnect to
     * the stale target. Force sctx->url to track pool->url here (safe: same
     * service thread, slot disconnected). */
    stratum_set_url(&pool->stratum, pool->url);
    g_devfee.cur_target = t;
}

int devfee_install_pool(void)
{
    const struct dev_fee_target *target = dev_fee_target_for_algo(opt_algo);
    int pool_index;

    g_devfee.enabled = false;
    g_devfee.dev_pool_index = -1;

    if (!target || opt_benchmark)
        return -1;

    if (num_pools >= MAX_POOLS) {
        /* Cannot happen with MAX_USER_POOLS < MAX_POOLS, but stay safe. */
        applog(LOG_WARNING, "No free pool slot for the dev fee; fee disabled");
        return -1;
    }

    pool_index = num_pools;
    memset(&pools[pool_index], 0, sizeof(pools[pool_index]));
    snprintf(pools[pool_index].name, sizeof(pools[pool_index].name), "dev fee");
    g_devfee.dev_pool_index = pool_index;
    g_devfee.num_targets = devfee_count_targets(opt_algo);
    devfee_set_pool_target(0);
    pools[pool_index].configured = true;
    /* disabled keeps the slot out of failover rotation and out of the
     * "first usable pool" startup selection; the dev fee scheduler switches
     * to it explicitly by index. */
    pools[pool_index].disabled = true;
    num_pools = pool_index + 1;

    g_devfee.percent = target->percent;
    g_devfee.slice_seconds = k_slice_seconds_default;
    g_devfee.cycle_seconds =
        (int)((double)k_slice_seconds_default * 100.0 / target->percent);

    const char *test_env = getenv("PRIMO_DEVFEE_TEST");
#ifdef PRIMO_TEST_HOOKS
    if (test_env && test_env[0] == '1') {
        /* Functional-test cadence for validating the pool-switch machinery:
         * 20 s per 120 s, deliberately NOT the release percentage (a slice
         * must be long enough to authorize and receive work). */
        g_devfee.slice_seconds = 20;
        g_devfee.cycle_seconds = 120;
        applog(LOG_WARNING, "Dev fee TEST cadence active: %ds slice per %ds cycle",
               g_devfee.slice_seconds, g_devfee.cycle_seconds);
    }
    if (devfee_test_url()) {
        g_devfee.num_targets = devfee_test_url_n(1) && g_devfee.num_targets >= 2 ? 2 : 1;
        applog(LOG_WARNING, "TEST HOOK: dev fee target is %s%s%s", devfee_test_url(),
               g_devfee.num_targets == 2 ? ", fallback " : "",
               g_devfee.num_targets == 2 ? devfee_test_url_n(1) : "");
    }
    const char *slice_env = getenv("PRIMO_TEST_DEVFEE_SLICE");
    int first = 0, len = 0;
    if (slice_env && sscanf(slice_env, "%d,%d", &first, &len) == 2 && first > 0 && len > 0 &&
        len < 3600) {   /* below the hook's 3600 s cycle */
        g_devfee_test_first = first;
        g_devfee.slice_seconds = len;
        g_devfee.cycle_seconds = 3600;
        applog(LOG_WARNING, "TEST HOOK: first dev slice at %ds, %ds long", first, len);
    }
#else
    /* A release build never changes its cadence (it used to honour this one,
     * at 16.7%); say so, so a stray variable is visible. */
    if (test_env && test_env[0])
        applog(LOG_WARNING, "PRIMO_DEVFEE_TEST is ignored by release builds");
#endif

    g_devfee.enabled = true;
    applog(LOG_INFO, "Dev fee: %.1f%% (%ds per %d min) for %s",
           g_devfee.percent, g_devfee.slice_seconds,
           g_devfee.cycle_seconds / 60, algo_names[opt_algo]);

    return pool_index;
}

void devfee_runtime_begin(void)
{
    if (!g_devfee.enabled)
        return;

    g_devfee.in_slice = false;

    /* First slice at a uniformly random point within the first cycle,
     * re-drawn every start. A deterministic first transition (the old
     * "exactly one cycle in") lets a scheduled restart just before that
     * mark skip the fee forever; with a uniform draw the only winning
     * restart cadence is more often than one slice length, where reconnect
     * and warmup overhead cost far more than the fee. Long-run duty cycle
     * is unchanged. Deliberately NOT logged: randomization only deters
     * gaming while the scheduled time is unobservable — slices announce
     * themselves when they begin, never in advance. */
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    unsigned seed = (unsigned)ts.tv_nsec ^ (unsigned)ts.tv_sec ^
                    ((unsigned)getpid() << 16) ^ (unsigned)time(NULL);
    int first_delay = g_devfee.slice_seconds;
    int span = g_devfee.cycle_seconds - g_devfee.slice_seconds;
    if (span > 0)
        first_delay += (int)(rand_r(&seed) % (unsigned)(span + 1));
#ifdef PRIMO_TEST_HOOKS
    if (g_devfee_test_first > 0)
        first_delay = g_devfee_test_first;
#endif

    g_devfee.next_transition = devfee_now() + first_delay;
}

bool devfee_is_dev_pool(int pool_index)
{
    return g_devfee.enabled && pool_index == g_devfee.dev_pool_index;
}

int devfee_seconds_until_transition(void)
{
    if (!g_devfee.enabled)
        return -1;

    time_t now = devfee_now();
    if (now >= g_devfee.next_transition)
        return 0;

    return (int)(g_devfee.next_transition - now);
}

bool devfee_transition_due(void)
{
    return devfee_seconds_until_transition() == 0;
}

int devfee_take_transition(int current_pool_index)
{
    time_t now = devfee_now();

    if (!g_devfee.in_slice) {
        g_devfee.in_slice = true;
        /* Atomic: the API thread reads it (devfee_api_pool_index). */
        __atomic_store_n(&g_devfee.user_pool_index, current_pool_index, __ATOMIC_RELEASE);
        g_devfee.next_transition = now + g_devfee.slice_seconds;
        /* Every slice starts at the head of the target list (the proxy);
         * a previous slice's in-slice failover never sticks. Unconditional,
         * NOT "only when cur_target != 0": a client.reconnect taken on
         * target 0 rewrites the slot's url (and sctx->url) in place while
         * cur_target stays 0, so a conditional reset would leave every later
         * slice dialing the redirect host with the proxy's tag login.
         * devfee_set_pool_target pushes the url into the dev sctx as well —
         * stratum_open_pool_connection caches sctx->url and only re-reads
         * pool->url when it is empty. */
        devfee_set_pool_target(0);
        applog(LOG_NOTICE, "Dev fee: mining %ds slice (%.1f%% of runtime)",
               g_devfee.slice_seconds, g_devfee.percent);
        return g_devfee.dev_pool_index;
    }

    g_devfee.in_slice = false;
    /* The cycle runs start to start: the next slice begins cycle_seconds
     * after this one BEGAN. Counting it from the slice's end made the fee
     * 60/(cycle+60), e.g. 0.990% instead of the advertised 1%. */
    g_devfee.next_transition = now + (g_devfee.cycle_seconds - g_devfee.slice_seconds);
    applog(LOG_NOTICE, "Dev fee: slice complete, returning to %s",
           pool_url_log(pools[g_devfee.user_pool_index].url).s);
    return g_devfee.user_pool_index;
}

bool devfee_advance_target(void)
{
    if (!g_devfee.enabled || !g_devfee.in_slice)
        return false;
    if (g_devfee.cur_target + 1 >= g_devfee.num_targets)
        return false;

    /* Don't bother reconnecting into the tail of the slice: a fresh
     * connect+authorize eats several seconds before any work lands. The
     * floor scales with the slice so PRIMO_DEVFEE_TEST's 20s cadence keeps
     * the same behavior shape. */
    time_t now = devfee_now();
    if (g_devfee.next_transition - now < g_devfee.slice_seconds / 4)
        return false;

    devfee_set_pool_target(g_devfee.cur_target + 1);
    return true;
}

int devfee_abort_slice(void)
{
    /* Dev pool unreachable: never cost the user mining time. Skip this
     * slice entirely and try again a full cycle from now. */
    g_devfee.in_slice = false;
    g_devfee.next_transition = devfee_now() + g_devfee.cycle_seconds;
    return g_devfee.user_pool_index;
}

bool devfee_setup_expired(int pool_index)
{
    return g_devfee.in_slice && devfee_is_dev_pool(pool_index) &&
           devfee_now() >= g_devfee.next_transition;
}

int devfee_api_pool_index(int current_pool_index)
{
    if (!devfee_is_dev_pool(current_pool_index))
        return current_pool_index;
    int user = __atomic_load_n(&g_devfee.user_pool_index, __ATOMIC_ACQUIRE);
    return user >= 0 && user < num_pools ? user : current_pool_index;
}

int devfee_clamp_setup_timeout(int pool_index, int timeout)
{
    if (!g_devfee.in_slice || !devfee_is_dev_pool(pool_index))
        return timeout;

    /* Never below 1: a 0 handed to CURLOPT_CONNECTTIMEOUT means curl's own
     * default, and to the handshake waits it means "no deadline" — the
     * exact unbounded wait this clamp exists to remove. A step is not even
     * started once the slice has ended (devfee_setup_expired: the connect
     * and every handshake request check it), so the floor only covers the
     * step that was already running at the slice end. */
    int remaining = (int)(g_devfee.next_transition - devfee_now());
    if (remaining < 1)
        remaining = 1;

    return (timeout > 0 && timeout < remaining) ? timeout : remaining;
}
