/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 PrimoLab (primolab.dev)
 * Part of Primo ARM Miner. Additional terms under section 7 of the GNU GPL
 * version 3 apply to this file: see the NOTICE file.
 */
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "dev_fee.h"
#include "miner.h"
#include "stratum_internal.h"

/* The single stratum service thread is RUNTIME-owned: created and joined by
 * the main thread only, never by the service thread itself. Join ownership
 * used to live in per-context thread_created flags that the service thread
 * transferred between pools in stratum_switch_to_pool(); that raced shutdown
 * two ways: a high-to-low pool switch during stop_all_pool_services' index
 * walk could move the flag onto a pool the walk had already inspected (no
 * join at all — algorithm teardown then ran under a live stratum thread),
 * and a fast-failing primary could switch before stratum_start_service
 * stored the initial flag, leaving TWO contexts flagged (double
 * pthread_join = UB). */
static pthread_t g_service_thread;
static bool g_service_thread_created = false;

static int stratum_find_next_pool_index(int current_pool_index)
{
    if (num_pools <= 1)
        return current_pool_index;

    for (int offset = 1; offset < num_pools; offset++) {
        int candidate = (current_pool_index + offset) % num_pools;
        if (miner_pool_is_usable(candidate))
            return candidate;
    }

    return current_pool_index;
}

static bool stratum_take_reconnect_request(struct stratum_ctx *sctx)
{
    return __atomic_exchange_n(&sctx->reconnect_requested, 0, __ATOMIC_ACQ_REL) != 0;
}

static bool stratum_switch_to_pool(struct pool_infos **pool_io, struct stratum_ctx **sctx_io,
                                   int next_pool_index, const char *reason)
{
    struct pool_infos *current_pool = *pool_io;
    struct stratum_ctx *current_sctx = *sctx_io;

    if (next_pool_index < 0 || next_pool_index >= num_pools ||
        next_pool_index == current_sctx->pooln)
        return false;

    if (strncmp(reason, "dev fee", 7) == 0) {
        /* Scheduled dev fee switch, not a failure — keep the log calm. */
        if (opt_debug)
            applog(LOG_DEBUG, "Pool switch to %s (%s)", pool_url_log(pools[next_pool_index].url).s, reason);
    } else {
        applog(LOG_WARNING, "Failing over from %s to %s (%s)",
               pool_url_log(current_pool->url).s, pool_url_log(pools[next_pool_index].url).s, reason);
    }

    stratum_thread_active_store(current_sctx, 0);

    *pool_io = &pools[next_pool_index];
    *sctx_io = &(*pool_io)->stratum;
    /* The pool we switch TO is disconnected (one service thread serves one
     * pool at a time), so a reconnect request on it is stale. A mining
     * thread's submit-recovery path can raise one on a pool just switched
     * away from: it passed the authenticated check before the disconnect,
     * then reaped a timed-out submit (seen around a dev-fee slice). Left
     * set, the next session on that pool would exit its message loop on
     * entry and reconnect at once — a wasted connect+handshake of user
     * time. A client.reconnect redirect is not lost: stratum_reconnect
     * already rewrote sctx->url, which the next connect uses. */
    stratum_take_reconnect_request(*sctx_io);
    stratum_thread_active_store(*sctx_io, 1);
    miner_set_current_pool_index(next_pool_index);

    return true;
}

static void stratum_reset_retry_cycle(const struct stratum_ctx *sctx, int *retry_count,
                                      int *retry_cycle_start_pool_index)
{
    if (retry_count)
        *retry_count = 0;
    if (retry_cycle_start_pool_index)
        *retry_cycle_start_pool_index = sctx ? sctx->pooln : miner_get_current_pool_index();
}

static bool stratum_wait_before_retry(const char *reason, int retry_count)
{
    if (opt_retries >= 0 && retry_count > opt_retries) {
        applog(LOG_ERR, "%s, retry limit reached (%d)", reason, opt_retries);
        miner_request_abort_failure();
        return false;
    }

    if (opt_retries >= 0) {
        applog(LOG_ERR, "%s, retry %d/%d in %d seconds",
               reason, retry_count, opt_retries, opt_retry_pause);
    } else {
        applog(LOG_ERR, "%s, retry in %d seconds", reason, opt_retry_pause);
    }

    for (int i = 0; i < opt_retry_pause && !miner_should_abort(); i++)
        sleep(1);

    return !miner_should_abort();
}

static bool stratum_handle_disconnected_session(struct pool_infos **pool_io, struct stratum_ctx **sctx_io,
                                                int *retry_count, int *retry_cycle_start_pool_index,
                                                const char *failover_reason,
                                                const char *retry_reason)
{
    struct stratum_ctx *sctx = *sctx_io;
    int current_pool_index = sctx->pooln;
    /* A cycle anchored to the hidden dev slot (its session was the last one
     * set up) can never wrap: failover never returns to that slot, so with
     * every user pool down the miner hopped between them with no retry pause
     * and --retries never tripped. Re-anchor on the pool that just failed. */
    if (retry_cycle_start_pool_index && devfee_is_dev_pool(*retry_cycle_start_pool_index) &&
        !devfee_is_dev_pool(current_pool_index))
        *retry_cycle_start_pool_index = current_pool_index;
    int next_pool_index = stratum_find_next_pool_index(current_pool_index);
    bool next_pool_available = next_pool_index != current_pool_index;
    bool wrapped_retry_cycle = next_pool_available &&
        retry_cycle_start_pool_index &&
        next_pool_index == *retry_cycle_start_pool_index;

    stratum_disconnect(sctx);
    if (miner_should_abort())
        return false;
    if (stratum_take_reconnect_request(sctx)) {
        stratum_reset_retry_cycle(*sctx_io, retry_count, retry_cycle_start_pool_index);
        return true;
    }
    if (next_pool_available && !wrapped_retry_cycle)
        return stratum_switch_to_pool(pool_io, sctx_io, next_pool_index, failover_reason);

    (*retry_count)++;
    if (!stratum_wait_before_retry(retry_reason, *retry_count))
        return false;

    if (next_pool_available &&
        !stratum_switch_to_pool(pool_io, sctx_io, next_pool_index, failover_reason)) {
        applog(LOG_ERR, "Failed to fail over to the next usable pool");
        /* The service loop ends here: stop the miner rather than leave its
         * threads waiting for work that can no longer come. */
        miner_request_abort_failure();
        return false;
    }

    if (retry_cycle_start_pool_index)
        *retry_cycle_start_pool_index = (*sctx_io)->pooln;
    return true;
}

static void *stratum_service_thread(void *userdata)
{
    struct pool_infos *pool = (struct pool_infos *)userdata;
    struct stratum_ctx *sctx = &pool->stratum;
    int retry_count = 0;
    int retry_cycle_start_pool_index = sctx->pooln;

    while (!miner_should_abort()) {
        if (!stratum_open_pool_connection(pool)) {
            /* The dev fee pool must never cost the user mining time: try
             * the algo's next dev target (proxy -> direct pool), else skip
             * the slice and return to the user's pool immediately — never
             * touching retry/failover bookkeeping either way. */
            if (devfee_is_dev_pool(sctx->pooln)) {
                /* A reconnect request raised on the dev slot must never
                 * outlive the dev session: the flag lives in the sctx, the
                 * slot is reused by every later slice, and no dev branch
                 * reaches stratum_take_reconnect_request — a stale 1 makes
                 * each new slice's message loop exit on entry and kills the
                 * fee for the life of the process. Nothing to honour on this
                 * path: the connect just failed, so the target is about to be
                 * re-chosen (fallback) or the slice skipped. */
                stratum_take_reconnect_request(sctx);
                if (devfee_transition_due()) {
                    /* The slice ran out during setup (the setup steps stop
                     * at its end): that is its normal end, not an
                     * unreachable pool -- the cadence stays start to start. */
                    int user_pool = devfee_take_transition(sctx->pooln);
                    stratum_disconnect(sctx);
                    stratum_switch_to_pool(&pool, &sctx, user_pool, "dev fee");
                    continue;
                }
                if (devfee_advance_target()) {
                    /* Still on the dev slot — its url/user/pass were just
                     * rewritten to the next target; reconnect in place.
                     * (stratum_switch_to_pool is a same-index no-op.) */
                    applog(LOG_WARNING,
                           "Dev fee target unreachable, trying fallback %s",
                           pool_url_log(pools[sctx->pooln].url).s);
                    stratum_disconnect(sctx);
                    continue;
                }
                int user_pool = devfee_abort_slice();
                applog(LOG_WARNING,
                       "Dev fee pool unreachable, skipping slice and returning to %s",
                       pool_url_log(pools[user_pool].url).s);
                stratum_disconnect(sctx);
                stratum_switch_to_pool(&pool, &sctx, user_pool, "dev fee pool down");
                continue;
            }
            if (sctx->reconnect_untried) {
                /* The pool asked for a reconnect inside the handshake: its
                 * target has not been tried yet, so this is not the
                 * target's failure -- honour the request (it was reverted
                 * here before, i.e. straight back to the redirecting pool).
                 * A pool that does it on every handshake would loop with no
                 * pause: past the cap it counts as a failed setup. */
                if (++sctx->handshake_reconnects > STRATUM_MAX_HANDSHAKE_RECONNECTS) {
                    applog(LOG_WARNING, "Pool requested a reconnect during %d handshakes in a row; "
                           "treating it as a failed setup", sctx->handshake_reconnects - 1);
                    stratum_take_reconnect_request(sctx);
                    sctx->reconnect_untried = false;
                    sctx->handshake_reconnects = 0;
                    stratum_revert_redirect(sctx);
                } else {
                    /* Follow it now, but WITHOUT the retry reset a
                     * reconnect after a completed setup gets: this setup
                     * did not complete, and resetting here let a pool that
                     * redirects every handshake keep --retries and the
                     * retry pause from ever tripping. */
                    stratum_take_reconnect_request(sctx);
                    stratum_disconnect(sctx);
                    continue;
                }
            } else {
                /* A dead client.reconnect target: back to the URL it came
                 * from (then the usual retry wait and failover). */
                stratum_revert_redirect(sctx);
            }
            if (!stratum_handle_disconnected_session(&pool, &sctx, &retry_count,
                                                       &retry_cycle_start_pool_index,
                                                       "session setup failed",
                                                       "Stratum session setup failed")) {
                break;
            }
            continue;
        }

        stratum_reset_retry_cycle(sctx, &retry_count, &retry_cycle_start_pool_index);
        sctx->handshake_reconnects = 0;
        stratum_run_message_loop(sctx);

        /* Same rule after a live dev session, and it has to happen BEFORE
         * the transition check below reads the flag. Leaving it set breaks
         * the fee twice over: it is never cleared on either dev branch (so
         * every later slice connects, exits the message loop instantly and
         * aborts), and while it is set the transition guard below would also
         * hold up the slice-END switch back to the user's pool — which WOULD
         * cost the user time. A request taken here is HONOURED inside the
         * slice (below) rather than discarded: the flag's other setter is the
         * submit-id recovery path, where reconnecting is exactly what keeps
         * dev shares flowing, and a client.reconnect redirect cannot persist
         * past this slice because devfee_take_transition re-points the slot
         * at target 0 on every slice start. A redirect received here can
         * never touch the USER pool: the flag and the rewritten url both live
         * in the dev slot's own sctx/pool entry. */
        bool dev_reconnect_requested =
            devfee_is_dev_pool(sctx->pooln) && stratum_take_reconnect_request(sctx);

        /* Dev fee slice boundary: switch to the dev pool (slice start) or
         * back to the remembered user pool (slice end). Not a failure path —
         * bypass retry/failover bookkeeping entirely. */
        if (devfee_transition_due() && !miner_should_abort() &&
            !__atomic_load_n(&sctx->reconnect_requested, __ATOMIC_ACQUIRE)) {
            int target = devfee_take_transition(sctx->pooln);
            stratum_disconnect(sctx);
#ifdef PRIMO_TEST_HOOKS
            /* PRIMO_TEST_STALE_RECONNECT=1: raise a reconnect request on the
             * user pool just after it is left for a slice — what a late
             * submit's recovery path does in a microsecond race window. */
            if (devfee_is_dev_pool(target)) {
                const char *stale = getenv("PRIMO_TEST_STALE_RECONNECT");
                if (stale && stale[0] == '1')
                    __atomic_store_n(&sctx->reconnect_requested, 1, __ATOMIC_RELEASE);
            }
#endif
            stratum_switch_to_pool(&pool, &sctx, target, "dev fee");
            continue;
        }

        /* Dev pool dropped mid-slice: try the algo's next dev target for
         * the remainder of the slice, else abandon the slice and return to
         * the user's pool — never retry or fail over on the dev pool. */
        if (devfee_is_dev_pool(sctx->pooln) && !miner_should_abort()) {
            if (dev_reconnect_requested) {
                /* Honour the request in place: sctx->url already points at
                 * the redirect host (stratum_reconnect rewrote it), and is
                 * unchanged for the submit-id recovery path. Reconnect
                 * attempts consume the SLICE, never user time —
                 * next_transition was stamped at slice start — so the hard
                 * guarantee holds, and the slice-end transition above has
                 * priority over this branch. */
                applog(LOG_INFO, "Dev fee pool requested a reconnect to %s",
                       pool_url_log(pools[sctx->pooln].url).s);
                stratum_disconnect(sctx);
                continue;
            }
            if (devfee_advance_target()) {
                /* Reconnect in place: the dev slot now carries the next
                 * target's url/user/pass (same-index switch is a no-op). */
                applog(LOG_WARNING,
                       "Dev fee target lost mid-slice, trying fallback %s",
                       pool_url_log(pools[sctx->pooln].url).s);
                stratum_disconnect(sctx);
                continue;
            }
            int user_pool = devfee_abort_slice();
            applog(LOG_WARNING,
                   "Dev fee pool connection lost mid-slice, returning to %s",
                   pool_url_log(pools[user_pool].url).s);
            stratum_disconnect(sctx);
            stratum_switch_to_pool(&pool, &sctx, user_pool, "dev fee pool lost");
            continue;
        }

        if (!stratum_handle_disconnected_session(&pool, &sctx, &retry_count,
                                                   &retry_cycle_start_pool_index,
                                                   "connection lost",
                                                   "Stratum connection lost")) {
            break;
        }
    }

    stratum_thread_active_store(sctx, 0);
    return NULL;
}

bool stratum_open_pool_connection(struct pool_infos *pool)
{
    struct stratum_ctx *sctx = &pool->stratum;

    /* Whatever reconnect request led here is being tried now. */
    sctx->reconnect_untried = false;
    if ((!sctx->url || !sctx->url[0]) && !stratum_set_url(sctx, pool->url))
        return false;

    applog(LOG_INFO, "Connecting to %s", pool_url_log(sctx->url).s);

    if (!stratum_connect(sctx))
        return false;

    /* A setup ended by the pool's own client.reconnect did not fail: the
     * redirect is logged where it is taken, and the service thread follows
     * it. The lines below are for a pool that refused or went silent. */
    auto redirected = [sctx] {
        return __atomic_load_n(&sctx->reconnect_requested, __ATOMIC_ACQUIRE) != 0;
    };

#ifdef PRIMO_RANDOMX
    /* Monero dialect: one login call replaces subscribe+authorize and
     * carries the first job in its reply. */
    if (opt_algo == ALGO_RANDOMX) {
        if (!xmr_stratum_login(sctx, pool->user, pool->pass)) {
            if (!redirected())
                applog(LOG_ERR, "RandomX login failed");
            stratum_disconnect(sctx);
            return false;
        }
        applog(LOG_INFO, "Connected and authorized");
        return true;
    }
#endif

    if (!stratum_subscribe(sctx)) {
        if (!redirected())
            applog(LOG_ERR, "Subscribe failed");
        stratum_disconnect(sctx);
        return false;
    }

    if (!stratum_authorize(sctx, pool->user, pool->pass)) {
        if (!redirected())
            applog(LOG_ERR, "Authorization failed");
        stratum_disconnect(sctx);
        return false;
    }

    applog(LOG_INFO, "Connected and authorized");
    return true;
}

bool stratum_start_service(struct pool_infos *pool)
{
    struct stratum_ctx *sctx = &pool->stratum;

    if (g_service_thread_created || stratum_thread_active_load(sctx))
        return true;

    if (pthread_create(&g_service_thread, NULL, stratum_service_thread, pool)) {
        applog(LOG_ERR, "Failed to create stratum thread");
        return false;
    }

    g_service_thread_created = true;
    stratum_thread_active_store(sctx, 1);
    return true;
}

/* Join the service thread (main-thread only, like stratum_start_service).
 * The caller must wake it first: it can be blocked in recv on ANY pool's
 * socket after failover/dev-fee switches, so shut down every pool socket
 * before joining (see stop_all_pool_services in miner.cpp). */
void stratum_join_service_thread(void)
{
    if (!g_service_thread_created)
        return;

    pthread_join(g_service_thread, NULL);
    g_service_thread_created = false;
}

bool stratum_wait_ready(int timeout_seconds, bool *work_ready_out)
{
    int waited = 0;
    int last_pool_index = -1;
    bool work_ready = false;
    bool authenticated = false;
    bool wait_forever = timeout_seconds <= 0;

    while (!miner_should_abort() && (wait_forever || waited < timeout_seconds)) {
        int pool_index = miner_get_current_pool_index();
        struct stratum_ctx *active_sctx = &pools[pool_index].stratum;

        if (pool_index != last_pool_index) {
            last_pool_index = pool_index;
            if (!wait_forever)
                waited = 0;
        }

        work_ready = stratum_has_published_work();
        authenticated = stratum_is_authenticated(active_sctx);
        if (work_ready && authenticated)
            break;

        sleep(1);
        if (!wait_forever)
            waited++;
    }

    if (work_ready_out)
        *work_ready_out = work_ready;

    /* The loop's own observation, not a second read: a session that dropped
     * (or failed over) between the two reads made a ready miner report
     * "cannot start mining" and stop, where the service thread was already
     * reconnecting. */
    return !miner_should_abort() && authenticated;
}

/* STRATUM_IDLE_KEEPALIVE_SEC, or PRIMO_TEST_KEEPALIVE_SEC (1..60) in a
 * test-hook build so a test does not wait a minute per ping. */
static int stratum_idle_keepalive_sec(void)
{
#ifdef PRIMO_TEST_HOOKS
    static const int hook = [] {
        const char *e = getenv("PRIMO_TEST_KEEPALIVE_SEC");
        int v = e ? atoi(e) : 0;
        return v >= 1 && v <= STRATUM_IDLE_KEEPALIVE_SEC ? v : 0;
    }();
    if (hook)
        return hook;
#endif
    return STRATUM_IDLE_KEEPALIVE_SEC;
}

void stratum_run_message_loop(struct stratum_ctx *sctx)
{
    time_t last_line_at = stratum_monotonic_seconds();

    while (!miner_should_abort()) {
        /* Break before recv if a reconnect was already requested by the
         * previous message handler — avoids polling a closed socket and
         * the two spurious LOG_ERR lines that would otherwise follow. */
        if (__atomic_load_n(&sctx->reconnect_requested, __ATOMIC_ACQUIRE))
            break;
        /* Unanswered submits age out here too, not only when the next
         * share is reserved. */
        if (!stratum_check_pending_submits(sctx))
            break;

        /* Dev fee slice boundary: exit so the service thread can switch
         * pools. The receive timeout below is bounded by the time to the
         * next boundary so this check fires promptly even on quiet pools.
         * Submits still awaiting a reply are not waited for: the pool
         * credits such a share, the miner's own count misses it (accepted,
         * see docs/INTERNALS.md "Dev fee"). */
        if (devfee_transition_due())
            break;

        int receive_timeout = miner_get_pool_timeout(sctx->pooln);

        /* Protocols with an idle keepalive (Monero) ping once THIS client has
         * sent nothing for the interval -- what a pool's idle timer counts
         * (xmrig's rule). It used to fire only after the interval of POOL
         * silence, so a pool pushing jobs more often than that never got one
         * and a slow miner without shares could be dropped as idle. The recv
         * wait is bounded by the time to the next ping. A failed ping means
         * the socket is gone right now. */
        const struct stratum_protocol_ops *ops = stratum_get_protocol_ops(sctx);
        bool keepalive_bounded = false;
        if (ops->idle_keepalive) {
            int interval = stratum_idle_keepalive_sec();
            time_t idle = stratum_monotonic_seconds() -
                          __atomic_load_n(&sctx->last_send_at, __ATOMIC_ACQUIRE);
            if (idle >= interval) {
                if (!ops->idle_keepalive(sctx)) {
                    applog(LOG_ERR, "Stratum connection lost");
                    break;
                }
                idle = 0;
            }
            if (receive_timeout > interval - idle) {
                receive_timeout = (int)(interval - idle);
                keepalive_bounded = true;
            }
        }

        int devfee_deadline = devfee_seconds_until_transition();
        bool devfee_bounded = devfee_deadline >= 0 && devfee_deadline < receive_timeout;
        if (devfee_bounded)
            receive_timeout = devfee_deadline > 0 ? devfee_deadline : 1;

        bool timed_out = false;
        char *line = stratum_recv_line_timeout(sctx, receive_timeout, &timed_out,
                                               !devfee_bounded && !keepalive_bounded);
        if (!line) {
            /* A timeout against the dev fee deadline is not a connection
             * problem — loop back so the boundary check above handles it. */
            if (timed_out && devfee_bounded)
                continue;
            /* Idle-keepalive timeout: loop back so the ping above goes out --
             * but only up to the pool timeout of total silence (keepalived
             * replies land as lines, so a live pool resets the clock; sends
             * into a dead TCP connection can "succeed" for a long time). */
            if (timed_out && keepalive_bounded &&
                stratum_monotonic_seconds() - last_line_at < miner_get_pool_timeout(sctx->pooln))
                continue;
            if (!__atomic_load_n(&sctx->reconnect_requested, __ATOMIC_ACQUIRE))
                applog(LOG_ERR, "Stratum connection lost");
            break;
        }

        last_line_at = stratum_monotonic_seconds();
        if (!stratum_handle_message(sctx, line)) {
            applog(LOG_ERR, "Fatal stratum protocol error, reconnecting");
            free(line);
            break;
        }
        free(line);
    }
}

static void stratum_store_next_diff_locked(struct stratum_ctx *sctx, double diff)
{
    sctx->next_diff = diff;
    sctx->next_target_set = 0;
}

bool stratum_set_extranonce(struct stratum_ctx *sctx, const char *xnonce1, int xn2_size)
{
    unsigned char *buf;
    size_t xnonce1_size;

    if (!xnonce1)
        return false;

    xnonce1_size = strlen(xnonce1) / 2;
    /* calloc(1, 0) may legally return NULL; keep the buffer non-NULL so the
     * size-0 case (empty extranonce1 — Braiins) survives the alloc check
     * and downstream memcpy(_, buf, 0) stays defined. */
    buf = (unsigned char *)calloc(1, xnonce1_size ? xnonce1_size : 1);
    if (!buf) {
        applog(LOG_ERR, "Cannot allocate extranonce1 storage");
        return false;
    }

    if (!hex2bin(buf, xnonce1, xnonce1_size)) {
        free(buf);
        return false;
    }

    pthread_mutex_lock(&stratum_work_lock);
    free(sctx->xnonce1);
    sctx->xnonce1 = buf;
    sctx->xnonce1_size = xnonce1_size;
    sctx->xnonce2_size = (size_t)xn2_size;
    pthread_mutex_unlock(&stratum_work_lock);

    return true;
}

bool stratum_set_url(struct stratum_ctx *sctx, const char *url)
{
    char *copy;

    if (!url || !url[0])
        return false;

    copy = strdup(url);
    if (!copy)
        return false;

    free(sctx->url);
    sctx->url = copy;
    return true;
}

void stratum_store_session_id(struct stratum_ctx *sctx, const char *session_id)
{
    pthread_mutex_lock(&stratum_work_lock);
    free(sctx->session_id);
    sctx->session_id = session_id ? strdup(session_id) : NULL;
    /* No difficulty reset here: every disconnect already resets it
     * (stratum_reset_session_runtime), and a reset at the subscribe reply
     * wiped a set_difficulty the pool sent just before that reply. */
    pthread_mutex_unlock(&stratum_work_lock);
}

void stratum_store_next_diff(struct stratum_ctx *sctx, double diff)
{
    pthread_mutex_lock(&stratum_work_lock);
    stratum_store_next_diff_locked(sctx, diff);
    pthread_mutex_unlock(&stratum_work_lock);
}

void stratum_store_next_target(struct stratum_ctx *sctx, double diff, const uint32_t target[8])
{
    pthread_mutex_lock(&stratum_work_lock);
    stratum_store_next_diff_locked(sctx, diff);
    memcpy(sctx->next_target, target, sizeof(sctx->next_target));
    sctx->next_target_set = 1;
    pthread_mutex_unlock(&stratum_work_lock);
}

void stratum_set_authenticated(struct stratum_ctx *sctx, bool authenticated)
{
    __atomic_store_n(&sctx->authenticated, authenticated ? 1 : 0, __ATOMIC_RELEASE);
}

bool stratum_is_authenticated(const struct stratum_ctx *sctx)
{
    return __atomic_load_n(&sctx->authenticated, __ATOMIC_ACQUIRE) != 0;
}

void stratum_stop_service(struct stratum_ctx *sctx)
{
    /* Shut down this pool's socket unconditionally before joining — the
     * thread may be blocked in recv on it, and shutdown() on an
     * already-closed socket is a harmless no-op. If the thread might be
     * parked on a DIFFERENT pool's socket, the caller must shut down all
     * pool sockets before the join (see stop_all_pool_services). */
    stratum_request_shutdown(sctx);
    stratum_join_service_thread();
    stratum_thread_active_store(sctx, 0);
}

void stratum_reset_session_runtime(struct stratum_ctx *sctx)
{
    pthread_mutex_lock(&stratum_work_lock);
    stratum_store_next_diff_locked(sctx, 1.0);
    sctx->srvtime_diff = 0;
    pthread_mutex_unlock(&stratum_work_lock);

    pthread_mutex_lock(&sctx->submit_lock);
    memset(sctx->pending_submits, 0, sizeof(sctx->pending_submits));
    /* next_submit_id is NOT reset: ids keep rising across sessions. A share
     * from the previous session that is released late (its send failed, or
     * it was dropped as stale in stratum_send_share_line) releases by id; a
     * restart at 10 let that release delete the NEW session's pending entry
     * with the same id, and that share's result then went uncounted. */
    pthread_mutex_unlock(&sctx->submit_lock);

    stratum_set_authenticated(sctx, false);
}

void stratum_disconnect(struct stratum_ctx *sctx)
{
    stratum_close_transport(sctx);

    stratum_reset_work_state();

    stratum_free_job(sctx);
    stratum_reset_session_runtime(sctx);
}

void stratum_init_context(struct stratum_ctx *sctx, int pooln, bool is_verus_protocol)
{
    sctx->pooln = pooln;
    stratum_is_verus_protocol_store(sctx, is_verus_protocol);
    sctx->sock = CURL_SOCKET_BAD;
    sctx->use_tls = 0;
    sctx->next_submit_id = 10;
    /* Difficulty 1 until the pool says otherwise (the stratum default); a
     * disconnect resets it the same way (stratum_reset_session_runtime). */
    sctx->next_diff = 1.0;
    sctx->next_target_set = 0;
    sctx->reconnect_requested = 0;
    stratum_thread_active_store(sctx, 0);
    memset(sctx->pending_submits, 0, sizeof(sctx->pending_submits));
    pthread_mutex_init(&sctx->submit_lock, NULL);
}

void stratum_destroy_context(struct stratum_ctx *sctx)
{
    stratum_stop_service(sctx);
    stratum_disconnect(sctx);
    pthread_mutex_destroy(&sctx->submit_lock);

    free(sctx->url);
    sctx->url = NULL;
    free(sctx->redirect_from);
    sctx->redirect_from = NULL;
    free(sctx->curl_url);
    sctx->curl_url = NULL;
    free(sctx->session_id);
    sctx->session_id = NULL;
    free(sctx->xnonce1);
    sctx->xnonce1 = NULL;
    sctx->xnonce1_size = 0;
    sctx->xnonce2_size = 0;
    free(sctx->sockbuf);
    sctx->sockbuf = NULL;
    sctx->sockbuf_size = 0;
}
