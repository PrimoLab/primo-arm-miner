/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 PrimoLab (primolab.dev)
 * Part of Primo ARM Miner. Additional terms under section 7 of the GNU GPL
 * version 3 apply to this file: see the NOTICE file.
 */
/*
 * RandomX (Monero rx/0) runtime — thin orchestration around the vendored
 * reference library (third_party/RandomX, BSD-3, built with ITS OWN flags —
 * see the Makefile notes: our -ffast-math must never touch library code).
 * This wrapper does no floating-point math of its own: everything
 * consensus-critical happens inside librandomx.
 *
 * Memory model: ONE shared 2080 MiB dataset (fast mode) or 256 MiB cache
 * (light mode) + a per-thread VM with a 2 MiB scratchpad. Light mode is
 * selected by PRIMO_RANDOMX_LIGHT=1 or automatically when the dataset
 * allocation fails (low-RAM devices).
 */

#include "miner.h"
#include "randomx_algo.h"

#include "randomx.h"
#include "configuration.h"  /* RANDOMX_ARGON_MEMORY, RANDOMX_SCRATCHPAD_L3 */

#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include "sched_compat.h"
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <vector>
#include <system_error>
#include <thread>

/* Built-in key for --benchmark (no pool / no seed_hash). The key only selects
 * the dataset contents; throughput is key-independent. */
static const char k_benchmark_key[] = "primo-arm-miner randomx benchmark key";

/* Reference vector from third_party/RandomX/src/tests/tests.cpp — guards
 * against miscompilation (fast-math leaking in), JIT breakage, or bad flags. */
static const char k_selftest_key[] = "test key 000";
static const char k_selftest_input[] = "This is a test";
static const char k_selftest_hex[] =
    "639183aae1bf4c9a35884cb46b09cad9175f04efd7684e7262a0ac1c2f0b4e3f";

static pthread_mutex_t g_rx_lock = PTHREAD_MUTEX_INITIALIZER;
static randomx_flags g_flags = RANDOMX_FLAG_DEFAULT;  /* resolved base flags */
static bool g_light_mode = false;
/* What randomx_memory_info() reports, published once the runtime is up. */
static int g_mem_mode = 0;               /* 0 down, 1 light, 2 fast */
static unsigned long long g_mem_bytes = 0;
static int g_mem_large_pages = 0;
static int g_cache_large_pages = 0;   /* for a fast -> light fallback */
static bool g_runtime_ready = false;

static randomx_cache *g_cache = NULL;
static randomx_dataset *g_dataset = NULL;
static uint8_t g_seed[64];
static size_t g_seed_len = 0;      /* 0 = no seed yet (benchmark key used) */
static int g_epoch = 0;            /* bumped on every re-key */

static randomx_vm *g_vm[MAX_THREADS];
static int g_vm_epoch[MAX_THREADS];

/* ---- helpers ---------------------------------------------------------- */

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool hash_equals_hex(const uint8_t *hash, const char *hex)
{
    for (int i = 0; i < RANDOMX_HASH_SIZE; i++) {
        int hi = hex_nibble(hex[i * 2]);
        int lo = hex_nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0 || hash[i] != (uint8_t)((hi << 4) | lo))
            return false;
    }
    return true;
}

/* LE 256-bit compare: hash <= target (Monero share rule). target[] is the
 * miner's uint32[8] with word i = bits [32i, 32i+32) of the LE value. */
static bool rx_hash_le_target(const uint8_t *hash, const uint32_t *target)
{
    for (int i = 7; i >= 0; i--) {
        uint32_t h = (uint32_t)hash[i * 4] |
                     ((uint32_t)hash[i * 4 + 1] << 8) |
                     ((uint32_t)hash[i * 4 + 2] << 16) |
                     ((uint32_t)hash[i * 4 + 3] << 24);
        if (h < target[i]) return true;
        if (h > target[i]) return false;
    }
    return true;
}

/* Dataset-init workers can be spawned from a thread that is PINNED to one
 * core (a mining thread, when a scan runs before any key was applied) —
 * inherited affinity would serialize the whole 2 GiB init onto that core
 * (~16x slower, observed). Spread each worker over the CPUs the miner may use
 * (miner_helper_cpus: the startup grant and --cpu-list / --cpu-affinity; it
 * used to be every CPU, which ignored both); best-effort (the kernel/cpuset
 * may filter). */
static void rx_spread_current_thread(const cpu_set_t *set)
{
    if (sched_setaffinity(0, sizeof(*set), set) == 0)
        return;
    /* The selection cannot be applied (Android: every selected CPU withheld
     * by the cpuset right now). Keeping the inherited mask would serialize
     * the build onto the spawning thread's pinned core: ask for every CPU,
     * as before the selection was honoured; the kernel keeps what the cpuset
     * allows. */
    cpu_set_t all;
    CPU_ZERO(&all);
    long n = sysconf(_SC_NPROCESSORS_CONF);
    if (n < 1) n = 1;
    if (n > CPU_SETSIZE) n = CPU_SETSIZE;
    for (long i = 0; i < n; i++)
        CPU_SET((int)i, &all);
    sched_setaffinity(0, sizeof(all), &all);
}

/* Multi-threaded dataset init (13.8s with 8 threads on RK3588; single
 * thread would take ~2 minutes). One worker per usable CPU, at most 16. */
static void rx_init_dataset_mt(void)
{
    cpu_set_t usable;
    miner_helper_cpus(&usable);
    unsigned n = (unsigned)CPU_COUNT(&usable);
    if (n < 1) n = 4;
    if (n > 16) n = 16;

    unsigned long total = randomx_dataset_item_count();
    std::vector<std::thread> workers;
    unsigned long chunk = total / n;
    unsigned long start = 0;
    for (unsigned i = 0; i < n; i++) {
        unsigned long count = (i == n - 1) ? (total - start) : chunk;
        try {
            workers.emplace_back([start, count, usable]() {
                rx_spread_current_thread(&usable);
                /* Low priority: init saturates every core for ~14 s (and recurs
                 * on each ~2.8-day re-key) — keep the UI/stratum threads live.
                 * Costs nothing on an otherwise idle system. Best-effort. */
#if defined(__linux__)
                setpriority(PRIO_PROCESS, (id_t)syscall(SYS_gettid), 10);
#endif
                randomx_init_dataset(g_dataset, g_cache, start, count);
            });
        } catch (const std::system_error &) {
            /* No more threads (limits, memory): an uncaught exception here
             * was std::terminate. Do the rest on this thread instead —
             * slower, but the dataset comes out the same. */
            applog(LOG_WARNING, "RandomX: dataset init continues on %u thread(s)", i + 1);
            randomx_init_dataset(g_dataset, g_cache, start, total - start);
            break;
        }
        start += count;
    }
    for (auto &w : workers) w.join();
}

/* (Re-)key the cache and, in fast mode, rebuild the dataset.
 * Caller holds g_rx_lock. */
/* Threads currently inside the scanhash loop, i.e. actively reading (fast
 * mode) or executing (light mode: the cache's SuperscalarHash JIT) the
 * shared dataset/cache. Guards the in-place re-key below. */
static int g_rx_active_hashers = 0;

/* Called with g_rx_lock held, after miner_work_generation_bump(). Waits for
 * threads inside the scan loop to finish their current hash (~5-12 ms) and
 * leave — new scans park on g_rx_lock in rx_thread_vm. The seq_cst fence
 * pairs with the one after the counter increment in scanhash_randomx:
 * either we see the thread's increment here, or it sees our generation
 * bump on its first loop check and exits before hashing. Bounded so a
 * wedged thread degrades to the old (racy) behavior instead of
 * deadlocking the stratum thread. */
static void rx_drain_active_hashers(void)
{
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    for (int i = 0; i < 2000; i++) {  /* <= ~2 s; typically 1-2 ticks */
        if (__atomic_load_n(&g_rx_active_hashers, __ATOMIC_ACQUIRE) == 0)
            return;
        usleep(1000);
    }
    applog(LOG_WARNING, "RandomX: re-keying with %d hash(es) still in flight",
           __atomic_load_n(&g_rx_active_hashers, __ATOMIC_RELAXED));
}

/* The startup self-test only runs a light VM, so the fast-mode path (our
 * multithreaded dataset init, a FULL_MEM VM, its JIT) was never checked:
 * a defect there means 100% bad shares with every gate green. Hash one
 * input both ways over the current key -- the light VM reads the cache the
 * self-test validated -- and compare. Runs on the FIRST dataset build only,
 * when no mining VM exists yet, so a mismatch can still fall back to light
 * mode (like a failed dataset allocation). Caller holds g_rx_lock. */
static randomx_vm *rx_create_vm(randomx_flags *used_flags);

static void rx_verify_fast_mode_locked(void)
{
    randomx_flags flags = g_flags;
    randomx_vm *full = rx_create_vm(&flags);   /* fast mode: FULL_MEM over g_dataset */
    g_flags = flags;                           /* as rx_thread_vm: keep the resolution */
    randomx_vm *light = randomx_create_vm(g_flags, g_cache, NULL);
    uint8_t hl[RANDOMX_HASH_SIZE], hf[RANDOMX_HASH_SIZE];
    bool ok = light && full;
    if (ok) {
        randomx_calculate_hash(light, k_selftest_input, sizeof(k_selftest_input) - 1, hl);
        randomx_calculate_hash(full, k_selftest_input, sizeof(k_selftest_input) - 1, hf);
        ok = memcmp(hl, hf, sizeof(hl)) == 0;
    }
    if (light) randomx_destroy_vm(light);
    if (full) randomx_destroy_vm(full);

    if (ok) {
        applog(LOG_INFO, "RandomX fast mode verified against light mode");
        return;
    }
    applog(LOG_ERR, "RandomX fast mode %s — falling back to LIGHT mode (~5x slower)",
           (light && full) ? "hash MISMATCH vs light mode (broken dataset or JIT?)"
                           : "check could not create its VMs");
    randomx_release_dataset(g_dataset);
    g_dataset = NULL;
    g_light_mode = true;
    unsigned long long dataset_bytes =
        (unsigned long long)randomx_dataset_item_count() * RANDOMX_DATASET_ITEM_SIZE;
    /* The API reads these three without g_rx_lock: one poll racing this
     * one-time switch can see the old mode with the new size (telemetry). */
    __atomic_fetch_sub(&g_mem_bytes, dataset_bytes, __ATOMIC_RELAXED);
    __atomic_store_n(&g_mem_large_pages, g_cache_large_pages, __ATOMIC_RELAXED);
    __atomic_store_n(&g_mem_mode, 1, __ATOMIC_RELEASE);
}

static bool rx_apply_seed_locked(const void *seed, size_t seed_len)
{
    time_t t0 = time(NULL);

    randomx_init_cache(g_cache, seed, seed_len);
    if (!g_light_mode) {
        rx_init_dataset_mt();
        if (g_epoch == 0)
            rx_verify_fast_mode_locked();
    }

    g_epoch++;
    applog(LOG_INFO, "RandomX %s initialized in %ld s (epoch %d)",
           g_light_mode ? "cache" : "dataset", (long)(time(NULL) - t0), g_epoch);
    return true;
}

/* Allocate cache (+ dataset in fast mode), preferring large pages, falling
 * back to light mode if the dataset cannot be allocated.
 * Caller holds g_rx_lock. */
static bool rx_alloc_memory_locked(void)
{
    bool cache_large_pages = true;
    bool dataset_large_pages = false;

    g_cache = randomx_alloc_cache(g_flags | RANDOMX_FLAG_LARGE_PAGES);
    if (!g_cache) {
        cache_large_pages = false;
        g_cache = randomx_alloc_cache(g_flags);
    }
    if (!g_cache) {
        applog(LOG_ERR, "RandomX: cache allocation failed (need 256 MiB)");
        return false;
    }

    if (!g_light_mode) {
        g_dataset = randomx_alloc_dataset(g_flags | RANDOMX_FLAG_LARGE_PAGES);
        dataset_large_pages = g_dataset != NULL;
        if (!g_dataset)
            g_dataset = randomx_alloc_dataset(g_flags);
        if (!g_dataset) {
            applog(LOG_WARNING,
                   "RandomX: dataset allocation failed (needs ~2.1 GiB) — "
                   "falling back to LIGHT mode (~5x slower)");
            g_light_mode = true;
        }
    }

    /* Hugepage hint (never fatal — mining runs fine on 4 KiB pages, just
     * ~11% slower in fast mode, RK3588-measured). Android has no user
     * hugetlbfs, so the sysctl advice only makes sense on Linux SBCs. */
    g_cache_large_pages = cache_large_pages;
    g_mem_large_pages = g_light_mode ? cache_large_pages : dataset_large_pages;
    if (!g_light_mode && dataset_large_pages) {
        applog(LOG_INFO, "RandomX: dataset using 2 MiB huge pages (+~11%%)");
#if !defined(__ANDROID__)
    } else if (!g_light_mode || !cache_large_pages) {
        applog(LOG_INFO,
               "RandomX: 2 MiB huge pages unavailable (~11%% faster with them) "
               "— try: sysctl vm.nr_hugepages=%d (reserves %s of RAM)",
               g_light_mode ? 192 : 1200,
               g_light_mode ? "384 MiB" : "2.4 GiB");
#endif
    }
    return true;
}

/* Create one VM. Tries JIT, then JIT|SECURE (hardened kernels / Android W^X),
 * then interpreter as a last resort. Returns the flags that worked via
 * *used_flags so subsequent VMs skip the failing steps. */
static randomx_vm *rx_create_vm(randomx_flags *used_flags)
{
    randomx_flags base = *used_flags;
    randomx_cache *cache = g_light_mode ? g_cache : NULL;
    randomx_dataset *dataset = g_light_mode ? NULL : g_dataset;
    randomx_flags fm = g_light_mode ? RANDOMX_FLAG_DEFAULT : RANDOMX_FLAG_FULL_MEM;

    randomx_vm *vm = randomx_create_vm(base | fm, cache, dataset);
    if (vm)
        return vm;

    if ((base & RANDOMX_FLAG_JIT) && !(base & RANDOMX_FLAG_SECURE)) {
        vm = randomx_create_vm(base | RANDOMX_FLAG_SECURE | fm, cache, dataset);
        if (vm) {
            applog(LOG_INFO, "RandomX: JIT needs SECURE mode (W^X) on this system");
            *used_flags = base | RANDOMX_FLAG_SECURE;
            return vm;
        }
    }
    /* The interpreter is the last resort whatever was resolved before
     * (also after an earlier VM settled on JIT|SECURE). */
    if (base & RANDOMX_FLAG_JIT) {
        base = (randomx_flags)(base & ~(RANDOMX_FLAG_JIT | RANDOMX_FLAG_SECURE));
        vm = randomx_create_vm(base | fm, cache, dataset);
        if (vm) {
            applog(LOG_WARNING, "RandomX: JIT unavailable — using interpreter (slow)");
            *used_flags = base;
            return vm;
        }
    }
    return NULL;
}

/* What the kernel lets this process do with JIT memory. The vendored library
 * ignores mprotect errors (virtual_memory.c pageProtect): where RWX pages are
 * refused (SELinux execmem, PaX MPROTECT, hardened ROMs) a non-SECURE VM is
 * still created and its first hash jumps into a non-executable buffer
 * (SIGSEGV), and where executable anonymous memory is refused altogether the
 * SECURE toggling fails the same way. So probe the exact sequences the
 * library uses, on one throwaway page:
 *   2 = RW -> RWX works (plain JIT: vm_compiled enableAll)
 *   1 = only RW -> RX -> RW -> RX works (JIT|SECURE, and the light-mode cache
 *       JIT, which toggles W^X)
 *   0 = no executable anonymous memory at all (interpreter only) */
static int rx_probe_jit_memory(void)
{
    long page = sysconf(_SC_PAGESIZE);
    if (page <= 0)
        page = 4096;
    void *p = mmap(NULL, (size_t)page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED)
        return 2;   /* cannot tell: keep the library's own choice */
    int level = 0;
    if (mprotect(p, (size_t)page, PROT_READ | PROT_WRITE | PROT_EXEC) == 0) {
        level = 2;
    } else if (mprotect(p, (size_t)page, PROT_READ | PROT_EXEC) == 0 &&
               mprotect(p, (size_t)page, PROT_READ | PROT_WRITE) == 0 &&
               mprotect(p, (size_t)page, PROT_READ | PROT_EXEC) == 0) {
        level = 1;
    }
    munmap(p, (size_t)page);
    return level;
}

/* What fast mode can use, in MiB, or -1 when the kernel does not tell
 * (no MemAvailable before 3.14; the check is skipped then). Three parts:
 *   MemAvailable (/proc/meminfo)
 *   capped by the room left under the tightest cgroup memory limit of this
 *     process and its ancestors (containers, systemd units; v2 memory.max -
 *     memory.current, v1 limit - usage) -- the host's MemAvailable does not
 *     know about them
 *   plus free reserved huge pages: MemAvailable leaves them out, and the
 *     cache and dataset are allocated there first (the README's
 *     vm.nr_hugepages=1200 hint reserves 2.4 GiB of it). */
struct rx_memory_reading {
    long mem_available;   /* MiB, -1 = not reported */
    long cgroup_room;     /* MiB, -1 = no limit found */
    long hugepages_free;  /* MiB */
};

static long rx_read_long_file(const char *path, bool *unlimited)
{
    FILE *f = fopen(path, "r");
    char buf[64];
    long long v = -1;

    if (unlimited)
        *unlimited = false;
    if (!f)
        return -1;
    if (fgets(buf, sizeof(buf), f)) {
        if (strncmp(buf, "max", 3) == 0) {
            if (unlimited)
                *unlimited = true;
        } else {
            char *end = NULL;
            v = strtoll(buf, &end, 10);
            if (end == buf)
                v = -1;
        }
    }
    fclose(f);
    return v < 0 ? -1 : (long)(v >> 20);   /* bytes -> MiB */
}

/* Room left under the memory limits of one hierarchy: the cgroup at path
 * and every ancestor up to the mount root under base, the tightest one;
 * -1 when none of them is limited. v1 calls "no limit" a huge number. */
static long rx_cgroup_walk_room(const char *base, const char *cgroup_path, const char *max_name,
                                const char *cur_name)
{
    char path[512];
    long room = -1;

    snprintf(path, sizeof(path), "%s", cgroup_path);
    if (path[0] != '/')
        return -1;
    for (;;) {
        char file[640];
        bool unlimited = false;
        const char *dir = strcmp(path, "/") ? path : "";
        snprintf(file, sizeof(file), "%s%s/%s", base, dir, max_name);
        long max = rx_read_long_file(file, &unlimited);
        if (max >= 0 && !unlimited && max < (1L << 40)) {
            snprintf(file, sizeof(file), "%s%s/%s", base, dir, cur_name);
            long cur = rx_read_long_file(file, NULL);
            long left = cur >= 0 && cur < max ? max - cur : 0;
            if (room < 0 || left < room)
                room = left;
        }
        if (strcmp(path, "/") == 0)
            break;
        char *slash = strrchr(path, '/');
        if (slash == path)
            path[1] = '\0';
        else if (slash)
            *slash = '\0';
        else
            break;
    }
    return room;
}

/* The tightest of the v2 limits (memory.max) and the v1 memory controller's
 * (memory.limit_in_bytes) on this process's cgroup paths: hybrid hosts have
 * both hierarchies, and either may carry the limit. */
static long rx_cgroup_room_mib(void)
{
    char v2[512] = "", v1[512] = "";
    char line[1024];
    FILE *f = fopen("/proc/self/cgroup", "r");

    if (f) {
        while (fgets(line, sizeof(line), f)) {
            line[strcspn(line, "\n")] = '\0';
            char *c1 = strchr(line, ':');
            char *c2 = c1 ? strchr(c1 + 1, ':') : NULL;
            if (!c2)
                continue;
            *c1 = '\0';
            *c2 = '\0';
            const char *controllers = c1 + 1;
            if (strcmp(line, "0") == 0 && controllers[0] == '\0') {
                snprintf(v2, sizeof(v2), "%s", c2 + 1);
            } else {
                /* "memory" as one of the comma-separated controllers */
                char list[256];
                snprintf(list, sizeof(list), ",%s,", controllers);
                if (strstr(list, ",memory,"))
                    snprintf(v1, sizeof(v1), "%s", c2 + 1);
            }
        }
        fclose(f);
    }
    long room = rx_cgroup_walk_room("/sys/fs/cgroup", v2, "memory.max", "memory.current");
    long room1 = rx_cgroup_walk_room("/sys/fs/cgroup/memory", v1, "memory.limit_in_bytes",
                                     "memory.usage_in_bytes");
    if (room1 >= 0 && (room < 0 || room1 < room))
        room = room1;
    return room;
}

static void rx_read_memory(struct rx_memory_reading *r)
{
    FILE *f = fopen("/proc/meminfo", "r");
    char line[128];
    long kib, free_pages = 0, page_kib = 0;

    r->mem_available = -1;
    r->hugepages_free = 0;
    if (f) {
        while (fgets(line, sizeof(line), f)) {
            if (sscanf(line, "MemAvailable: %ld kB", &kib) == 1)
                r->mem_available = kib / 1024;
            else if (sscanf(line, "HugePages_Free: %ld", &kib) == 1)
                free_pages = kib;
            else if (sscanf(line, "Hugepagesize: %ld kB", &kib) == 1)
                page_kib = kib;
        }
        fclose(f);
    }
    if (free_pages > 0 && page_kib > 0)
        r->hugepages_free = free_pages * (page_kib / 1024);
    r->cgroup_room = rx_cgroup_room_mib();
}

static long rx_usable_mib(const struct rx_memory_reading *r)
{
#ifdef PRIMO_TEST_HOOKS
    /* Test-hook builds: PRIMO_TEST_MEMAVAILABLE_MB=<n> fakes the result. */
    const char *fake = getenv("PRIMO_TEST_MEMAVAILABLE_MB");
    if (fake && fake[0])
        return strtol(fake, NULL, 10);
#endif
    if (r->mem_available < 0)
        return -1;
    long ordinary = r->mem_available;
    if (r->cgroup_room >= 0 && r->cgroup_room < ordinary)
        ordinary = r->cgroup_room;
    /* Huge pages count only for a buffer that fits in them WHOLE (one that
     * does not falls back to ordinary pages entirely), in allocation order:
     * the cache first, then the dataset. */
    long cache_mib = (long)(((unsigned long long)RANDOMX_ARGON_MEMORY * 1024ULL) >> 20);
    long dataset_mib = (long)(((unsigned long long)randomx_dataset_item_count() *
                               RANDOMX_DATASET_ITEM_SIZE) >> 20);
    long huge = r->hugepages_free, credit = 0;
    if (huge >= cache_mib) {
        credit += cache_mib;
        huge -= cache_mib;
    }
    if (huge >= dataset_mib)
        credit += dataset_mib;
    return ordinary + credit;
}

/* Fast mode needs the dataset AND the cache (kept for re-keys) resident, plus
 * the scratchpads and some headroom; with overcommit a too-large dataset
 * allocation still SUCCEEDS and the dataset build gets the miner OOM-killed
 * (Android: lmkd) instead of falling back. The 256 MiB headroom matches the
 * APK's own gate (2.6 GiB available at 8 threads). */
static const long k_rx_fast_headroom_mib = 256;

static long rx_fast_mode_need_mib(int n_threads)
{
    unsigned long long bytes =
        (unsigned long long)randomx_dataset_item_count() * RANDOMX_DATASET_ITEM_SIZE +
        (unsigned long long)RANDOMX_ARGON_MEMORY * 1024ULL +
        (unsigned long long)(n_threads > 0 ? n_threads : 1) * RANDOMX_SCRATCHPAD_L3;
    return (long)(bytes >> 20) + k_rx_fast_headroom_mib;
}

/* ---- public API ------------------------------------------------------- */

extern "C" int randomx_init_runtime(int n_threads)
{
    pthread_mutex_lock(&g_rx_lock);

    g_flags = randomx_get_flags();  /* autodetect: JIT, HARD_AES, argon2 impl */
    if (g_flags & RANDOMX_FLAG_JIT) {
        int jit = rx_probe_jit_memory();
        if (jit == 1 && !(g_flags & RANDOMX_FLAG_SECURE)) {
            applog(LOG_INFO, "RandomX: this system refuses writable+executable memory — JIT in SECURE mode (W^X)");
            g_flags = (randomx_flags)(g_flags | RANDOMX_FLAG_SECURE);
        } else if (jit == 0) {
            applog(LOG_WARNING, "RandomX: this system refuses executable memory — interpreter mode (slow)");
            g_flags = (randomx_flags)(g_flags & ~(RANDOMX_FLAG_JIT | RANDOMX_FLAG_SECURE));
        }
    }

    /* PRIMO_RANDOMX_LIGHT=1 forces light mode, =0 forces fast mode (skips the
     * memory check below); unset = fast mode when the memory is there. */
    const char *light_env = getenv("PRIMO_RANDOMX_LIGHT");
    g_light_mode = (light_env && light_env[0] == '1');
    if (!g_light_mode && !(light_env && light_env[0] == '0')) {
        struct rx_memory_reading mem;
        rx_read_memory(&mem);
        long avail = rx_usable_mib(&mem);
        long need = rx_fast_mode_need_mib(n_threads);
        if (opt_debug)
            applog(LOG_DEBUG, "RandomX memory: MemAvailable %ld MiB, cgroup room %ld MiB (-1 = no limit), "
                   "free huge pages %ld MiB", mem.mem_available, mem.cgroup_room, mem.hugepages_free);
        if (avail >= 0 && avail < need) {
            applog(LOG_WARNING,
                   "RandomX: %ld MiB of memory available, fast mode needs ~%ld MiB — "
                   "LIGHT mode (~5x slower; PRIMO_RANDOMX_LIGHT=0 forces fast mode)",
                   avail, need);
            g_light_mode = true;
        } else if (opt_debug) {
            applog(LOG_DEBUG, "RandomX: %ld MiB of memory available, fast mode needs ~%ld MiB",
                   avail, need);
        }
    }

    /* Self-test with a throwaway light setup — cheap (no dataset), and it
     * exercises cache init + VM + hashing, resolving the JIT/SECURE flags
     * once for all later VMs. A wrong hash here means a broken build
     * (fast-math contamination, JIT bug): never mine with it. */
    randomx_cache *test_cache = randomx_alloc_cache(g_flags);
    if (!test_cache) {
        pthread_mutex_unlock(&g_rx_lock);
        applog(LOG_ERR, "RandomX: self-test cache allocation failed");
        return 0;
    }
    randomx_init_cache(test_cache, k_selftest_key, sizeof(k_selftest_key) - 1);

    randomx_flags vm_flags = g_flags;
    randomx_vm *test_vm = randomx_create_vm(vm_flags, test_cache, NULL);
    if (!test_vm && (vm_flags & RANDOMX_FLAG_JIT)) {
        test_vm = randomx_create_vm(vm_flags | RANDOMX_FLAG_SECURE, test_cache, NULL);
        if (test_vm) {
            applog(LOG_INFO, "RandomX: JIT needs SECURE mode (W^X) on this system");
            g_flags = vm_flags | RANDOMX_FLAG_SECURE;
        } else {
            test_vm = randomx_create_vm((randomx_flags)(vm_flags & ~RANDOMX_FLAG_JIT), test_cache, NULL);
            if (test_vm) {
                applog(LOG_WARNING, "RandomX: JIT unavailable — interpreter mode (slow)");
                g_flags = (randomx_flags)(vm_flags & ~RANDOMX_FLAG_JIT);
            }
        }
    }
    if (!test_vm) {
        randomx_release_cache(test_cache);
        pthread_mutex_unlock(&g_rx_lock);
        applog(LOG_ERR, "RandomX: could not create a VM");
        return 0;
    }

    uint8_t hash[RANDOMX_HASH_SIZE];
    randomx_calculate_hash(test_vm, k_selftest_input, sizeof(k_selftest_input) - 1, hash);
    randomx_destroy_vm(test_vm);
    randomx_release_cache(test_cache);

    if (!hash_equals_hex(hash, k_selftest_hex)) {
        pthread_mutex_unlock(&g_rx_lock);
        applog(LOG_ERR, "RandomX self-test FAILED — refusing to mine (broken build?)");
        return 0;
    }
    applog(LOG_INFO, "RandomX self-test passed (%s%s%s)",
           (g_flags & RANDOMX_FLAG_JIT) ? "JIT" : "interpreter",
           (g_flags & RANDOMX_FLAG_SECURE) ? "+secure" : "",
           (g_flags & RANDOMX_FLAG_HARD_AES) ? ", hardware AES" : ", soft AES");

    if (!rx_alloc_memory_locked()) {
        pthread_mutex_unlock(&g_rx_lock);
        return 0;
    }
    if (g_light_mode)
        applog(LOG_INFO, "RandomX: LIGHT mode (256 MiB cache, ~5x slower than fast mode)");

    memset(g_vm, 0, sizeof(g_vm));
    memset(g_vm_epoch, 0, sizeof(g_vm_epoch));
    g_seed_len = 0;
    g_epoch = 0;
    g_runtime_ready = true;

    unsigned long long mem = (unsigned long long)RANDOMX_ARGON_MEMORY * 1024ULL +
                             (unsigned long long)n_threads * RANDOMX_SCRATCHPAD_L3;
    if (!g_light_mode)
        mem += (unsigned long long)randomx_dataset_item_count() * RANDOMX_DATASET_ITEM_SIZE;
    __atomic_store_n(&g_mem_bytes, mem, __ATOMIC_RELAXED);
    __atomic_store_n(&g_mem_mode, g_light_mode ? 1 : 2, __ATOMIC_RELEASE);

    pthread_mutex_unlock(&g_rx_lock);
    return 1;
}

extern "C" int randomx_memory_info(unsigned long long *bytes, int *large_pages)
{
    int mode = __atomic_load_n(&g_mem_mode, __ATOMIC_ACQUIRE);
    *bytes = mode ? __atomic_load_n(&g_mem_bytes, __ATOMIC_RELAXED) : 0;
    *large_pages = mode ? __atomic_load_n(&g_mem_large_pages, __ATOMIC_RELAXED) : 0;
    return mode;
}

extern "C" void randomx_cleanup_runtime(void)
{
    pthread_mutex_lock(&g_rx_lock);
    for (int i = 0; i < MAX_THREADS; i++) {
        if (g_vm[i]) {
            randomx_destroy_vm(g_vm[i]);
            g_vm[i] = NULL;
        }
    }
    if (g_dataset) { randomx_release_dataset(g_dataset); g_dataset = NULL; }
    if (g_cache) { randomx_release_cache(g_cache); g_cache = NULL; }
    g_runtime_ready = false;
    __atomic_store_n(&g_mem_mode, 0, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_rx_lock);
}

extern "C" void randomx_set_seed(const void *seed, size_t seed_len)
{
    if (seed_len > sizeof(g_seed))
        seed_len = sizeof(g_seed);

    pthread_mutex_lock(&g_rx_lock);
    if (g_runtime_ready &&
        (g_seed_len != seed_len || memcmp(g_seed, seed, seed_len) != 0)) {
        /* Quiesce mining threads: bump the work generation so each finishes
         * its current hash (≤ ~12 ms) and re-enters scanhash, where
         * rx_thread_vm blocks on g_rx_lock until the re-key completes —
         * then WAIT for the in-flight hashes to actually drain. The
         * dataset/cache is re-initialized IN PLACE: rebuilding under a
         * live hash means reading a half-rebuilt dataset (fast mode,
         * garbage hash) or executing the cache's SuperscalarHash JIT
         * while it's rewritten (light mode, crash risk). */
        if (g_epoch > 0) {
            miner_work_generation_bump();
            rx_drain_active_hashers();
        }
        memcpy(g_seed, seed, seed_len);
        g_seed_len = seed_len;
        rx_apply_seed_locked(g_seed, g_seed_len);
    }
    pthread_mutex_unlock(&g_rx_lock);
}

/* No key applied yet (benchmark, or no pool seed so far): apply the built-in
 * one. Caller holds g_rx_lock. */
static void rx_apply_benchmark_key_locked(void)
{
    if (g_epoch != 0 || g_seed_len != 0)
        return;
    memcpy(g_seed, k_benchmark_key, sizeof(k_benchmark_key) - 1);
    g_seed_len = sizeof(k_benchmark_key) - 1;
    rx_apply_seed_locked(g_seed, g_seed_len);
}

extern "C" void randomx_prepare_benchmark(void)
{
    pthread_mutex_lock(&g_rx_lock);
    if (g_runtime_ready)
        rx_apply_benchmark_key_locked();
    pthread_mutex_unlock(&g_rx_lock);
}

/* Make sure a key is applied and this thread's VM exists and matches the
 * current epoch. Returns the VM or NULL. */
static randomx_vm *rx_thread_vm(int thr_id)
{
    if (thr_id < 0 || thr_id >= MAX_THREADS)
        return NULL;

    pthread_mutex_lock(&g_rx_lock);
    if (!g_runtime_ready) {
        pthread_mutex_unlock(&g_rx_lock);
        return NULL;
    }
    /* The benchmark applies its key before the threads start
     * (randomx_prepare_benchmark); this is the fallback for any other caller
     * that scans before a seed arrived. */
    rx_apply_benchmark_key_locked();

    randomx_vm *vm = g_vm[thr_id];
    if (!vm) {
        randomx_flags flags = g_flags;
        vm = rx_create_vm(&flags);
        g_flags = flags;  /* remember SECURE/no-JIT resolution */
        g_vm[thr_id] = vm;
        g_vm_epoch[thr_id] = g_epoch;
        /* Once per thread: the caller retries every second while it fails. */
        static bool vm_fail_logged[MAX_THREADS];
        if (!vm && !vm_fail_logged[thr_id]) {
            vm_fail_logged[thr_id] = true;
            applog(LOG_ERR, "RandomX: VM creation failed for thread %d "
                            "(out of memory?), retrying", thr_id);
        }
    } else if (g_vm_epoch[thr_id] != g_epoch) {
        if (g_light_mode)
            randomx_vm_set_cache(vm, g_cache);
        else
            randomx_vm_set_dataset(vm, g_dataset);
        g_vm_epoch[thr_id] = g_epoch;
    }
    pthread_mutex_unlock(&g_rx_lock);
    return vm;
}

extern "C" int scanhash_randomx(int thr_id, struct work *work,
                                uint32_t max_hashes, unsigned long *hashes_done)
{
    *hashes_done = 0;
    work->valid_nonces = 0;

    randomx_vm *vm = rx_thread_vm(thr_id);
    if (!vm) {
        /* Not a busy loop: wait a second (or for an abort/new work) before
         * the miner loop asks again. */
        for (int i = 0; i < 10 && !miner_should_abort() &&
                        !miner_work_restart_requested(work->restart_generation); i++)
            usleep(100000);
        return 0;
    }

    /* Hashing blob lives at the head of work->data; rx_blob_len is set by
     * build_xmr_work (0 in benchmark mode = default 76 bytes). */
    uint8_t blob[RANDOMX_BLOB_MAX];
    size_t blob_len = work->rx_blob_len ? work->rx_blob_len : 76;
    if (blob_len > RANDOMX_BLOB_MAX)
        blob_len = RANDOMX_BLOB_MAX;
    memcpy(blob, work->data, blob_len);

    /* work->data[RANDOMX_NONCE_WORD] is this thread's scan COUNTER, which is
     * not necessarily the blob nonce: in nicehash mode the pool owns the
     * bits outside rx_nonce_mask (it pre-set them in the job's blob to give
     * this worker a private slice), so only the masked bits may vary. Take
     * the fixed bits from the blob we are about to hash, never from the
     * counter. See RANDOMX_NICEHASH_NONCE_MASK. */
    const uint32_t nonce_mask = work->rx_nonce_mask ? work->rx_nonce_mask : 0xFFFFFFFFu;
    uint32_t nonce_fixed = 0;
    if (nonce_mask != 0xFFFFFFFFu) {
        const uint8_t *jn = blob + RANDOMX_NONCE_OFFSET;
        uint32_t job_nonce = (uint32_t)jn[0] | ((uint32_t)jn[1] << 8) |
                             ((uint32_t)jn[2] << 16) | ((uint32_t)jn[3] << 24);
        nonce_fixed = job_nonce & ~nonce_mask;
    }
    const uint32_t counter = work->data[RANDOMX_NONCE_WORD];
    uint32_t done = 0;
    uint8_t hash[RANDOMX_HASH_SIZE];

    /* Register as an active dataset/cache user for the duration of the
     * loop — randomx_set_seed() drains this to zero before its in-place
     * re-key. Fence pairs with rx_drain_active_hashers (see there). */
    __atomic_fetch_add(&g_rx_active_hashers, 1, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);

    /* One RandomX hash is ~5-12 ms — checking restart/abort every iteration
     * is free relative to the hash and keeps job-switch latency low. */
    while (done < max_hashes &&
           !miner_work_restart_requested(work->restart_generation) &&
           !miner_should_abort()) {
        const uint32_t n = nonce_fixed | ((counter + done) & nonce_mask);

        blob[RANDOMX_NONCE_OFFSET + 0] = (uint8_t)n;
        blob[RANDOMX_NONCE_OFFSET + 1] = (uint8_t)(n >> 8);
        blob[RANDOMX_NONCE_OFFSET + 2] = (uint8_t)(n >> 16);
        blob[RANDOMX_NONCE_OFFSET + 3] = (uint8_t)(n >> 24);

        randomx_calculate_hash(vm, blob, blob_len, hash);
        done++;

        if (rx_hash_le_target(hash, work->target) &&
            work->valid_nonces < MAX_NONCES) {
            work->nonces[work->valid_nonces] = n;
            /* Result hash travels with the work — Monero submits the full
             * 32-byte hash, not just the nonce (see xmr_stratum_submit). */
            memcpy(work->rx_hash[work->valid_nonces], hash, RANDOMX_HASH_SIZE);
            /* Share difficulty from the hash's top 8 LE bytes (display). */
            uint64_t h64 = 0;
            for (int b = 31; b >= 24; b--)
                h64 = (h64 << 8) | hash[b];
            work->sharediff[work->valid_nonces] =
                h64 ? 18446744073709551616.0 / (double)h64 : 0.0;
            work->valid_nonces++;
            break;  /* submit immediately (same rationale as scrypt) */
        }
    }

    __atomic_fetch_sub(&g_rx_active_hashers, 1, __ATOMIC_RELEASE);

    *hashes_done = (unsigned long)done;
    work->data[RANDOMX_NONCE_WORD] = counter + done;
    return work->valid_nonces;
}
