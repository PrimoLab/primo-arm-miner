/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 PrimoLab (primolab.dev)
 * Part of Primo ARM Miner. Additional terms under section 7 of the GNU GPL
 * version 3 apply to this file: see the NOTICE file.
 */
/*
 * Shared public types and runtime interfaces for Primo ARM Miner.
 *
 * This header stays C-compatible because the mining back ends span
 * C and C++ translation units.
 * Substantially rewritten on 2026-03-16 from earlier GPL-licensed mining
 * software ancestry. See LICENSE and PROVENANCE.md.
 */

#ifndef MINER_H
#define MINER_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include <curl/curl.h>
#include <jansson.h>
#include <pthread.h>

/* cpu_set_t and the sched_*affinity family on hosts without them (macOS). */
#include "sched_compat.h"

// Version
#define PACKAGE_NAME "primo-arm-miner"
#define PACKAGE_VERSION "1.1.1"
#define USER_AGENT PACKAGE_NAME "/" PACKAGE_VERSION
// Author attribution. NOTICE (additional terms under GPLv3 section 7(b))
// requires every copy and modified version to keep it in --version, --help,
// the start-up line and the Android About screen.
#define PRIMO_ATTRIBUTION "Primo ARM Miner by PrimoLab (primolab.dev)"
#define PRIMO_LEGAL_LINE "Copyright (C) 2026 PrimoLab (primolab.dev). NO WARRANTY. " \
    "You may redistribute this software under GPL-3.0-or-later with additional terms. " \
    "See LICENSE for the GPL text and NOTICE for the additional terms."

// Limits
// MAX_POOLS reserves one slot above the user-configurable count for the
// hidden dev fee pool (see dev_fee.h).
#define MAX_USER_POOLS 8
#define MAX_POOLS (MAX_USER_POOLS + 1)
#define MAX_THREADS 256
#define MAX_NONCES 2
#define MAX_PENDING_SUBMITS 256
#define VERUS_WORK_EXTRA_SIZE 1388
#define VERUS_WORK_SOLUTION_SIZE 1344
// Offset of the miner-rolled 15-byte nonce tail inside the submitted Verus
// solution payload (work->verus->extra), and its length.
#define VERUS_SOLUTION_NONCE_OFFSET 1332
#define VERUS_NONCE_TAIL_BYTES 15

#if MAX_THREADS - 1 > UINT8_MAX
#error "every thread index (0..MAX_THREADS-1) must fit in work.thread_id"
#endif

// Color codes
#define CL_N    "\x1B[0m"
#define CL_RED  "\x1B[31m"
#define CL_GRN  "\x1B[32m"
#define CL_YLW  "\x1B[33m"
#define CL_BLU  "\x1B[34m"
#define CL_CYN  "\x1B[36m"
#define CL_GRY  "\x1B[90m"
#define CL_WHT  "\x1B[01;37m"

// Logging priorities used by applog().
enum {
    LOG_ERR = 0,
    LOG_WARNING,
    LOG_NOTICE,
    LOG_INFO,
    LOG_DEBUG
};

struct verus_work_payload {
    uint8_t extra[VERUS_WORK_EXTRA_SIZE];
    uint8_t solution[VERUS_WORK_SOLUTION_SIZE];
    // Per-winning-nonce copy of the 15-byte nonce tail that `extra` carries at
    // VERUS_SOLUTION_NONCE_OFFSET. `extra` holds only one solution, so when an
    // x2 pair produces two winners the second overwrites the first there; the
    // submit path restores the right tail per submit_nonce_id from here.
    uint8_t nonce_tail[MAX_NONCES][VERUS_NONCE_TAIL_BYTES];
    // The full 256-bit hash try_record_share validated this nonce against.
    // Diagnostic only (PRIMO_VERUS_SUBMIT_VERIFY): lets the submit path log
    // what we hashed next to what we actually put on the wire.
    uint8_t full_hash[MAX_NONCES][32];
};

// Internal work structure shared by the mining and stratum layers.
struct work {
    // Hash input and target data presented to the scan loop. 68 words:
    // bytes 0-255 hold the largest RandomX-fork blob (RANDOMX_BLOB_MAX;
    // Zephyr's is 220 bytes — not just the 80/112-byte BTC/Verus headers),
    // and word 64 (bytes 256-259) is the RandomX nonce COUNTER, which must
    // live beyond the blob region (RANDOMX_NONCE_WORD).
    uint32_t data[68];
    uint32_t target[8];

    // Job identity and extranonce state copied from stratum.
    char job_id[128];
    size_t xnonce2_len;
    uint8_t xnonce2[32];

    // Share submission bookkeeping for algorithms that can return >1 nonce.
    uint8_t pooln;
    uint8_t valid_nonces;
    uint8_t submit_nonce_id;
    uint8_t thread_id;
    // Verus: extranonce1 length this work was BUILT with. The submit slices
    // the header nonce field at this offset; reading the live sctx value
    // instead would mis-slice in-flight shares after a mining.set_extranonce.
    uint8_t verus_xnonce1_len;

    uint32_t nonces[MAX_NONCES];
    double sharediff[MAX_NONCES];
    double targetdiff;

    uint32_t height;
    uint32_t restart_generation;

    // RandomX (Monero): length of the pool blob at the head of data[]
    // (0 = default 76) and the full result hash per found nonce — Monero
    // submits the 32-byte hash, not just the nonce.
    uint16_t rx_blob_len;
    uint8_t rx_hash[MAX_NONCES][32];
    // Which bits of the 4-byte blob nonce this miner owns. 0 = the whole
    // 32-bit space (normal pools). In nicehash mode the pool/proxy owns the
    // top byte — it pre-sets blob byte 42 to hand each connected worker its
    // own slice — so the mask is RANDOMX_NICEHASH_NONCE_MASK and the bits
    // outside it must be preserved exactly as the job delivered them.
    uint32_t rx_nonce_mask;

    // Algorithm-specific scratch/state is attached only when required.
    struct verus_work_payload *verus;
};

// Stratum job structure
struct stratum_job {
    char *job_id;
    unsigned char prevhash[32];
    size_t coinbase_size;
    unsigned char *coinbase;
    unsigned char *xnonce2;
    int merkle_count;
    unsigned char **merkle;
    unsigned char version[4];
    unsigned char nbits[4];
    unsigned char ntime[4];
    uint32_t height;
    double diff;
    /* The pool's own mining.set_target as a scan target (work->target layout:
     * little-endian words, word 7 most significant), when the pool sent one.
     * diff is then only its display difficulty. Cleared by a set_difficulty
     * or a session reset, which fall back to building the target from diff. */
    uint32_t target[8];
    int target_set;
    unsigned char solution[VERUS_WORK_SOLUTION_SIZE];

    // RandomX (Monero) job fields: raw hashing blob and the expanded 64-bit
    // compact target. The seed_hash itself isn't stored here - it only ever
    // needs to reach randomx_set_seed() (xmr_stratum_handle_job() calls that
    // directly off the freshly-parsed job view, before this struct is even
    // updated), so there was never a consumer for a copy of it in the job.
    unsigned char rx_blob[256];   /* >= RANDOMX_BLOB_MAX */
    uint16_t rx_blob_len;
    uint64_t rx_target64;
};

// Pending share submit metadata keyed by JSON-RPC id
struct pending_submit {
    uint32_t id;
    double sharediff;
    int thread_id;
    time_t queued_at;
    bool used;
};

// Per-pool stratum session state.
struct stratum_ctx {
    char *url;
    /* The URL in use before a client.reconnect redirect, while one is in
     * effect (NULL otherwise): a connect failure returns there. */
    char *redirect_from;
    /* Service thread only. A client.reconnect arrived whose target has not
     * been tried yet: a setup that fails now ended BEFORE the target was
     * tried (the request came inside the handshake), so it is not reverted. */
    bool reconnect_untried;
    /* Consecutive setups ended by a client.reconnect inside the handshake
     * (a completed setup resets it); past STRATUM_MAX_HANDSHAKE_RECONNECTS
     * the request is no longer honoured at once: normal retry/failover. */
    int handshake_reconnects;
    CURL *curl;
    char *curl_url;
    /* CURLOPT_RESOLVE entries from the DNS fallback resolver (see
     * dns_fallback.h); must outlive the easy handle, freed on close. */
    struct curl_slist *resolve_list;
    char curl_err_str[CURL_ERROR_SIZE];
    curl_socket_t sock;
    size_t sockbuf_size;
    char *sockbuf;

    double next_diff;
    uint32_t next_target[8];   /* see stratum_job.target */
    int next_target_set;

    char *session_id;
    size_t xnonce1_size;
    unsigned char *xnonce1;
    size_t xnonce2_size;
    struct stratum_job job;

    int pooln;
    int is_verus_protocol;
    /* RandomX: pool advertised the "nicehash" extension in its login reply
     * (or --nicehash forced it), so it owns the nonce MSB. Re-evaluated on
     * every login — a reconnect or a switch to a pool without the extension
     * must not inherit the previous pool's mode. */
    int xmr_nicehash;
    /* RandomX: set while a login request awaits its reply. A "job" pushed in
     * that window cannot be built yet (the reply decides xmr_nicehash), so it
     * is held in xmr_prelogin_job and applied once ownership is known — or
     * dropped if the reply carries its own job. Service thread only. */
    int xmr_awaiting_login;
    json_t *xmr_prelogin_job;
    /* TLS session (stratum+ssl://): I/O goes through curl_easy_send/recv on
     * the CONNECT_ONLY handle instead of raw send/recv on the socket. Set
     * from the URL scheme on every connect (stratum_build_curl_url). */
    int use_tls;
    int srvtime_diff;
    int authenticated;  // Set to 1 after successful authorization
    int reconnect_requested;
    /* Monotonic second of the last line this client sent (atomic): the idle
     * keepalive counts from it, like a pool's idle timer does. */
    time_t last_send_at;

    // Thread-safe submit/response correlation
    pthread_mutex_t submit_lock;
    uint32_t next_submit_id;
    struct pending_submit pending_submits[MAX_PENDING_SUBMITS];
    int thread_active;
};

// Pool configuration, connection state, and share counters.
struct pool_infos {
    bool configured;
    bool disabled;
    int timeout;

    char name[64];
    char url[512];
    char short_url[64];
    char user[192];
    char pass[384];
    /* Addresses for the URL's host, comma-joined for CURLOPT_RESOLVE (IPv6 in
     * brackets), from the pool's JSON "resolve" list; empty = resolve
     * normally. The APK resolves on the JVM side (a native subprocess has no
     * working DNS there) and passes every address, keeping the host name for
     * SNI and a dead first address from stranding the pool. */
    char resolve[512];
    /* The URL "resolve" belongs to (the configured one): a client.reconnect
     * rewrites url to another host, which must resolve normally. */
    char resolve_url[512];

    struct stratum_ctx stratum;

    uint32_t accepted_count;
    uint32_t rejected_count;
    time_t last_share_time;
    double best_share;
};

// Mining-thread runtime state.
struct thr_info {
    int id;
    pthread_t pth;
    double hashrate;
    uint64_t hashes_done_total;
    uint32_t accepted;
    uint32_t rejected;
};

// Read-only runtime snapshot used by the compatibility API server.
struct miner_thread_api_stats {
    double hashrate;
    uint64_t hashes_done_total;
    uint32_t accepted;
    uint32_t rejected;
    int cpu_id;
    int cpu_max_freq_mhz;
    bool cpu_is_big;
};

struct miner_api_snapshot {
    bool runtime_active;
    time_t start_time;
    double global_hashrate;
    uint64_t total_hashes_done;
    int cpu_temp;
    int thread_count;
    struct miner_thread_api_stats threads[MAX_THREADS];
};

// Global options
extern bool opt_debug;
extern bool opt_quiet;
extern bool opt_benchmark;
extern bool opt_protocol;
/* RandomX: force nicehash nonce mode even if the pool does not advertise the
 * "nicehash" extension. Normally auto-detected at login — see
 * RANDOMX_NICEHASH_NONCE_MASK. */
extern bool opt_nicehash;
extern int opt_n_threads;
extern int opt_timeout;
extern int opt_retries;
extern int opt_retry_pause;
extern char *opt_api_bind;
extern int opt_api_port;
extern bool opt_api_port_explicit;
extern int opt_statsavg;
extern int opt_priority;
/* Whole seconds on CLOCK_MONOTONIC: for intervals and uptimes, which a wall-
 * clock step (NTP, a phone's network time) must not stretch, shrink or stop.
 * Displayed timestamps stay on time(). */
static inline time_t miner_mono_seconds(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec;
}
/* The part of a pool URL used as its label (pools[].short_url): after the
 * scheme, without a user:password@ -- the label is shown by the API, which
 * can be open to the LAN. One rule for the configured URL and for a
 * client.reconnect redirect or its revert. */
static inline const char *pool_url_label(const char *url)
{
    const char *label = strstr(url, "://");
    label = label ? label + 3 : url;
    for (const char *q = label; *q && *q != '/'; q++)
        if (*q == '@')
            label = q + 1;
    return label;
}
/* A pool URL for a log line: the same URL without a user:password@ part
 * (logs get pasted into chats and issues for help). The result lives until
 * the end of the full expression: pass pool_url_log(url).s straight to
 * applog. */
struct pool_url_log_buf { char s[512]; };
static inline struct pool_url_log_buf pool_url_log(const char *url)
{
    struct pool_url_log_buf out;
    if (!url) {
        snprintf(out.s, sizeof(out.s), "?");
        return out;
    }
    const char *scheme_end = strstr(url, "://");
    const char *authority = scheme_end ? scheme_end + 3 : url;
    const char *host = pool_url_label(url);
    snprintf(out.s, sizeof(out.s), "%.*s%s", (int)(authority - url), url, host);
    return out;
}
/* SIGINT handler helper: the second SIGINT exits at once (_exit 130). */
void miner_force_exit_on_second_sigint(int sig);
/* CPUs a helper pool (RandomX dataset build) may use: the startup grant and
 * the CPU selection; never empty. C++ only: in a C file under bionic (gnu11,
 * no _GNU_SOURCE) cpu_set_t is not defined, which broke the Termux/APK build;
 * both callers are C++. */
#ifdef __cplusplus
void miner_helper_cpus(cpu_set_t *set);
#endif
/* --cpu-affinity / --cpu-list: true once either selected CPUs. The selection
 * itself is a CPU set held in config.cpp, read through these helpers. */
extern bool opt_affinity_set;
bool miner_affinity_selected(int cpu);
/* Selected CPUs among 0..ncpu-1. */
int miner_affinity_count_below(int ncpu);
/* The selection as a kernel-style cpulist ("1-7", "0,2,4-6"). */
void miner_affinity_format(char *buf, size_t len);

extern struct pool_infos pools[MAX_POOLS];
extern int num_pools;

extern struct thr_info *thr_info;

bool miner_should_abort(void);
void miner_request_abort(void);
void miner_request_abort_failure(void);
bool miner_abort_is_failure(void);
void miner_clear_abort_flag(void);
void miner_work_generation_reset(void);
int start_mining(void);
int miner_get_current_pool_index(void);
void miner_set_current_pool_index(int pool_index);
bool miner_pool_is_usable(int pool_index);
int miner_get_pool_timeout(int pool_index);
bool miner_work_init(struct work *work);
void miner_work_reset(struct work *work);
void miner_work_cleanup(struct work *work);
bool miner_work_copy(struct work *dst, const struct work *src);
uint8_t *miner_work_solution(struct work *work);
const uint8_t *miner_work_solution_const(const struct work *work);
uint8_t *miner_work_extra(struct work *work);
const uint8_t *miner_work_extra_const(const struct work *work);
uint8_t *miner_work_verus_nonce_tail(struct work *work, int nonce);
const uint8_t *miner_work_verus_nonce_tail_const(const struct work *work, int nonce);
uint8_t *miner_work_verus_full_hash(struct work *work, int nonce);
const uint8_t *miner_work_verus_full_hash_const(const struct work *work, int nonce);
/* Diagnostic: recompute the hash from the exact bytes being submitted and
 * compare with the validated one. Returns true if they match. */
bool verus_verify_submitted_payload(const uint32_t *header_words, const uint8_t *extra,
                                    const uint8_t *expected_hash, uint32_t *out_hash);
void miner_runtime_begin(void);
void miner_runtime_end(void);
void miner_runtime_publish_global_hashrate(double hashrate);
void miner_record_thread_share_result(int thread_id, bool accepted);
bool miner_init_algorithm_runtime(bool *algorithm_ready_out);
void miner_cleanup_algorithm_runtime(bool algorithm_ready);
void miner_configure_current_thread(struct thr_info *thread_ctx);

/* Hotplug/cpuset affinity reconciliation: rate-limited internally; call from
 * the worker loop once per scan chunk. Re-detects topology when the kernel's
 * online-CPU mask changes and upgrades the thread onto its ideal core once
 * that core is available. */
void miner_thread_repin_tick(int thread_id);

static inline double miner_thread_hashrate_load(const struct thr_info *thread)
{
    double hashrate;
    __atomic_load(&thread->hashrate, &hashrate, __ATOMIC_RELAXED);
    return hashrate;
}

static inline void miner_thread_hashrate_store(struct thr_info *thread, double hashrate)
{
    __atomic_store(&thread->hashrate, &hashrate, __ATOMIC_RELAXED);
}

static inline uint64_t miner_thread_hashes_done_load(const struct thr_info *thread)
{
    return __atomic_load_n(&thread->hashes_done_total, __ATOMIC_RELAXED);
}

static inline void miner_thread_hashes_done_store(struct thr_info *thread, uint64_t total_hashes)
{
    __atomic_store_n(&thread->hashes_done_total, total_hashes, __ATOMIC_RELAXED);
}

static inline void miner_thread_hashes_done_add(struct thr_info *thread, uint64_t delta)
{
    __atomic_add_fetch(&thread->hashes_done_total, delta, __ATOMIC_RELAXED);
}

static inline uint32_t miner_thread_accepted_load(const struct thr_info *thread)
{
    return __atomic_load_n(&thread->accepted, __ATOMIC_RELAXED);
}

static inline void miner_thread_accepted_inc(struct thr_info *thread)
{
    __atomic_add_fetch(&thread->accepted, 1u, __ATOMIC_RELAXED);
}

static inline uint32_t miner_thread_rejected_load(const struct thr_info *thread)
{
    return __atomic_load_n(&thread->rejected, __ATOMIC_RELAXED);
}

static inline void miner_thread_rejected_inc(struct thr_info *thread)
{
    __atomic_add_fetch(&thread->rejected, 1u, __ATOMIC_RELAXED);
}

/* Used only by the generation accessor inlines below.
 * Prefer miner_work_generation_load/bump/reset over direct access. */
extern uint32_t g_miner_work_generation;

static inline uint32_t miner_work_generation_load(void)
{
    return __atomic_load_n(&g_miner_work_generation, __ATOMIC_ACQUIRE);
}

static inline uint32_t miner_work_generation_bump(void)
{
    return __atomic_add_fetch(&g_miner_work_generation, 1, __ATOMIC_ACQ_REL);
}

static inline bool miner_work_restart_requested(uint32_t local_generation)
{
    return miner_work_generation_load() != local_generation;
}

static inline int stratum_thread_active_load(const struct stratum_ctx *sctx)
{
    return __atomic_load_n(&sctx->thread_active, __ATOMIC_ACQUIRE);
}

static inline void stratum_thread_active_store(struct stratum_ctx *sctx, int active)
{
    __atomic_store_n(&sctx->thread_active, active, __ATOMIC_RELEASE);
}

static inline int stratum_is_verus_protocol_load(const struct stratum_ctx *sctx)
{
    // Relaxed is correct here: is_verus_protocol is set once during handshake,
    // before any mining thread calls stratum_get_protocol_ops. No happens-before
    // chain requires acquire ordering, and __ATOMIC_RELAXED compiles to a plain
    // ldr on AArch64 (same as the original field access), avoiding the LTO
    // binary-layout shift that __ATOMIC_ACQUIRE caused for the Verus hot loop.
    return __atomic_load_n(&sctx->is_verus_protocol, __ATOMIC_RELAXED);
}

static inline void stratum_is_verus_protocol_store(struct stratum_ctx *sctx, bool is_verus_protocol)
{
    __atomic_store_n(&sctx->is_verus_protocol, is_verus_protocol ? 1 : 0, __ATOMIC_RELEASE);
}

// Utility functions
void applog(int prio, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
// Share-difficulty helper (miner.cpp) used by the scanhash back ends.
void bn_store_share_difficulty(uint32_t *hash, uint32_t *target, struct work *work, int nonce);

/* True if the 256-bit value `hash` is <= `target`, both as little-endian
 * word arrays (word 7 = most significant). Shared full-compare for the
 * scanhash back ends; callers keep their own cheap word-7 prefilter ahead
 * of this so the hot reject path never reaches the loop. */
static inline bool hash_le_target(const uint32_t *hash, const uint32_t *target)
{
    for (int i = 7; i >= 0; i--) {
        if (hash[i] > target[i]) return false;
        if (hash[i] < target[i]) return true;
    }
    return true; /* exactly equal */
}
void format_hashrate(double hashrate, char *output, size_t output_size);
bool hex2bin(void *output, const char *hexstr, size_t len);
char *bin2hex(const unsigned char *in, size_t len);
void cbin2hex(char *out, const char *in, size_t len);
void diff_to_target(uint32_t* target, double diff);

// Config functions
void parse_cmdline(int argc, char *argv[]);
void pool_init_defaults(void);

// Compatibility API functions
bool api_start_service(void);
void api_stop_service(void);
void miner_get_api_snapshot(struct miner_api_snapshot *snapshot);
// Highest max cpufreq (MHz) across all detected cores. Takes the same
// topology lock cpu_topology_refresh() writes under, so callers outside
// miner.cpp (e.g. api.cpp) don't need direct access to g_cpu_cores/g_num_cpus.
int miner_topology_max_cpu_freq_mhz(void);
void miner_log_cpu_topology_debug(void);
int miner_topology_num_cpus(void);
uint64_t stratum_work_update_count(void);

// Stratum functions
bool stratum_connect(struct stratum_ctx *sctx);
bool stratum_subscribe(struct stratum_ctx *sctx);
bool stratum_authorize(struct stratum_ctx *sctx, const char *user, const char *pass);
bool stratum_handle_message(struct stratum_ctx *sctx, const char *s);
void stratum_disconnect(struct stratum_ctx *sctx);
bool stratum_send_line(struct stratum_ctx *sctx, const char *s);

bool stratum_submit(struct pool_infos *pool, struct work *work);

// Mining functions
int scanhash_verus(int thr_id, struct work *work, uint32_t max_hashes, unsigned long *hashes_done);
int scanhash_sha256d(int thr_id, struct work *work, uint32_t max_hashes, unsigned long *hashes_done);
int scanhash_scrypt(int thr_id, struct work *work, uint32_t max_hashes, unsigned long *hashes_done);
int scanhash_dispatch(int thr_id, struct work *work, uint32_t max_hashes, unsigned long *hashes_done);
bool verus_init_runtime(void);
/* Known-answer + cross-entry self-test over every compiled CLHash entry
 * (src/algorithm/verus_selftest.c). 0 = pass. Gates mining, like the
 * sha256d/scrypt/RandomX self-tests. */
int verus_clhash_selftest(void);
void *miner_thread(void *userdata);

// Algorithm selection. ALGO_RANDOMX is always in the enum (keeps table sizes
// stable) but is usable only when built with PRIMO_RANDOMX=1 (the default;
// see randomx_algo.h and the Makefile third_party/RandomX notes).
typedef enum {
    ALGO_VERUS = 0,
    ALGO_SHA256D,    // Bitcoin
    ALGO_SCRYPT,     // Litecoin
    ALGO_RANDOMX,    // Monero (rx/0)
    ALGO_COUNT
} algo_t;

extern algo_t opt_algo;
extern const char *algo_names[ALGO_COUNT];

#ifdef __cplusplus
}
#endif

#endif // MINER_H
