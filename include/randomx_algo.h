/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 PrimoLab (primolab.dev)
 * Part of Primo ARM Miner. Additional terms under section 7 of the GNU GPL
 * version 3 apply to this file: see the NOTICE file.
 */
#ifndef RANDOMX_ALGO_H
#define RANDOMX_ALGO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct work;

/*
 * RandomX (Monero rx/0) algorithm runtime — wraps the vendored reference
 * library (third_party/RandomX, BSD-3). See docs/INTERNALS.md.
 *
 * Nonce convention: the 4-byte nonce lives at BYTE offset 39 of the hashing
 * blob (not word-aligned). The miner's per-thread nonce COUNTER therefore
 * uses work->data[RANDOMX_NONCE_WORD], which MUST sit beyond
 * RANDOMX_BLOB_MAX (word 64 = bytes 256-259) so it can never overlap blob
 * bytes; scanhash_randomx() writes the actual nonce bytes into the blob
 * itself. (It was word 39 = bytes 156-159 when only Monero's 76-byte blob
 * existed — Zephyr's 220-byte blob reaches those bytes, and the counter
 * silently corrupted the hashed blob: every share rejected.)
 */
#define RANDOMX_NONCE_WORD 64
/* Monero's hashing blob is 76 bytes, but RandomX forks extend the header:
 * Zephyr appends its oracle pricing record, giving 220-byte blobs (nonce
 * offset unchanged — everything before it is Monero-layout). Buffers that
 * carry the blob (work.data, stratum_job.rx_blob, xmr_job_view.blob) must
 * hold at least this many bytes. */
#define RANDOMX_BLOB_MAX 256

/* Byte offset of the 4-byte nonce inside the hashing blob (Monero layout,
 * unchanged by the forks — everything ahead of it is Monero-shaped). */
#define RANDOMX_NONCE_OFFSET 39

/* Nicehash mode: the pool (NiceHash, an xmrig-proxy, or our own fee proxy)
 * hands each connected worker a private slice of the nonce space by
 * pre-setting the nonce's most-significant byte — blob byte 42 — in every
 * job it sends, and expects the miner to vary only the low 24 bits. The
 * slice is advisory: a miner that rewrites all four bytes silently scans
 * the same nonces as every other worker on that job, and the pool rejects
 * the later arrivals as duplicate shares. Signalled by "nicehash" in the
 * login reply's "extensions" array (xmrig's mask is the same 0xFFFFFF). */
#define RANDOMX_NICEHASH_NONCE_MASK 0x00FFFFFFu

/* Initialize flags (JIT/AES autodetect, large-pages and SECURE fallbacks),
 * run the reference-vector self-test, and prepare per-thread VM slots.
 * Returns false if the self-test fails (wrong hashes — never mine). */
int randomx_init_runtime(int n_threads);
void randomx_cleanup_runtime(void);

/* For the API's meminfo: returns 0 while the runtime is down, 1 in light
 * mode, 2 in fast mode. *bytes = cache + dataset (fast mode) + one 2 MiB
 * scratchpad per mining thread; *large_pages = the mode's big allocation
 * (dataset in fast mode, cache in light mode) sits on 2 MiB pages.
 * Lock-free: g_rx_lock is held through a ~14 s dataset rebuild, which the
 * API thread must not wait out. */
int randomx_memory_info(unsigned long long *bytes, int *large_pages);

/* Set the RandomX key (Monero seed_hash). Triggers cache (+ dataset in fast
 * mode) re-initialization on change; the benchmark uses a built-in key when
 * this was never called. Safe while scanhash threads run: a change bumps the
 * work generation and waits (up to 2 s) for in-flight hashes to drain before
 * rebuilding in place. */
void randomx_set_seed(const void *seed, size_t seed_len);

/* Benchmark: apply the built-in key (cache, and the dataset in fast mode) now,
 * before the benchmark's clock starts. Left to the first scanhash call, the
 * ~14 s dataset build ran inside the timed region and every reported rate was
 * diluted by it. A no-op once any key has been applied. */
void randomx_prepare_benchmark(void);

int scanhash_randomx(int thr_id, struct work *work, uint32_t max_hashes,
                     unsigned long *hashes_done);

#ifdef __cplusplus
}
#endif

#endif /* RANDOMX_ALGO_H */
