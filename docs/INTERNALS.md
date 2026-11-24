# Internals

Architecture and invariants for contributors. This is the committed
distillation of knowledge that previously lived only in local notes; if you
change behavior described here, change this file in the same commit.

## Threading model

Four kinds of threads:

1. **One stratum service thread** (`stratum_session.cpp:stratum_service_thread`)
   owns the pool connection lifecycle: connect → handshake → message loop →
   failover/dev-fee switching. There is only ever one, no matter how many
   pools are configured; on failover it moves to the next pool's
   `stratum_ctx`. Its handle belongs to the runtime, not to a pool: main
   creates and joins it, and shutdown first shuts down every pool socket
   (the dev-fee slot included), since the thread may be blocked on any of
   them.
2. **N mining threads** (`miner.cpp:miner_thread`) copy published work, scan
   an adaptive ~5 s nonce chunk, and submit shares directly from their own
   thread via `stratum_submit()`.
3. **A hashrate reporter thread** (`miner.cpp:miner_hashrate_reporter_thread`)
   printing the periodic status line.
4. **Optional API thread** (`api.cpp`) serving the read-only
   ccminer-compatible protocol on 127.0.0.1:4068. It only reads snapshots
   (`miner_get_api_snapshot`, `stratum_get_api_pool_snapshot`) — it must
   never reach into live state.

### Work flow

```
pool → service thread → protocol notify handler
     → stratum_commit_job_update()          [applies job + builds work under lock]
     → stratum_publish_work()               [g_runtime_state.current_work + generation bump]
     → mining threads: stratum_copy_work()  [per-chunk copy]
     → scanhash_<algo>()                    [find nonces]
     → submit_ready_share() → stratum_submit() → pool
```

New-work signaling is a single atomic generation counter
(`g_miner_work_generation`): threads snapshot it and poll
`miner_work_restart_requested(local_gen)` each chunk (RandomX: each hash).
There is no per-thread restart flag array.

### Locks (ordering matters)

| Lock | Protects | Notes |
| --- | --- | --- |
| `stratum_work_lock` | `g_runtime_state` (current work, job data, share/session counters), `pools[]` runtime fields | |
| `stratum_sock_lock` | socket sends; for TLS also **all** `curl_easy_send/recv` calls | never held together with `work_lock` |
| `stats_lock` | global hashrate aggregation | may nest `g_topology_lock` inside (that order only) |
| `g_topology_lock` (static, miner.cpp) | `g_cpu_cores[]`, `g_num_cpus`, `g_core_order[]` | every reader takes it; exception: per-chunk algorithm policy reads (scrypt SoA pick, verus x2/fused/asm) are deliberately unlocked — worst case is one chunk on the suboptimal-but-bit-identical variant during a hotplug event |
| `sctx->submit_lock` | submit-id ↔ pending-share correlation | |

## Stratum layer

Split into focused modules behind a vtable (`stratum_internal.h`):

```
stratum.cpp            protocol dispatch (stratum_protocol_ops), shared helpers
stratum_handshake.cpp  subscribe/authorize (+ Monero single-call login)
stratum_transport.cpp  connect, TLS, line I/O, shutdown
stratum_session.cpp    message loop, failover, dev-fee switching
stratum_standard.cpp   SHA256d/scrypt notify + submit
stratum_verus.cpp      Verus/equihash notify + submit
stratum_xmr.cpp        Monero job/submit/keepalived
stratum_rpc.cpp        JSON-RPC plumbing, submit-id tracking, diff conversion
stratum_state.cpp      published work, share stats, API snapshots
stratum_job.cpp        atomic job-apply → work-build → publish
```

Ops selection (`stratum_get_protocol_ops`): RandomX → `xmr_protocol_ops`
(the only ops with `idle_keepalive`, pinged after the miner has SENT nothing for
60 s — not pool silence: a chatty pool that pushes jobs still drops a client
that never writes);
Verus (or a session that validated a `mining.set_target`) →
`verus_protocol_ops`; otherwise standard.

### Contracts that have each caused (or nearly caused) real bugs

- **Every `build_*_work()` must stamp `new_work->pooln = sctx->pooln`.**
  `submit_ready_share()` routes through `pools[work->pooln]`; a builder that
  forgets publishes work as pool 0 and every share found while any other
  pool is active is silently dropped through a disconnected context.
- **Job IDs are used verbatim.** Verus pools send short IDs (4–6 chars); the
  historical ccminer `job_id + 8` skip causes 100 % rejection. Pool job IDs
  ≥ 128 chars are rejected outright (`stratum_check_job_id_length`) rather
  than truncated into a submit/track mismatch.
- **A new job is decided per pool, not by raw bytes.** For sha256d/scrypt
  it is a different pool, prevhash or `job_id`; a coinbase refresh keeps the
  job_id and must not reset the scan position. For Verus it is a different
  pool, version or prevhash (a merged-mining job — solution version 5 or
  later with PBaaS headers — hashes with the merkle root cleared, so the
  header bytes are not its preimage). Each thread remembers
  where it left each pool's job and resumes there when that pool's same work
  comes back (after a failover or a dev-fee slice), so nothing is rescanned
  and resubmitted.
- **`struct work` must be zeroed before use** (`miner_work_init`), and the
  Verus payload pointer (`work->verus`) survives `miner_work_reset`/copy.
- **Submit-id correlation:** ids < 10 are reserved for handshake/keepalive
  requests and ignored by the response dispatcher; share submits start at 10
  and live in `pending_submits` until the pool answers or they are reaped
  (reaping forces a reconnect — it means the pool stopped answering).
- **extranonce2 is always zero.** The nonce space is partitioned across
  threads (each owns 1/N of 2^32). On exhaustion sha256d/scrypt roll ntime
  (never past the pool's clock) and Verus rolls a nonce epoch in header
  word 32; only RandomX can still wait for fresh work. Nothing rolls
  extranonce2; if that is ever added, `apply_standard_job_locked` is where
  the counter goes.

### TLS (`stratum+ssl://`)

TLS rides the system libcurl (the binary links no TLS library — a 2026-06
decision to escape the libssl 1.1/3 SONAME split, do not re-add
`-lssl -lcrypto`). The CONNECT_ONLY handle is built with an `https://` URL,
so libcurl performs the handshake, and I/O goes through
`curl_easy_send/recv`. Two things are load-bearing:

- Both calls run under `stratum_sock_lock`: TLS session state is not
  full-duplex-safe across threads (miner threads submit while the service
  thread receives). Both are non-blocking. The receive path waits for
  readiness with the lock released; a send keeps it through its readiness
  waits (up to the 30 s send deadline), so a stalled send holds up receives,
  submits and shutdown for that long.
- The receive loop calls `curl_easy_recv` **before** polling: decrypted
  bytes can be buffered in the TLS layer with nothing pending on the socket.

Certificates are not verified (pool certs are self-signed;
ecosystem-standard behavior). The CLI builds use the system libcurl and its
TLS; the APK links a static libcurl built with mbedTLS. A TLS-less libcurl
build fails a `stratum+ssl` request with an explicit error.

## Algorithms

Uniform interface:
`int scanhash_<algo>(int thr_id, struct work *work, uint32_t max_hashes, unsigned long *hashes_done)`
— return found-nonce count, report *exactly* how many hashes were done
(`miner_thread` aborts the process if a backend overshoots its chunk), use
`while` not `do…while` (the range can be exhausted on entry), and check
`miner_work_restart_requested()` at least once per small batch.

| | Verus | RandomX | scrypt | SHA256d |
| --- | --- | --- | --- | --- |
| nonce location | `data[30]` | blob byte 39 (counter in a spare word) | `data[19]` | `data[19]` |
| target format | the pool's exact `set_target` bytes (`diff_to_target_verus`, equihash order, only for set_difficulty pools) | 64-bit boundary on hash's top 8 bytes | `diff_to_target`, pool diff ÷ 65536 | `diff_to_target` |
| hash vs target | word-7 prefilter, then a real LE 256-bit compare on the win path (see below) | top-64-bit compare | LE 256-bit compare | LE 256-bit compare |

Per-algo facts that are easy to get wrong:

- **Verus: the scan produces only hash word 7; the win path re-hashes in
  full.** `haraka512_keyed_native` computes just the 4 bytes the difficulty
  prefilter needs, so words 0–6 of a *scanned* candidate are the buffer's
  zero-init — never compare or log them. That is enough to reject all but
  ~1 in `2^32/target[7]` hashes, but not enough to decide the 256-bit
  comparison or report a share difficulty, so `try_record_share` re-hashes
  every candidate that clears the prefilter through
  `haraka512_keyed_full_native` and uses *that* hash for both
  `hash_le_target` and the share difficulty.
  The recompute is exact because CLHash restores every key slot it mutates,
  so replaying a nonce reproduces its hash. It cannot re-finalize in place:
  `restore_cl_key_slots` runs immediately after the keyed Haraka, so the
  round constants are already gone. Cold path — measured a wash.
- **Verus share difficulty is absolute.** `bn_store_share_difficulty` returns
  `targetdiff × (target / hash)`, matching the RandomX back end; it once
  stored the bare ratio and ignored `targetdiff`, making every reported diff
  read ~1.0 regardless of pool difficulty.
- **Triage hook for reject reports:** `PRIMO_VERUS_SUBMIT_VERIFY=1` logs each
  submission's wire fields and recomputes the hash from those exact bytes, so
  you can tell "the miner submits bad work" from "the pool disagrees with a
  sound payload". The 0.38 % reject rate measured before 1.1.1 (3919 live
  submissions) was NOT a healthy baseline: it was the CLHash slot-collision
  bug fixed in 1.1.1 (0.39 % of VerusHash outputs were wrong). With the fix,
  Verus rejects for hash reasons should be about zero; a rate back near
  0.4 % is a regression.
- **CLHash `mulhrs`: the scan saturates, the share check is exact.** VerusCoin's
  x86 code uses PMULHRSW, which wraps -32768 x -32768 to 0x8000; the NEON
  SQRDMULH every scanning entry uses (C and asm) saturates it to 0x7fff.
  Both lanes of a pair must hold -32768: about 1.1 hashes in 10^7 have such a
  lane, and in about 4 in 10^8 it reaches the result (measured: 21 of 192
  million generated inputs saturate, 8 of them hash differently; the other
  lanes land in a key slot nothing reads again). An exact multiply costs
  three extra vector operations per site on CLHash's serial dependency
  chain, far more than that, so the scan keeps SQRDMULH.
  What is submitted is exact all the same: every candidate is re-hashed
  before it goes out with `verusclhash_port2_2_native_exact`
  (`clhash_native_exact.c`: the portable body with the saturated lane flipped
  back, `CLHASH_MULHRS` in `clhash_native.h`), and that hash decides. So the
  miner never sends a hash the chain computes differently; what remains is a
  real share MISSED when its scan hash was one of the 4 in 10^8.
  The startup self-test has one saturating CLHash vector (the exact entry
  must give the chain's value, a scan entry the other one) and
  `tests/verus_kat_vectors.txt` has four full-hash ones.
  Do not make the scan exact without measuring the scan rate on every core
  type.
- **VerusHash 2.3 (solution version 9; VerusCoin's code activates it by block
  time once the network runs a release that has it) is picked per job** from the solution version the pool sends: below 9
  the 2.2 entries, 9 the `_v23` entries (`clhash_native_v23.c`: the `_asm`
  bodies plus the 2.3 step, `verus_clhash_v23_step` in `clhash_native.c`),
  and a version above 9 is not hashed at all (one error line, 0 H/s) rather
  than mined with a hash the chain would reject. The 2.3 step feeds the
  round's stored key slots back into the accumulator through two dependent
  carry-less multiplies, so it costs ~17-22 % on every core. `VERUS_ASM=0`
  has no 2.3 twin (2.3 always runs the `_asm` bodies); the exact share
  re-check has one (`clhash_native_v23_exact.c`). `--benchmark` measures 2.3
  by default.
- **Verus CLHash entry points are `noinline`** (LTO inlining them
  miscompiles under strict aliasing), and `prand`/`prandex` may alias
  (~6 % of hashes) — never `__restrict` them.
- **SHA256d byte order:** the word-7 prefilter must byte-swap the *hash*
  side (`bswap32(state[7]) <= ptarget[7]`); swapping the target instead is a
  different inequality that silently rejects true winners at diff < 1.
- **scrypt** is hardwired to Litecoin's N=1024/r=1/p=1; the only Salsa
  implementations are the fused scalar in `scrypt_blockmix_asm.S`, the
  4-lane `salsa208_soa`, and `salsa208_soa_x1` (SoA-5's scalar fifth lane). `scanhash_scrypt` must `break` immediately on a
  found nonce (shares go stale in seconds).
- **AArch64 asm ABI:** never use `x18` (Android reserves it) — history:
  `scrypt_blockmix_asm.S` once did; use `w17`/callee-saved with save/restore.

### Runtime variant selection (one universal binary)

Per-thread, by core type at scan time: Verus picks x1 vs x2-interleaved
CLHash (big cores), the fused 64-way dispatch (a measured allowlist: ARM
A75+-lineage parts, Qualcomm Oryon and Kryo 385 Gold, Samsung Mongoose M2;
Mongoose M4 regresses −24 % and M1/M3/M4 keep per-chain dispatch), and
hand-asm vs portable-C helpers (`VERUS_ASM/VERUS_X2/VERUS_FUSE=0/1` force);
scrypt picks dual-scalar ROMix on LITTLE cores, SoA-4 on big cores, and
SoA-5 (SoA-4 plus a scalar fifth lane) on the cores where it measured a win,
Cortex-A76 and Mongoose M3 (`SCRYPT_SOA=0/1`, `SCRYPT_SOA5=0/1` force). All
variants are bit-identical and cross-checked (below).

### Self-test matrix (all gate mining at startup)

| Algo | At init | Under load |
| --- | --- | --- |
| Verus | crypto-extension check + a CLHash known-answer test over every compiled entry, 2.2 and 2.3 (13 entries; digests from VerusCoin's own code) | `VERUS_X2_SELFTEST=1`: every pair vs portable x1 (validates x2, fused, asm) |
| RandomX | reference vectors (refuses on JIT/fast-math miscompiles); fast mode: the first dataset is checked against the light-mode path (falls back to light mode on mismatch) | — |
| scrypt | known-answer vectors + dual / SoA-4 / SoA-5 vs the single-path reference; without the SHA2 instructions PBKDF2 runs a software SHA-256 (~9% slower), checked by the same vectors | — |
| SHA256d | "abc" vectors + `sha256d_scan_selftest` (dual asm **and** portable dual vs full-header reference) | — |

Every release is gated by the project's full test suite, which is kept
outside the public repository. The public `make test` (tests/run_tests.sh)
runs the init self-tests, the Verus under-load cross-check and share
round-trips against local mock pools (sha256d over plain TCP and TLS, and
RandomX).

## CPU pinning and Android reality

Each thread is confined to the cores of ONE type (MIDR implementer, part,
variant, and the big/LITTLE class — e.g. its cluster's A76s) and the kernel
places it among them; a core
of unknown type gets a single-core pin. Single-core pinning per thread was the
default until v1.1.1; measured throughput-neutral on an RK3588 and on
Exynos phones, and slightly worse on a hotplugging Snapdragon, where it had to
re-pin after every hotplug. The placement is **reconciled, not one-shot** (`miner_thread_repin_tick`, called
per chunk, 20 s rate limit): the kernel resets *every* task's affinity to
the full online set whenever *any* core onlines, so the tick compares the
effective mask, not the current CPU. Topology is re-detected on hotplug
(Android parks/wakes cores under load). Pin targets are a uniform
round-robin over the *platform-allowed* cpuset in big-first topology order —
Android cpuset cgroups withhold cores from non-focused apps, and the
withheld-core set changes with screen state. A startup-captured policy mask
honors external `taskset` on Linux; that capture is **deliberately skipped
on Android** (the startup cpuset is transient there, and freezing it exiled
big cores in the field). A one-shot diagnostic detects uclamp/cpuset
frequency caps (big core far below max under sustained load) and says so.

## Dev fee

xmrig-style time slice on the existing connection machinery: a hidden,
`disabled`-flagged pool slot appended right after the user pools (index
`num_pools` at install time; `MAX_USER_POOLS` is only the capacity)
that failover and startup selection skip; the scheduler switches to it by
index for one 60 s slice per cycle (cycle length set by the per-algo percent
in `k_dev_fee_targets`). Each slice tries the fee proxy, then a direct
pool+wallet; if neither connects, or the dev pool drops mid-slice with no
target left to try, the slice is abandoned and rescheduled a full cycle out.
Every dev-slot connect and handshake wait is clamped to what remains of the
slice, and no setup step starts once the slice has ended, so a failing fee
target never takes longer than the slice itself. First slice lands
at a uniformly random point between one slice (60 s) and the end of the first
cycle (anti-gaming; never logged in
advance). Release builds take no environment variable that changes the fee; the
test-only build (compiled with `PRIMO_TEST_HOOKS`) honours `PRIMO_DEVFEE_TEST=1` (20 s slice per
120 s cycle) for functional tests of the pool switch. During a slice the API
reports the user pool, never the dev slot.

Known, accepted: the switch to a slice does not wait for submits still
awaiting a reply. A share sent just before it is accepted and credited by the
pool, but its reply reaches a connection the miner has closed, so the miner's
own accepted count (log, API) misses it. Display only; on a real pool (a share
every ~10-30 s, ~100 ms round trip) it hits about 0.5 % of slice starts.
Accepted 2026-11-09 rather than delaying the switch to drain replies; `make
test` T63 tolerates exactly one such share.

## Build flags that are correctness- or performance-critical

- `-fno-strict-aliasing` must stay **out** of CPPFLAGS (+1.1 % Verus).
- `clhash_native.c` / `haraka_native.c`: `-fno-unroll-loops` (I-cache).
- `scrypt_neon.c`: `-fno-slp-vectorize` (NEON→scalar store-forwarding).
- RandomX builds via its own cmake so our `-ffast-math` cannot touch its
  consensus-critical FP.
- `-mtune=cortex-a53` beats big-core tuning across heterogeneous SoCs.
- Keep `-march=armv8-a+crypto` — v8.2 emits LSE atomics that SIGILL on
  ARMv8.0 phones.
