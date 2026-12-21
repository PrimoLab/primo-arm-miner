# Building on macOS (Apple Silicon)

`primo-arm-miner` targets ARM64 Linux/Android SBCs (Rockchip rk3588 and
similar) by default. This document covers building and running it on macOS
for local development and — since Apple Silicon is itself ARMv8 — actual
mining, with Verus (VRSC) validated end-to-end on an Apple M1 Max.

## Prerequisites

- Xcode Command Line Tools (`xcode-select --install`) — provides Apple
  clang/clang++ and the system libcurl used below.
- Homebrew.
- `brew install cmake jansson`

libcurl does **not** need a brew install; it's picked up from the macOS SDK
(`/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/usr/lib/libcurl.tbd`).

## Build

```bash
CC=clang CXX=clang++ PRIMO_LINKER= ./build.sh
```

Both overrides are required:

- **`CC=clang CXX=clang++`** — the build defaults to `clang-16`/`clang++-16`
  (`CMakeLists.txt`), which don't exist on macOS unless you've separately
  installed LLVM 16 via Homebrew. Pointing at the system Apple clang works
  fine; the codebase already treats compiler-driver overrides as a supported
  path (see `README.md`'s "Alternate compatible Clang driver names" note).
- **`PRIMO_LINKER=`** (empty) — the build defaults to `-fuse-ld=lld`, which
  isn't installed on macOS and fails the link step outright (`invalid
  linker name`). This is also an already-supported override, just needs
  setting explicitly here — leaving it empty drops both the `lld` selection
  and the Linux/Android-only hugetlbfs alignment flag.

`make` (the alternative, non-CMake build path) takes the same two overrides.

## What was patched to make this compile at all

The codebase is written for Linux/Android and Clang's ELF assembler; a
handful of things don't exist on macOS/Mach-O:

- **`include/sched_compat.h`** (new) — macOS has no `sched_setaffinity(2)`
  family (Apple's scheduler doesn't expose per-thread core pinning or
  placement at all). This header provides drop-in, always-"unsupported"
  stand-ins for `cpu_set_t`/`CPU_ZERO`/`CPU_SET`/`CPU_CLR`/`CPU_ISSET`/
  `CPU_COUNT`/`CPU_AND`/`CPU_EQUAL`/`sched_getcpu`/`sched_setaffinity`/
  `sched_getaffinity` so the existing affinity code compiles unchanged.
  `include/miner.h` includes it, so new users of `cpu_set_t` pick it up; on
  Linux and Android it's empty. The stubs fail with `ENOSYS`, so log lines
  that print `strerror(errno)` after a failed pin say why. Every call site
  already treats a failed pin/query as "run unpinned" (this is exactly how
  Android's cpuset denial is already handled), so this is a
  correctness-preserving no-op, not new behavior.
- **`include/asm_compat.h`** (new), used by `src/algorithm/sha256_ce_asm.S`
  (and `sha256_ce_asm_nopre.S`, which includes it), `sha256_ce_asm_ref.S` and
  `scrypt_blockmix_asm.S` — the hand-written ARMv8 assembly uses GNU/ELF-only
  syntax, and the header maps it to Mach-O:
  - `.type`/`.size`/`.section .note.GNU-stack` don't exist on Mach-O:
    `FUNC_TYPE`/`OBJ_TYPE`/`ASM_SIZE`/`GNU_STACK_NOTE` expand to nothing there.
  - `adrp x7, SYM` / `add x7, x7, :lo12:SYM` page addressing becomes
    `adrp x7, SYM@PAGE` / `add x7, x7, SYM@PAGEOFF`, behind an `adr_page`
    assembler macro (not a C macro: the pair needs a statement separator,
    and `;` starts a comment in Apple's assembler).
  - `.section .rodata` becomes `.section __TEXT,__const` (`RODATA_SECTION`).
  - Mach-O prefixes C-callable symbols with `_` (ELF doesn't): `C_SYM(x)`.

  On ELF the macros expand to exactly the previous source: the four objects
  assemble byte-for-byte identical to before for `aarch64-linux-gnu`.
- **`src/miner.cpp`** — the `primo_hot_entries_anchor` placement anchor is
  ELF assembler for the lld order file (a Linux/Android link step), so it is
  built only under `__ELF__`; and macOS's `pthread_setname_np()` takes just
  the name (it names the calling thread).
- **`src/algorithm/randomx_algo.cpp`** — a per-thread priority demotion
  during RandomX dataset init uses `syscall(SYS_gettid)`, which is
  Linux-only (and deprecated on macOS); guarded behind `#if
  defined(__linux__)` and simply skipped elsewhere (best-effort already,
  per the existing comment).
- **`build.sh`** — used `nproc` for the parallel build job count, which
  doesn't exist on macOS/BSD. Now falls back through
  `sysctl -n hw.ncpu` / `getconf _NPROCESSORS_ONLN`, mirroring the fallback
  the Makefile already had.

## Verus on Apple Silicon

Verus needed one more fix beyond "compiles": macOS's crypto-capability
detection unconditionally reported no AES/PMULL support
(`src/algorithm/cpu_features.c`'s non-Linux fallback said "assume no crypto
support for safety"), and Verus refuses to run without ARMv8 crypto
extensions. Fixed by adding a macOS branch to `detect_cpu_features()` that
queries the equivalent sysctl flags (`hw.optional.arm.FEAT_AES`,
`hw.optional.arm.FEAT_PMULL`, `hw.optional.neon`) instead of Linux's
`getauxval()`/`HWCAP_*`.

Beyond just running, Verus is also **tuned** for Apple Silicon out of the
box. One of its performance heuristics (fused 64-way dispatch vs. the
per-chain path) normally picks per-core based on `sched_getcpu()` — which
macOS doesn't support, so it silently fell back to the slower path. Measured
on an Apple M1 Max (8 P-cores + 2 E-cores):

| Config | Threads | Hashrate | Δ |
|---|---|---|---|
| fused off (old default) | 8 (P-cores) | 13.82 MH/s | — |
| fused on | 8 (P-cores) | 16.44 MH/s | **+19%** |
| fused off (old default) | 10 (P+E) | 15.33 MH/s | — |
| fused on | 10 (P+E) | 17.47 MH/s | **+14%** |

Fused wins uniformly across both core types (unlike some Android/Linux
cores already in the codebase's tuning table, e.g. Samsung Mongoose M4:
−24%), so `src/algorithm/verus.cpp` now defaults fused **on** for
`__APPLE__` builds. Correctness was checked with the codebase's own
built-in cross-check, not just throughput:

```bash
VERUS_X2_SELFTEST=1 ./primo-arm-miner --algo=verus --benchmark --threads=8
```

This hashes every nonce pair through both the fast path and the trusted
reference path and `abort()`s on any mismatch — it ran clean.

Overrides, same as on Linux:
- `VERUS_FUSE=0` / `VERUS_FUSE=1` — force the dispatch mode.
- `VERUS_X2=0` / `VERUS_X2=1` — force single- vs. dual-nonce interleaving
  (already defaults to `1`/on for unknown topologies, which is independently
  correct for Apple Silicon — both P- and E-cores are out-of-order, unlike
  RK3588's in-order Cortex-A55 "LITTLE" cores).

### 64-lane CLHash (VerusCoin v1.3.0-3)

VerusCoin v1.3.0-3 rewrote its daemon's built-in miner to hash 64 nonces per
thread at once (`mine_verus_v2_lanes`): each round it groups the nonces by
which CLHash case they take next and runs each group through one case, so the
data-dependent branch stops mispredicting and the 64 independent chains
overlap. macOS builds carry that scheduler in `src/algorithm/verus_lanes.cpp`
and use it ahead of the fused x2 path. It is not built for Linux/Android.

Each in-flight nonce mutates its own copy of the 8.8 KB key, about 570 KB per
thread. Apple's large caches hold that; a Cortex-A76 does not. Measured,
VerusHash 2.3:

| Machine | Threads | Fused x2 | 64 lanes | Δ |
|---|---|---|---|---|
| Apple M1 (Mac mini) | 1 | 1.72 MH/s | 2.85 MH/s | +66% |
| Apple M1 (Mac mini) | 6 | 8.50 MH/s | 12.24 MH/s | +44% |
| Apple M1 (Mac mini) | 8 | 9.55 MH/s | 13.31 MH/s | +39% |
| Raspberry Pi 5 (A76) | 4 | 5.30 MH/s | 1.46 MH/s (4.17 at 32 lanes) | −21% at best |

(The M1 1- and 8-thread and Pi 5 figures are VerusCoin's code in a standalone
harness; the 6-thread figure is this build's `--benchmark`.) A live run
against a solo pool at 6 threads held 12.0 MH/s with 182 of 182 shares
accepted.

Every lane's word 7 goes through the same prefilter as the x2 path, and every
candidate is re-hashed with the exact CLHash in `try_record_share` before it
becomes a share, so a fault in the lane code can cost hashrate but cannot
submit a wrong share. To check every lane against that exact hash:

```bash
VERUS_LANES_SELFTEST=1 ./primo-arm-miner --algo=verus --benchmark --threads=8
```

`VERUS_X2_SELFTEST=1` (and so `tests/run_tests.sh`) runs the same check.
`VERUS_LANES=0` turns the lane path off and goes back to fused x2.

## Known limitations

- **The RandomX huge-pages hint names Linux's `vm.nr_hugepages`**, which
  macOS doesn't have. RandomX runs without huge pages.

- **No CPU pinning / topology tuning.** Affinity calls are no-ops (see
  `sched_compat.h` above) — macOS doesn't expose a pinning API at all, so
  this isn't a regression from some other working state, just a ceiling.
- **rk3588-tuned codegen flags still apply by default.**
  `-mtune=cortex-a53 -mfix-cortex-a53-835769` (from `PRIMO_PROFILE=rk3588`,
  the CMake default) are harmless on Apple Silicon but not tuned for it
  either. Use `cmake -DPRIMO_PROFILE=generic` (or set it via `build.sh`'s
  underlying CMake invocation) to drop the erratum workaround if desired —
  it doesn't change codegen otherwise, since the CLHash hand-asm dispatch is
  already runtime-selected per core.
- **`sha256d` and `scrypt`** were validated for correctness (internal
  self-tests pass, hashrate reported) but not tuned — they use the same
  codegen flags as everywhere else and weren't benchmarked against
  alternate settings the way Verus was.

On an M1 Mac mini (4 P + 4 E cores), v1.1.1 mines Verus at about 10.3 MH/s
on 6 threads against a live pool, with shares accepted.

## Verifying a build

```bash
./primo-arm-miner --algo=sha256d --benchmark --threads=1   # "SHA256d self-test passed"
./primo-arm-miner --algo=scrypt  --benchmark --threads=1   # "Scrypt self-test passed"
./primo-arm-miner --algo=randomx --benchmark --threads=1   # "RandomX self-test passed"
./primo-arm-miner --algo=verus   --benchmark --threads=8   # "Using pure ARM NEON Verus path"
```
