# Building from source

Back to the [README](../README.md).

```bash
# Makefile builds now track header dependencies automatically.
make

# or build with CMake into ./build and refresh the repo-root binary
./build.sh

# basic checks: the startup self-tests and share round-trips against local
# mock stratum pools (plain TCP and TLS), a few minutes
make test
```

If you are switching branches, changing toolchains, or recovering from an older mixed-object worktree, use:

```bash
make clean && make -j"$(nproc)"
```

**Requirements:**
- 64-bit ARM CPU (aarch64, ARMv8+); Verus needs the AES/PMULL crypto
  extensions, scrypt and SHA256d run without them
- 32-bit ARM (ARMv7) is not supported and won't be: the hot paths are
  hand-written AArch64 assembly, and ARMv7 lacks the PMULL/AES/SHA2
  instructions these algorithms are built on. 32-bit-only phones are also
  simply too old to earn anything mining — that hardware is below even the
  "old phone" bar this project aims for.
- `make` prefers `clang-16` / `clang++-16` with `lld` (the fastest toolchain
  measured), then the newest clang on `PATH`, then the system compiler; GCC
  builds a working but slower miner
- Alternate compatible Clang driver names can be selected with `CC=...`, `CXX=...`, and `PRIMO_LINKER=...`
- `cmake` (the vendored RandomX library is built with its own CMake, even by `make`)
- libcurl and libjansson development headers

```bash
# Debian / Ubuntu / Armbian / Raspberry Pi OS (arm64)
sudo apt-get install -y clang-16 lld-16 make cmake libcurl4-openssl-dev libjansson-dev
```

Examples:

```bash
# Default validated toolchain
make -j"$(nproc)"

# Override compiler drivers and use the toolchain's default linker
make clean
CC=clang CXX=clang++ PRIMO_LINKER= make -j"$(nproc)"
```

`./build.sh` uses the same overrides for the CMake path via `CC`, `CXX`, and `PRIMO_LINKER`. Leaving `PRIMO_LINKER` empty drops the `lld`-specific linker selection.

## Device build profiles

The Verus CLHash hand-scheduled assembly is **selected at runtime per core**
(it is compiled into every binary and enabled on every core), so a
single binary is optimal on every device — there is no longer a separate
"fast" build to pick. `make` defaults to `PROFILE=rk3588`, which adds only the
Cortex-A53 erratum workaround (a harmless NOP on non-A53 cores). For phones and
SBCs without a real Cortex-A53 core you can drop it:

```bash
make PROFILE=generic
```

Both profiles produce the same runtime-dispatched binary; `generic` only omits
the A53 erratum NOP. Both keep the `-mtune=cortex-a53` codegen tuning, which
benchmarks fastest across heterogeneous big.LITTLE SoCs. All per-core kernel
selection (the CLHash assembly, interleaved/fused CLHash, SoA scrypt) happens at
runtime. (To force the portable C CLHash path for debugging: `VERUS_ASM=0`; it
applies to VerusHash 2.2 jobs, 2.3 has no portable scan path.)

> **Do not raise `-march` to `armv8.2-a`.** It implies the LSE atomics extension,
> which the compiler then emits inline; on an ARMv8.0 core (common in budget and
> older SoCs) those instructions fault with `SIGILL` the moment mining starts.
> The build stays on `-march=armv8-a+crypto` so one binary runs on every ARMv8 core.

