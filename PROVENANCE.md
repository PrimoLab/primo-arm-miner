# Provenance

This repository contains substantial original work by PrimoLab
(primolab.dev). It also has known development ancestry from earlier
GPL-licensed mining software used as references and integration harnesses
during the project bootstrap phase, and translation ancestry from the
permissively-licensed VerusHash reference code.

This document is a release-compliance record, last verified against the
ancestor source trees in a file-by-file audit on 2026-07-06, re-verified
with a token-level clone scan of the whole tree on 2026-10-27, and updated
after the 2026-11 re-implementation described below. It is
intentionally conservative: listing a file or subsystem here does not assert
that every current line remains derivative, only that the subsystem has
known ancestry that should be disclosed when distributing releases.

## Release posture

- Distribute this repository under `GPL-3.0-or-later`.
- Preserve third-party copyright and license notices that appear in the
  tree (see "Third-party notices" below).
- Do not market the repository as wholly independent of prior GPL-licensed
  mining software unless you have a separate clean-room record or legal
  review supporting that claim.

## Known source ancestry

- `ccminer` (via the oink70 ARM fork and the `ccminer_arm_cc1` development
  harness; GPL — fork LICENSE is GPLv3, source headers GPL-2.0-or-later)
  - Credited in the README: the ccminer ARM branch by Monkins1010, whose
    Verus code the ARM-native translation started from, and Mixed-Nuts'
    portable ccminer for ARM.
  - The coordinator/config/stratum scaffolding began as modifications of
    ccminer and was substantially rewritten during ownership and compliance
    passes. Files with ccminer ancestry (recognizable fragments — struct
    layouts, option-table rows, error/log strings, individual helper
    functions — survive in some of them):
    - `include/miner.h` (struct work layout, CL_* color macros, option
      globals vocabulary)
    - `src/miner.cpp`
    - `src/config.cpp` (ccminer-compatible option table and help format)
    - `src/main.cpp`
    - `src/utils/log.cpp` (modeled on ccminer's applog)
    - `src/api.cpp` (ccminer API wire-format strings retained for
      protocol compatibility)
    - the stratum layer: `src/stratum.cpp`, `src/stratum_handshake.cpp`,
      `src/stratum_rpc.cpp`, `src/stratum_standard.cpp`,
      `src/stratum_transport.cpp`, `src/stratum_session.cpp`,
      `src/stratum_job.cpp`, `src/stratum_state.cpp`,
      `src/stratum_verus.cpp`. Every helper with surviving ancestry was
      re-implemented in 2026-11 (see "2026-11 re-implementation" below);
      what remains is protocol vocabulary and shared conventions.
    - `src/algorithm/verus.cpp` and `src/algorithm/verus_selftest.c`: the
      scanner glue once ported from the fork's `verusscan.cpp` (GPL-3:
      header canonicalization, nonce setup, the key restores) was
      re-implemented in 2026-11 from VerusCoin's own MIT definitions. The
      key generation, half-hash and finalization follow VerusCoin's MIT code
      (see below).

- `ccminer_oink70_source` (oink70 ARM ccminer fork)
  - The actual upstream of the Verus implementation: primo's VerusHash
    began as a translation of its sse2neon-based Verus code into native
    ARM NEON intrinsics (no sse2neon code remains). The fork is based on
    Monkins1010's ccminer ARM branch; its Verus files are VerusCoin's
    CLHash (Apache-2.0, Michael Toutonghi; CLHash by Daniel Lemire and
    Owen Kaser), VerusHash (MIT, The Verus Developers) and Haraka (MIT,
    kste) code, whose notices are kept. Also kept as a historical reference
    for behavior comparison.

- `cpuminer-opt-26.1` (GPL-2.0-or-later headers)
  - Used as a reading reference for SHA256d and Scrypt integration
    patterns and standard-stratum behavior. The ARMv8 transforms in
    `src/algorithm/sha256_neon.c` overlap cpuminer-opt's because both derive
    from Jeffrey Walton's public-domain SHA-Intrinsics: every matching
    region is also present in that public-domain source (2026-11-24 pass:
    all 992 shared 20-token windows). In `src/algorithm/scrypt_neon.c` the
    PBKDF2-HMAC-SHA256 wrapper and the ROMix/BlockMix/Salsa20/8 structure
    follow Colin Percival's BSD-2 reference (notice in `scrypt.h`); the
    optimized kernels and both assembly files are original.
  - Releases up to 1.1.0 also contained two ccminer/cpuminer utility
    routines in the standard-stratum code, the coinbase-height parser and
    the difficulty-to-target conversion (GPL-2.0-or-later; Copyright 2010
    Jeff Garzik, 2012-2014 pooler, 2014 ccminer team). Those releases named
    the ancestor projects but not these copyright holders. Both routines
    were re-implemented for 1.1.1.
  - `include/byteorder.h`: the endian helpers follow the BSD
    `<sys/endian.h>` interface as in Percival's `sysendian.h` (BSD-2).

- A tester's fork of this project (GPL-3.0-or-later)
  - On 2026-06-15 the idea of overridable build-flag hooks in the
    `Makefile` (`PRIMO_MARCH`, `PRIMO_MTUNE`, `PRIMO_ARCH_FLAGS_OVERRIDE`,
    `PRIMO_EXTRA_*FLAGS`, `PRIMO_LDLIBS_OVERRIDE`) and a setup script,
    `scripts/android_no_root_performance_setup.sh`, were taken from a
    tester's CI fork of this project. The script has been removed; it
    remains in the history of earlier versions. The hook implementation was
    rewritten for this project on 2026-11-24; only the variable names, an
    interface the packaging scripts use, were kept, and the build commands
    are identical with and without each override.

## 2026-11 re-implementation

Before version 1.1.1, every region the audits had found to carry ancestry
from GPL-licensed mining software was re-implemented under a two-party
process:

- one party read the existing code and wrote a behaviour specification and
  byte-level test data, describing observable behaviour without code;
- a second party implemented from that specification and the public
  protocol and VerusCoin definitions, in an environment where the earlier
  code, the ancestor projects and the network were not accessible;
- the test data had to pass on the earlier code first, was checked against
  deliberately broken versions, and now runs as part of `make test` (T65,
  T66).

Re-implemented: the coinbase height reader (now read per BIP34), ntime and
merkle validation, server messages, the subscription session id, hex
encoding and decoding, both difficulty-to-target conversions, the Verus
share submission, TCP keepalive, the receive loop, the transport setup, the
inherited log messages, and in the Verus code the merged-mining
canonicalization, nonce setup, key restores, half-hash and finalizer
inputs. A non-default journal-restore build option was removed. Wire bytes
and hashes are unchanged: 120,000 inputs hash identically to VerusCoin's own
code.

A token-level clone scan of the result against ccminer (oink70 fork) and
cpuminer-opt finds no remaining copied code. The matches left are include
blocks, protocol method names, conventional API and intrinsics sequences,
the ccminer-compatible option and API names, and the record layouts in
`include/miner.h`.

## Subsystems verified original (2026-07-06 audit)

No identifiable ancestry beyond shared project vocabulary:
`src/stratum_xmr.cpp`, `src/dev_fee.cpp`, `src/algorithm/randomx_algo.cpp`,
`src/algorithm/sha256_ce_asm.S`, `src/algorithm/scrypt_blockmix_asm.S`,
the Verus x2/fused/runtime-asm dispatch layers, the scrypt ROMix kernels,
`src/algorithm/cpu_features.c` (grown from a 54-line probe written for this
project), the TLS transport and WebSocket handshake code, `android/`,
`tests/`, and the build system (the override hooks were rewritten on 2026-11-24, see above).

## Third-party notices retained in-tree

- VerusHash core (translation ancestry, notices carried in the files).
  These files are ARM implementations written by PrimoLab, first in the
  project's own `ccminer_arm_cc1` development harness (no third-party
  project ships them), but their hashing cores are statement-level
  translations of the upstream implementations, so upstream notices apply:
  - `src/algorithm/clhash_native.c` / `clhash_native_noasm.c` /
    `include/clhash_native.h`: ARM NEON translation of the Verus CLHash
    variant, Copyright (c) 2018 Michael Toutonghi, based on CLHash,
    Copyright (c) 2017, 2018 Daniel Lemire and Owen Kaser — Apache-2.0.
    The Apache-2.0 license text is retained at `LICENSES/Apache-2.0.txt`.
  - `src/algorithm/haraka_native.c` / `include/haraka_native.h`: ARM AES
    translation of Haraka v2, Copyright (c) 2016 kste (MIT). VerusHash
    construction Copyright (c) 2018 The Verus Developers (MIT).
  - `src/algorithm/verus.cpp`: the key generation, half-hash and
    finalization flow follow VerusCoin's `verus_hash.h`/`verus_hash.cpp`,
    Copyright (c) 2018 Michael Toutonghi and Copyright (c) 2018, 2023 The
    Verus Developers (MIT).

- `src/algorithm/scrypt.h`
  - Retains Colin Percival copyright and redistribution terms and must be
    preserved in redistribution.

- `src/algorithm/sha256_neon.c`
  - The ARMv8 SHA-256 transforms are based on Jeffrey Walton's
    public-domain SHA-Intrinsics (noloader); Colin Percival's scrypt code
    (BSD 2-clause, see `scrypt.h`) was a reference for the helpers.
    Credits retained.

- `third_party/RandomX/`
  - Vendored copy of the RandomX reference implementation
    (https://github.com/tevador/RandomX) at upstream commit `1e9d4b2`
    (2026-05-24), used unmodified as the RandomX hashing library
    (verified: single import commit, no modifications since; 2026-11-24:
    every vendored file is identical to upstream `1e9d4b2`, the upstream
    docs, CI and Visual Studio files are not vendored).
  - BSD 3-Clause license (tevador and The Monero Project; the ARM64 JIT
    compiler also Copyright (c) 2019 SChernykh); the license text is
    retained at `third_party/RandomX/LICENSE` and must be preserved in
    redistribution. Its Argon2 and BLAKE2 code is used under CC0. BSD-3 is
    compatible with this project's GPL-3.0-or-later distribution.

- Components in binary distributions
  - The Android APK statically links libcurl (curl license), Jansson (MIT)
    and Mbed TLS (used under Apache-2.0), and bundles LLVM libc++ (Apache-2.0
    with LLVM Exceptions), the Kotlin standard library (Apache-2.0) and four
    Material Design icons (Apache-2.0). NOTICE lists each with its copyright
    line; the license texts are in `LICENSES/` and inside the APK under
    `assets/licenses/`.

## Compliance note

The ccminer-ancestry files listed above were substantially rewritten, and
the regions where ancestry survived were re-implemented under the documented
two-party process above. The project was not developed that way from the
start, so for release purposes the safest posture remains to treat the
combined work as GPL-covered and preserve this provenance record alongside
the project license. All identified third-party ancestries (Apache-2.0, MIT, BSD, CC0, public
domain, curl) are compatible with GPL-3.0-or-later distribution.
