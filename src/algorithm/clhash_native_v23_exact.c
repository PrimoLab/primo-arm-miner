/*
 * SPDX-License-Identifier: GPL-3.0-or-later AND Apache-2.0
 * Copyright (C) 2026 PrimoLab (primolab.dev), for the changes and
 * additions described below.
 * Part of Primo ARM Miner. Additional terms under section 7 of the GNU GPL
 * version 3 apply to this file: see the NOTICE file.
 */
// This TU recompiles clhash_native.c, whose hashing core carries Apache-2.0
// translation ancestry (Copyright (c) 2018 Michael Toutonghi; CLHash
// Copyright (c) 2017, 2018 Daniel Lemire and Owen Kaser) -- see the header
// of clhash_native.c and LICENSES/Apache-2.0.txt.
//
// The EXACT single-nonce VerusHash 2.3 CLHash: clhash_native_exact.c's
// portable body and exact mulhrs, plus the v2.3 step. A v2.3 share is
// re-checked with it before it is submitted. Never a scan entry.
#define CLHASH_SYM_SUFFIX _v23exact
#define CLHASH_X1_ONLY 1
#define PRIMO_CLHASH_V23 1
#define PRIMO_CLHASH_EXACT_MULHRS 1
#define CLHASH_ASM_AES_MIX2 0
#define CLHASH_ASM_CASE18_CLMUL 0   /* its inline assembly has SQRDMULH written out */
#define CLHASH_ASM_XOR_LOW32 0
#define CLHASH_ASM_CASE18_FIXEDCOUNT 0
#define CLHASH_ASM_CASE18_MASK_PTRS 0
#define PRIMO_CLHASH_COMPUTED_GOTO 0

#include "clhash_native.c"
