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
// The EXACT single-nonce CLHash: the portable (no-asm) body with mulhrs
// computed as x86's PMULHRSW computes it in every lane, including the one
// pair (-32768 x -32768) where the SQRDMULH of the scanning entries saturates
// (CLHASH_MULHRS in include/clhash_native.h). One entry,
// verusclhash_port2_2_native_exact; verus.cpp re-checks a share with it
// before submitting. Never a scan entry: it is slower by three vector
// operations per mulhrs.
#define CLHASH_SYM_SUFFIX _exact
#define CLHASH_X1_ONLY 1
#define PRIMO_CLHASH_EXACT_MULHRS 1
#define CLHASH_ASM_AES_MIX2 0
#define CLHASH_ASM_CASE18_CLMUL 0   /* its inline assembly has SQRDMULH written out */
#define CLHASH_ASM_XOR_LOW32 0
#define CLHASH_ASM_CASE18_FIXEDCOUNT 0
#define CLHASH_ASM_CASE18_MASK_PTRS 0
#define PRIMO_CLHASH_COMPUTED_GOTO 0

#include "clhash_native.c"
