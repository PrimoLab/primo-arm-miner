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
// VerusHash 2.3 (solution version 9) scan entries: the same x1 / x2 / x2f
// bodies as the _asm build, plus the per-iteration v2.3 step
// (verus_clhash_v23_tail in clhash_native.c). verus.cpp takes these for a job
// whose solution version is 9 or more.
#define CLHASH_SYM_SUFFIX _v23
#define PRIMO_CLHASH_V23 1
// The cortex-a55-tuned x1 entry too, under its own name (the v2.2 one is
// verusclhash_port2_2_native_a55).
#define CLHASH_BUILD_A55_ENTRY 1
#define CLHASH_A55_NAME verusclhash_port2_2_native_v23a55

#include "clhash_native.c"
