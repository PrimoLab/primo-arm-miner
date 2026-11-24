/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 PrimoLab (primolab.dev)
 * Part of Primo ARM Miner. Additional terms under section 7 of the GNU GPL
 * version 3 apply to this file: see the NOTICE file.
 */
/*
 * The previous sha256d kernel (rounds 0-3 per nonce, W2_pad in x2), built
 * from the same source as sha256_ce_asm.S with SHA256D_PRE=0: symbols
 * sha256d_dual_asm_nopre / sha256d_scan_asm_nopre, no tables (the default
 * build emits K256_asm / H256_INIT_asm for both). Mongoose M1/M2 run it;
 * see sha256d_pre_for_current_cpu in sha256_neon.c.
 */
#define SHA256D_PRE 0
#include "sha256_ce_asm.S"
