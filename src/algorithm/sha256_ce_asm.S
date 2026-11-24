/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 PrimoLab (primolab.dev)
 * Part of Primo ARM Miner. Additional terms under section 7 of the GNU GPL
 * version 3 apply to this file: see the NOTICE file.
 */
/*
 * sha256_ce_asm.S - Hand-tuned dual-nonce SHA256d for ARMv8 crypto extensions
 *
 * Performs complete SHA256d (double SHA256) for two nonces simultaneously,
 * with optimal instruction interleaving to hide pipeline latency.
 *
 * On Cortex-A76: sha256h has 4-cycle latency, V0-only execution.
 * On Cortex-A55: sha256h has 4-cycle latency, in-order pipeline.
 * Interleaving two independent hashes fills the latency gaps.
 *
 * Zero memcpy between passes: pass 1 output stays in registers and
 * feeds directly into pass 2 as message words.
 *
 * Only the work the scan needs (2026-10-21, measured +8.7% all-core RK3588,
 * +12.8..15.2% on A53/A55/Kryo Silver/Mongoose M2 cores):
 *  - every vector register used is caller-saved: no stack spill;
 *  - only state words 4-7 of the result are finished (the prefilter reads
 *    word 7; the caller re-hashes a candidate in full), so pass 2's last
 *    SHA256H is dropped — words 0-3 of the output are NOT the hash;
 *  - the message-schedule SU0s that read only zero padding words are
 *    dropped (sigma0(0) = 0), and the groups whose words are all padding use
 *    W+K pre-added in the K table (offsets 256..319), so their ADDs go;
 *    this assumes the W1 template and W2_pad the scan builds (W1[4..15] =
 *    0x80000000, 0 x10, 0x280; W2_pad = 0x80000000, 0 x6, 0x100).
 * sha256_ce_asm_ref.S keeps the previous kernel (full output) for the
 * PRIMO_SHA256D_REF=1 A/B.
 *
 * uint64_t sha256d_dual_asm(
 *     const uint32_t midstate[8],     // x0
 *     const uint32_t W1_template[16], // x1
 *     const uint32_t x2_arg[8],       // x2: the precomputed round-4 state `pre`
 *                                     //     (SHA256D_PRE=1, this build); the
 *                                     //     pass-2 padding words W2_pad in the
 *                                     //     _nopre build
 *     uint32_t nonceA,                // w3
 *     uint32_t nonceB                 // w4
 * );
 * returns state word 7 of nonce A in bits 0-31 and of nonce B in bits 32-63
 * (the raw big-endian state words, what the prefilter reads); nothing stored.
 */

    .arch armv8.2-a+crypto

/* Two builds of this file (2026-10-24): SHA256D_PRE=1 (default, this TU)
 * starts pass 1 at round 4 from a precomputed state (`pre`, see
 * sha256d_pre_rounds in sha256_neon.c) and builds pass 2's padding in
 * registers; SHA256D_PRE=0 (sha256_ce_asm_nopre.S, symbols *_nopre) is the
 * previous kernel, which runs rounds 0-3 per nonce from the midstate and
 * takes W2_pad in x2. The scan picks one per core (Mongoose M1/M2 keep the
 * previous kernel; sha256d_pre_for_current_cpu). The tables below are
 * emitted by the default build only and shared by both. */
#ifndef SHA256D_PRE
#define SHA256D_PRE 1
#endif
#if SHA256D_PRE
#define SHA256D_SYM(name) name
#else
#define SHA256D_SYM(name) name##_nopre
#endif

/* One pair: nonce A in w3, nonce B in w4, permanent values in v24-v29, K in x7.
 * Leaves state words 4-7 (after feed-forward) in v1 (A) and v7 (B). */
.macro sha256d_pair_body
    /* ============================================================
     * PASS 1: SHA256(block2) with midstate as initial state
     * ============================================================ */

    /* Load W1 template for nonce A */
    ld1     {v2.4s, v3.4s, v4.4s, v5.4s}, [x1]

    /* Copy for nonce B */
    mov     v18.16b, v2.16b
    mov     v19.16b, v3.16b
    mov     v20.16b, v4.16b
    mov     v21.16b, v5.16b

    /* Set nonces: word [3] of MSG0 */
    mov     v2.s[3], w3                     /* A nonce */
    mov     v18.s[3], w4                     /* B nonce */

#if SHA256D_PRE
    /* ---- Rounds 0-3: precomputed ----
     * Rounds 0-2 do not see the nonce, and the nonce (W3) enters round 3
     * additively on a and e only: the state after round 3 is P (rounds 0-3
     * run once per scan with W3 = 0, resident in v28/v29) plus the nonce in
     * lane 0 of both halves. The message schedule still uses the real W3. */
    fmov    s22, w3                         /* (nonceA, 0, 0, 0) */
    fmov    s30, w4                         /* (nonceB, 0, 0, 0) */
    ldr     q17, [x7, #256]                 /* W[4..7]+K[4..7]: W4..7 = padding, constant */
    add     v0.4s, v28.4s, v22.4s           /* STATE0_A */
    add     v1.4s, v29.4s, v22.4s           /* STATE1_A */
    add     v6.4s, v28.4s, v30.4s           /* STATE0_B */
    add     v7.4s, v29.4s, v30.4s           /* STATE1_B */
    sha256su0 v2.4s, v3.4s
    sha256su0 v18.4s, v19.4s
#else
    /* Init states from midstate */
    mov     v0.16b, v24.16b                 /* STATE0_A */
    mov     v1.16b, v25.16b                 /* STATE1_A */
    mov     v6.16b, v24.16b                 /* STATE0_B */
    mov     v7.16b, v25.16b                 /* STATE1_B */

    /* ---- Rounds 0-3 ---- */
    ldr     q16, [x7, #0]                   /* K[0..3] */
    ldr     q17, [x7, #256]                 /* W[4..7]+K[4..7]: W4..7 = padding, constant */

    /* A: round prep */
    add     v22.4s, v2.4s, v16.4s           /* TMP_A = MSG0_A + K[0..3] */
    sha256su0 v2.4s, v3.4s                  /* A: msg schedule su0 */

    /* B: round prep (fills A's crypto latency) */
    add     v30.4s, v18.4s, v16.4s           /* TMP_B = MSG0_B + K[0..3] */
    sha256su0 v18.4s, v19.4s                  /* B: msg schedule su0 */

    /* A: hash compression */
    sha256h   q0, q1, v22.4s
    sha256h2  q1, q24, v22.4s       /* v0 still = midstate */

    /* B: hash compression */
    sha256h   q6, q7, v30.4s
    sha256h2  q7, q24, v30.4s       /* v6 still = midstate */

    /* A+B: complete message schedule */
#endif
    sha256su1 v2.4s, v4.4s, v5.4s
    sha256su1 v18.4s, v20.4s, v21.4s

    /* ---- Rounds 4-7 ---- */
    ldr     q16, [x7, #32]                  /* K[8..11]: W8..11 = 0, used as is */

    mov     v23.16b, v0.16b
    /* sha256su0 v3.4s, v4.4s omitted: it reads only zero padding words, sigma0(0)=0 */

    mov     v31.16b, v6.16b
    /* sha256su0 v19.4s, v20.4s omitted: it reads only zero padding words, sigma0(0)=0 */

    sha256h   q0, q1, v17.4s
    sha256h2  q1, q23, v17.4s

    sha256h   q6, q7, v17.4s
    sha256h2  q7, q31, v17.4s

    sha256su1 v3.4s, v5.4s, v2.4s
    sha256su1 v19.4s, v21.4s, v18.4s

    /* ---- Rounds 8-11 ---- */
    ldr     q17, [x7, #272]                 /* W[12..15]+K[12..15]: padding + length, constant */

    mov     v23.16b, v0.16b
    /* sha256su0 v4.4s, v5.4s omitted: it reads only zero padding words, sigma0(0)=0 */

    mov     v31.16b, v6.16b
    /* sha256su0 v20.4s, v21.4s omitted: it reads only zero padding words, sigma0(0)=0 */

    sha256h   q0, q1, v16.4s
    sha256h2  q1, q23, v16.4s

    sha256h   q6, q7, v16.4s
    sha256h2  q7, q31, v16.4s

    sha256su1 v4.4s, v2.4s, v3.4s
    sha256su1 v20.4s, v18.4s, v19.4s

    /* ---- Rounds 12-15 ---- */
    ldr     q16, [x7, #64]                  /* K[16..19] */

    mov     v23.16b, v0.16b
    sha256su0 v5.4s, v2.4s

    mov     v31.16b, v6.16b
    sha256su0 v21.4s, v18.4s

    sha256h   q0, q1, v17.4s
    sha256h2  q1, q23, v17.4s

    sha256h   q6, q7, v17.4s
    sha256h2  q7, q31, v17.4s

    sha256su1 v5.4s, v3.4s, v4.4s
    sha256su1 v21.4s, v19.4s, v20.4s

    /* ---- Rounds 16-19 ---- */
    ldr     q17, [x7, #80]                  /* K[20..23] */

    add     v22.4s, v2.4s, v16.4s
    mov     v23.16b, v0.16b
    sha256su0 v2.4s, v3.4s

    add     v30.4s, v18.4s, v16.4s
    mov     v31.16b, v6.16b
    sha256su0 v18.4s, v19.4s

    sha256h   q0, q1, v22.4s
    sha256h2  q1, q23, v22.4s

    sha256h   q6, q7, v30.4s
    sha256h2  q7, q31, v30.4s

    sha256su1 v2.4s, v4.4s, v5.4s
    sha256su1 v18.4s, v20.4s, v21.4s

    /* ---- Rounds 20-23 ---- */
    ldr     q16, [x7, #96]                  /* K[24..27] */

    add     v22.4s, v3.4s, v17.4s
    mov     v23.16b, v0.16b
    sha256su0 v3.4s, v4.4s

    add     v30.4s, v19.4s, v17.4s
    mov     v31.16b, v6.16b
    sha256su0 v19.4s, v20.4s

    sha256h   q0, q1, v22.4s
    sha256h2  q1, q23, v22.4s

    sha256h   q6, q7, v30.4s
    sha256h2  q7, q31, v30.4s

    sha256su1 v3.4s, v5.4s, v2.4s
    sha256su1 v19.4s, v21.4s, v18.4s

    /* ---- Rounds 24-27 ---- */
    ldr     q17, [x7, #112]                 /* K[28..31] */

    add     v22.4s, v4.4s, v16.4s
    mov     v23.16b, v0.16b
    sha256su0 v4.4s, v5.4s

    add     v30.4s, v20.4s, v16.4s
    mov     v31.16b, v6.16b
    sha256su0 v20.4s, v21.4s

    sha256h   q0, q1, v22.4s
    sha256h2  q1, q23, v22.4s

    sha256h   q6, q7, v30.4s
    sha256h2  q7, q31, v30.4s

    sha256su1 v4.4s, v2.4s, v3.4s
    sha256su1 v20.4s, v18.4s, v19.4s

    /* ---- Rounds 28-31 ---- */
    ldr     q16, [x7, #128]                 /* K[32..35] */

    add     v22.4s, v5.4s, v17.4s
    mov     v23.16b, v0.16b
    sha256su0 v5.4s, v2.4s

    add     v30.4s, v21.4s, v17.4s
    mov     v31.16b, v6.16b
    sha256su0 v21.4s, v18.4s

    sha256h   q0, q1, v22.4s
    sha256h2  q1, q23, v22.4s

    sha256h   q6, q7, v30.4s
    sha256h2  q7, q31, v30.4s

    sha256su1 v5.4s, v3.4s, v4.4s
    sha256su1 v21.4s, v19.4s, v20.4s

    /* ---- Rounds 32-35 ---- */
    ldr     q17, [x7, #144]                 /* K[36..39] */

    add     v22.4s, v2.4s, v16.4s
    mov     v23.16b, v0.16b
    sha256su0 v2.4s, v3.4s

    add     v30.4s, v18.4s, v16.4s
    mov     v31.16b, v6.16b
    sha256su0 v18.4s, v19.4s

    sha256h   q0, q1, v22.4s
    sha256h2  q1, q23, v22.4s

    sha256h   q6, q7, v30.4s
    sha256h2  q7, q31, v30.4s

    sha256su1 v2.4s, v4.4s, v5.4s
    sha256su1 v18.4s, v20.4s, v21.4s

    /* ---- Rounds 36-39 ---- */
    ldr     q16, [x7, #160]                 /* K[40..43] */

    add     v22.4s, v3.4s, v17.4s
    mov     v23.16b, v0.16b
    sha256su0 v3.4s, v4.4s

    add     v30.4s, v19.4s, v17.4s
    mov     v31.16b, v6.16b
    sha256su0 v19.4s, v20.4s

    sha256h   q0, q1, v22.4s
    sha256h2  q1, q23, v22.4s

    sha256h   q6, q7, v30.4s
    sha256h2  q7, q31, v30.4s

    sha256su1 v3.4s, v5.4s, v2.4s
    sha256su1 v19.4s, v21.4s, v18.4s

    /* ---- Rounds 40-43 ---- */
    ldr     q17, [x7, #176]                 /* K[44..47] */

    add     v22.4s, v4.4s, v16.4s
    mov     v23.16b, v0.16b
    sha256su0 v4.4s, v5.4s

    add     v30.4s, v20.4s, v16.4s
    mov     v31.16b, v6.16b
    sha256su0 v20.4s, v21.4s

    sha256h   q0, q1, v22.4s
    sha256h2  q1, q23, v22.4s

    sha256h   q6, q7, v30.4s
    sha256h2  q7, q31, v30.4s

    sha256su1 v4.4s, v2.4s, v3.4s
    sha256su1 v20.4s, v18.4s, v19.4s

    /* ---- Rounds 44-47 ---- */
    ldr     q16, [x7, #192]                 /* K[48..51] */

    add     v22.4s, v5.4s, v17.4s
    mov     v23.16b, v0.16b
    sha256su0 v5.4s, v2.4s

    add     v30.4s, v21.4s, v17.4s
    mov     v31.16b, v6.16b
    sha256su0 v21.4s, v18.4s

    sha256h   q0, q1, v22.4s
    sha256h2  q1, q23, v22.4s

    sha256h   q6, q7, v30.4s
    sha256h2  q7, q31, v30.4s

    sha256su1 v5.4s, v3.4s, v4.4s
    sha256su1 v21.4s, v19.4s, v20.4s

    /* ---- Rounds 48-51 (no more message schedule) ---- */
    ldr     q17, [x7, #208]                 /* K[52..55] */

    add     v22.4s, v2.4s, v16.4s
    mov     v23.16b, v0.16b

    add     v30.4s, v18.4s, v16.4s
    mov     v31.16b, v6.16b

    sha256h   q0, q1, v22.4s
    sha256h2  q1, q23, v22.4s

    sha256h   q6, q7, v30.4s
    sha256h2  q7, q31, v30.4s

    /* ---- Rounds 52-55 ---- */
    ldr     q16, [x7, #224]                 /* K[56..59] */

    add     v22.4s, v3.4s, v17.4s
    mov     v23.16b, v0.16b

    add     v30.4s, v19.4s, v17.4s
    mov     v31.16b, v6.16b

    sha256h   q0, q1, v22.4s
    sha256h2  q1, q23, v22.4s

    sha256h   q6, q7, v30.4s
    sha256h2  q7, q31, v30.4s

    /* ---- Rounds 56-59 ---- */
    ldr     q17, [x7, #240]                 /* K[60..63] */

    add     v22.4s, v4.4s, v16.4s
    mov     v23.16b, v0.16b

    add     v30.4s, v20.4s, v16.4s
    mov     v31.16b, v6.16b

    sha256h   q0, q1, v22.4s
    sha256h2  q1, q23, v22.4s

    sha256h   q6, q7, v30.4s
    sha256h2  q7, q31, v30.4s

    /* ---- Rounds 60-63 ---- */
    add     v22.4s, v5.4s, v17.4s
    mov     v23.16b, v0.16b

    add     v30.4s, v21.4s, v17.4s
    mov     v31.16b, v6.16b

    sha256h   q0, q1, v22.4s
    sha256h2  q1, q23, v22.4s

    sha256h   q6, q7, v30.4s
    sha256h2  q7, q31, v30.4s

    /* Pass 1 finalize: state += midstate, written straight into pass 2's
     * message registers (MSG0/MSG1 of each nonce) */
    add     v2.4s, v0.4s, v24.4s
    add     v3.4s, v1.4s, v25.4s
    add     v18.4s, v6.4s, v24.4s
    add     v19.4s, v7.4s, v25.4s

    /* ============================================================
     * PASS 2: SHA256(pass1_output) with H256_INIT
     * Register-to-register transfer - NO memcpy!
     *
     * Pass 1 output (v0,v1 for A; v6,v7 for B) becomes
     * message words for pass 2.
     * MSG0 = state[0..3], MSG1 = state[4..7]
     * MSG2 = W2_pad[0..3], MSG3 = W2_pad[4..7]
     * ============================================================ */

#if SHA256D_PRE
    /* A messages: pass 1 output + padding */
    fmov    d4, x8                          /* MSG2_A = W2_pad[0..3] = 0x80000000, 0, 0, 0 */
    movi    v5.2d, #0
    mov     v5.s[3], w9                     /* MSG3_A = W2_pad[4..7] = 0, 0, 0, 0x100 */

    /* B messages: pass 1 output + padding */
    mov     v20.16b, v4.16b                 /* MSG2_B */
    mov     v21.16b, v5.16b                 /* MSG3_B */
#else
    /* A messages: pass 1 output + padding */
    mov     v4.16b, v28.16b                 /* MSG2_A = W2_pad[0..3] */
    mov     v5.16b, v29.16b                 /* MSG3_A = W2_pad[4..7] */

    /* B messages: pass 1 output + padding */
    mov     v20.16b, v28.16b                /* MSG2_B = W2_pad[0..3] */
    mov     v21.16b, v29.16b                /* MSG3_B = W2_pad[4..7] */
#endif

    /* Init states from H256_INIT */
    mov     v0.16b, v26.16b                 /* STATE0_A */
    mov     v1.16b, v27.16b                 /* STATE1_A */
    mov     v6.16b, v26.16b                 /* STATE0_B */
    mov     v7.16b, v27.16b                 /* STATE1_B */

    /* ---- Pass 2: Rounds 0-3 ---- */
    ldr     q16, [x7, #0]
    ldr     q17, [x7, #16]

    add     v22.4s, v2.4s, v16.4s
    sha256su0 v2.4s, v3.4s

    add     v30.4s, v18.4s, v16.4s
    sha256su0 v18.4s, v19.4s

    sha256h   q0, q1, v22.4s
    sha256h2  q1, q26, v22.4s       /* v0 still = H256_INIT */

    sha256h   q6, q7, v30.4s
    sha256h2  q7, q26, v30.4s       /* v6 still = H256_INIT */

    sha256su1 v2.4s, v4.4s, v5.4s
    sha256su1 v18.4s, v20.4s, v21.4s

    /* ---- Pass 2: Rounds 4-7 ---- */
    ldr     q16, [x7, #288]                 /* W[8..11]+K[8..11]: padding, constant */

    add     v22.4s, v3.4s, v17.4s
    mov     v23.16b, v0.16b
    sha256su0 v3.4s, v4.4s

    add     v30.4s, v19.4s, v17.4s
    mov     v31.16b, v6.16b
    sha256su0 v19.4s, v20.4s

    sha256h   q0, q1, v22.4s
    sha256h2  q1, q23, v22.4s

    sha256h   q6, q7, v30.4s
    sha256h2  q7, q31, v30.4s

    sha256su1 v3.4s, v5.4s, v2.4s
    sha256su1 v19.4s, v21.4s, v18.4s

    /* ---- Pass 2: Rounds 8-11 ---- */
    ldr     q17, [x7, #304]                 /* W[12..15]+K[12..15]: padding + length, constant */

    mov     v23.16b, v0.16b
    /* sha256su0 v4.4s, v5.4s omitted: it reads only zero padding words, sigma0(0)=0 */

    mov     v31.16b, v6.16b
    /* sha256su0 v20.4s, v21.4s omitted: it reads only zero padding words, sigma0(0)=0 */

    sha256h   q0, q1, v16.4s
    sha256h2  q1, q23, v16.4s

    sha256h   q6, q7, v16.4s
    sha256h2  q7, q31, v16.4s

    sha256su1 v4.4s, v2.4s, v3.4s
    sha256su1 v20.4s, v18.4s, v19.4s

    /* ---- Pass 2: Rounds 12-15 ---- */
    ldr     q16, [x7, #64]

    mov     v23.16b, v0.16b
    sha256su0 v5.4s, v2.4s

    mov     v31.16b, v6.16b
    sha256su0 v21.4s, v18.4s

    sha256h   q0, q1, v17.4s
    sha256h2  q1, q23, v17.4s

    sha256h   q6, q7, v17.4s
    sha256h2  q7, q31, v17.4s

    sha256su1 v5.4s, v3.4s, v4.4s
    sha256su1 v21.4s, v19.4s, v20.4s

    /* ---- Pass 2: Rounds 16-19 ---- */
    ldr     q17, [x7, #80]

    add     v22.4s, v2.4s, v16.4s
    mov     v23.16b, v0.16b
    sha256su0 v2.4s, v3.4s

    add     v30.4s, v18.4s, v16.4s
    mov     v31.16b, v6.16b
    sha256su0 v18.4s, v19.4s

    sha256h   q0, q1, v22.4s
    sha256h2  q1, q23, v22.4s

    sha256h   q6, q7, v30.4s
    sha256h2  q7, q31, v30.4s

    sha256su1 v2.4s, v4.4s, v5.4s
    sha256su1 v18.4s, v20.4s, v21.4s

    /* ---- Pass 2: Rounds 20-23 ---- */
    ldr     q16, [x7, #96]

    add     v22.4s, v3.4s, v17.4s
    mov     v23.16b, v0.16b
    sha256su0 v3.4s, v4.4s

    add     v30.4s, v19.4s, v17.4s
    mov     v31.16b, v6.16b
    sha256su0 v19.4s, v20.4s

    sha256h   q0, q1, v22.4s
    sha256h2  q1, q23, v22.4s

    sha256h   q6, q7, v30.4s
    sha256h2  q7, q31, v30.4s

    sha256su1 v3.4s, v5.4s, v2.4s
    sha256su1 v19.4s, v21.4s, v18.4s

    /* ---- Pass 2: Rounds 24-27 ---- */
    ldr     q17, [x7, #112]

    add     v22.4s, v4.4s, v16.4s
    mov     v23.16b, v0.16b
    sha256su0 v4.4s, v5.4s

    add     v30.4s, v20.4s, v16.4s
    mov     v31.16b, v6.16b
    sha256su0 v20.4s, v21.4s

    sha256h   q0, q1, v22.4s
    sha256h2  q1, q23, v22.4s

    sha256h   q6, q7, v30.4s
    sha256h2  q7, q31, v30.4s

    sha256su1 v4.4s, v2.4s, v3.4s
    sha256su1 v20.4s, v18.4s, v19.4s

    /* ---- Pass 2: Rounds 28-31 ---- */
    ldr     q16, [x7, #128]

    add     v22.4s, v5.4s, v17.4s
    mov     v23.16b, v0.16b
    sha256su0 v5.4s, v2.4s

    add     v30.4s, v21.4s, v17.4s
    mov     v31.16b, v6.16b
    sha256su0 v21.4s, v18.4s

    sha256h   q0, q1, v22.4s
    sha256h2  q1, q23, v22.4s

    sha256h   q6, q7, v30.4s
    sha256h2  q7, q31, v30.4s

    sha256su1 v5.4s, v3.4s, v4.4s
    sha256su1 v21.4s, v19.4s, v20.4s

    /* ---- Pass 2: Rounds 32-35 ---- */
    ldr     q17, [x7, #144]

    add     v22.4s, v2.4s, v16.4s
    mov     v23.16b, v0.16b
    sha256su0 v2.4s, v3.4s

    add     v30.4s, v18.4s, v16.4s
    mov     v31.16b, v6.16b
    sha256su0 v18.4s, v19.4s

    sha256h   q0, q1, v22.4s
    sha256h2  q1, q23, v22.4s

    sha256h   q6, q7, v30.4s
    sha256h2  q7, q31, v30.4s

    sha256su1 v2.4s, v4.4s, v5.4s
    sha256su1 v18.4s, v20.4s, v21.4s

    /* ---- Pass 2: Rounds 36-39 ---- */
    ldr     q16, [x7, #160]

    add     v22.4s, v3.4s, v17.4s
    mov     v23.16b, v0.16b
    sha256su0 v3.4s, v4.4s

    add     v30.4s, v19.4s, v17.4s
    mov     v31.16b, v6.16b
    sha256su0 v19.4s, v20.4s

    sha256h   q0, q1, v22.4s
    sha256h2  q1, q23, v22.4s

    sha256h   q6, q7, v30.4s
    sha256h2  q7, q31, v30.4s

    sha256su1 v3.4s, v5.4s, v2.4s
    sha256su1 v19.4s, v21.4s, v18.4s

    /* ---- Pass 2: Rounds 40-43 ---- */
    ldr     q17, [x7, #176]

    add     v22.4s, v4.4s, v16.4s
    mov     v23.16b, v0.16b
    sha256su0 v4.4s, v5.4s

    add     v30.4s, v20.4s, v16.4s
    mov     v31.16b, v6.16b
    sha256su0 v20.4s, v21.4s

    sha256h   q0, q1, v22.4s
    sha256h2  q1, q23, v22.4s

    sha256h   q6, q7, v30.4s
    sha256h2  q7, q31, v30.4s

    sha256su1 v4.4s, v2.4s, v3.4s
    sha256su1 v20.4s, v18.4s, v19.4s

    /* ---- Pass 2: Rounds 44-47 ---- */
    ldr     q16, [x7, #192]

    add     v22.4s, v5.4s, v17.4s
    mov     v23.16b, v0.16b
    sha256su0 v5.4s, v2.4s

    add     v30.4s, v21.4s, v17.4s
    mov     v31.16b, v6.16b
    sha256su0 v21.4s, v18.4s

    sha256h   q0, q1, v22.4s
    sha256h2  q1, q23, v22.4s

    sha256h   q6, q7, v30.4s
    sha256h2  q7, q31, v30.4s

    sha256su1 v5.4s, v3.4s, v4.4s
    sha256su1 v21.4s, v19.4s, v20.4s

    /* ---- Pass 2: Rounds 48-51 ---- */
    ldr     q17, [x7, #208]

    add     v22.4s, v2.4s, v16.4s
    mov     v23.16b, v0.16b

    add     v30.4s, v18.4s, v16.4s
    mov     v31.16b, v6.16b

    sha256h   q0, q1, v22.4s
    sha256h2  q1, q23, v22.4s

    sha256h   q6, q7, v30.4s
    sha256h2  q7, q31, v30.4s

    /* ---- Pass 2: Rounds 52-55 ---- */
    ldr     q16, [x7, #224]

    add     v22.4s, v3.4s, v17.4s
    mov     v23.16b, v0.16b

    add     v30.4s, v19.4s, v17.4s
    mov     v31.16b, v6.16b

    sha256h   q0, q1, v22.4s
    sha256h2  q1, q23, v22.4s

    sha256h   q6, q7, v30.4s
    sha256h2  q7, q31, v30.4s

    /* ---- Pass 2: Rounds 56-59 ---- */
    ldr     q17, [x7, #240]

    add     v22.4s, v4.4s, v16.4s
    mov     v23.16b, v0.16b

    add     v30.4s, v20.4s, v16.4s
    mov     v31.16b, v6.16b

    sha256h   q0, q1, v22.4s
    sha256h2  q1, q23, v22.4s

    sha256h   q6, q7, v30.4s
    sha256h2  q7, q31, v30.4s

    /* ---- Pass 2: Rounds 60-63 ----
     * Only state words 4-7 (EFGH, from SHA256H2) are finished: the scan's
     * prefilter needs word 7 alone, and a candidate is re-hashed in full by
     * the caller. SHA256H2 reads the PRE-round ABCD, which v0/v6 still hold,
     * so the final SHA256H and its save are dropped. Words 0-3 of the output
     * are NOT the hash. */
    add     v22.4s, v5.4s, v17.4s
    add     v30.4s, v21.4s, v17.4s

    sha256h2  q1, q0, v22.4s
    sha256h2  q7, q6, v30.4s

    /* Pass 2 finalize: state words 4-7 += H256_INIT */
    add     v1.4s, v1.4s, v27.4s
    add     v7.4s, v7.4s, v27.4s

.endm

    .text
    .balign 64
    .global SHA256D_SYM(sha256d_dual_asm)
    .type SHA256D_SYM(sha256d_dual_asm), %function

SHA256D_SYM(sha256d_dual_asm):
    /*
     * Register allocation:
     *
     * Permanent (loaded once, kept across both passes):
     *   v24, v25 = midstate[0..3], midstate[4..7]
     *   v26, v27 = H256_INIT[0..3], H256_INIT[4..7]
     *   v28, v29 = W2_pad[0..3], W2_pad[4..7]
     *   x9, x10  = output pointers (stateA_out/stateB_out)
     *
     * Working (reused for each pass):
     *   v0, v1   = STATE0_A, STATE1_A
     *   v2-v5    = MSG0_A .. MSG3_A
     *   v6, v7   = STATE0_B, STATE1_B
     *   v18-v21  = MSG0_B .. MSG3_B
     *   v22      = TMP_A (MSG+K result)
     *   v23      = DG_SAVE_A (state save for sha256h2)
     *   v30      = TMP_B
     *   v31      = DG_SAVE_B
     *   v16, v17 = K256 constants (current round pair)
     */

    /* Every vector register used is caller-saved (v0-v7, v16-v31): nothing
     * to spill. v8-v15 (callee-saved low halves) are deliberately unused. */


    /* Load permanent values */
    ld1     {v24.4s, v25.4s}, [x0]          /* midstate */
    adrp    x7, K256_asm
    add     x7, x7, :lo12:K256_asm
    adrp    x8, H256_INIT_asm
    add     x8, x8, :lo12:H256_INIT_asm
    ld1     {v26.4s, v27.4s}, [x8]          /* H256_INIT */
#if SHA256D_PRE
    ld1     {v28.4s, v29.4s}, [x2]          /* pre: state after rounds 0-3, nonce 0 */
    mov     x8, #0x80000000                 /* pass-2 padding words, rebuilt per pair */
    mov     w9, #0x100
#else
    ld1     {v28.4s, v29.4s}, [x2]          /* W2_pad */
#endif

    sha256d_pair_body

    /* Return word 7 of each nonce in x0 (A low, B high); nothing is stored */
    mov     w0, v1.s[3]
    mov     w1, v7.s[3]
    orr     x0, x0, x1, lsl #32

    ret

    .size SHA256D_SYM(sha256d_dual_asm), . - SHA256D_SYM(sha256d_dual_asm)


/*
 * uint32_t sha256d_scan_asm(
 *     const uint32_t midstate[8],     // x0
 *     const uint32_t W1_template[16], // x1
 *     const uint32_t W2_pad[8],       // x2
 *     uint32_t nonce,                 // w3: first nonce of the first pair
 *     uint32_t pairs,                 // w4: pairs to scan
 *     uint32_t target7                // w5: the scan's ptarget[7]
 * );
 * Scans `pairs` nonce pairs (nonce, nonce+1), (nonce+2, nonce+3), ... with the
 * permanent values loaded once, and runs the word-7 prefilter itself
 * (bswap(state word 7) <= target7). Returns the number of pairs scanned
 * WITHOUT a candidate: a return below `pairs` means the pair at that index
 * holds one (either nonce) and was not counted; the caller re-hashes it.
 */
    .balign 64
    .global SHA256D_SYM(sha256d_scan_asm)
    .type SHA256D_SYM(sha256d_scan_asm), %function
SHA256D_SYM(sha256d_scan_asm):
    ld1     {v24.4s, v25.4s}, [x0]          /* midstate */
    adrp    x7, K256_asm
    add     x7, x7, :lo12:K256_asm
    adrp    x8, H256_INIT_asm
    add     x8, x8, :lo12:H256_INIT_asm
    ld1     {v26.4s, v27.4s}, [x8]          /* H256_INIT */
#if SHA256D_PRE
    ld1     {v28.4s, v29.4s}, [x2]          /* pre: state after rounds 0-3, nonce 0 */
    mov     x8, #0x80000000                 /* pass-2 padding words, rebuilt per pair */
    mov     w9, #0x100
#else
    ld1     {v28.4s, v29.4s}, [x2]          /* W2_pad */
#endif
    mov     w10, w4                         /* pairs */
    mov     w12, #0                         /* pairs scanned without a candidate */
    cbz     w10, 9f
1:
    add     w4, w3, #1                      /* nonce B */
    sha256d_pair_body
    mov     w13, v1.s[3]
    mov     w14, v7.s[3]
    rev     w13, w13
    rev     w14, w14
    cmp     w13, w5
    b.ls    9f                              /* nonce A is a candidate */
    cmp     w14, w5
    b.ls    9f                              /* nonce B is a candidate */
    add     w3, w3, #2
    add     w12, w12, #1
    cmp     w12, w10
    b.lo    1b
9:
    mov     w0, w12
    ret

    .size SHA256D_SYM(sha256d_scan_asm), . - SHA256D_SYM(sha256d_scan_asm)


/*
 * Data tables
 */
#if SHA256D_PRE
    .section .rodata
    .balign 64

    .global K256_asm
    .type K256_asm, %object
K256_asm:
    .word 0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5  /* rounds 0-3   */
    .word 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5  /* rounds 4-7   */
    .word 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3  /* rounds 8-11  */
    .word 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174  /* rounds 12-15 */
    .word 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc  /* rounds 16-19 */
    .word 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da  /* rounds 20-23 */
    .word 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7  /* rounds 24-27 */
    .word 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967  /* rounds 28-31 */
    .word 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13  /* rounds 32-35 */
    .word 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85  /* rounds 36-39 */
    .word 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3  /* rounds 40-43 */
    .word 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070  /* rounds 44-47 */
    .word 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5  /* rounds 48-51 */
    .word 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3  /* rounds 52-55 */
    .word 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208  /* rounds 56-59 */
    .word 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2  /* rounds 60-63 */
    /* Pre-added W+K for the constant message groups (offsets 256..319):
     * pass 1 W4..7 = 0x80000000,0,0,0 and W12..15 = 0,0,0,0x280 (640-bit
     * length); pass 2 W8..11 = 0x80000000,0,0,0 and W12..15 = 0,0,0,0x100. */
    .word 0xb956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5  /* p1 rounds 4-7   (256) */
    .word 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf3f4  /* p1 rounds 12-15 (272) */
    .word 0x5807aa98, 0x12835b01, 0x243185be, 0x550c7dc3  /* p2 rounds 8-11  (288) */
    .word 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf274  /* p2 rounds 12-15 (304) */
    .size K256_asm, . - K256_asm

    .global H256_INIT_asm
    .type H256_INIT_asm, %object
H256_INIT_asm:
    .word 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a
    .word 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    .size H256_INIT_asm, . - H256_INIT_asm

    /* GNU stack note: no executable stack needed */
#endif /* SHA256D_PRE: the tables */
    .section .note.GNU-stack,"",@progbits
