/*
 * SPDX-License-Identifier: GPL-3.0-or-later AND Apache-2.0
 * Copyright (C) 2026 PrimoLab (primolab.dev), for the changes and
 * additions described below.
 * Part of Primo ARM Miner. Additional terms under section 7 of the GNU GPL
 * version 3 apply to this file: see the NOTICE file.
 */
/*
 * CLHash for VerusHash v2.2 — ARM NEON implementation.
 *
 * The hashing core is an ARM NEON translation of the Verus CLHash variant:
 *   Copyright (c) 2018 Michael Toutonghi
 *   Distributed under the Apache License 2.0 (see LICENSES/Apache-2.0.txt),
 *   based on CLHash, Copyright (c) 2017, 2018 Daniel Lemire and Owen Kaser
 *   (https://github.com/lemire/clhash).
 * Changes from the original: translated from x86 SSE/sse2neon intrinsics to
 * native ARM NEON/PMULL, plus project-original additions (two-nonce
 * interleaved and fused-dispatch variants, hand-written asm helpers,
 * runtime asm/noasm selection).
 *
 * This file is distributed as part of primo-arm-miner under
 * GPL-3.0-or-later; the Apache-2.0 notice above applies to the translated
 * portions and must be preserved in redistribution.
 */

#include "clhash_native.h"
#include "haraka_native.h"  // For aes_encrypt_round_native()

// This translation unit is compiled twice: as-is it builds the "_asm" variant
// (CLHASH_ASM_* default on); clhash_native_noasm.c #includes it with the suffix
// set to _noasm and the CLHASH_ASM_* macros forced to 0. See clhash_native.h.
#ifndef CLHASH_SYM_SUFFIX
#define CLHASH_SYM_SUFFIX _asm
#define CLHASH_BUILD_A55_ENTRY 1
#endif

// Per-iteration context computed before the case dispatch: selector, the two
// random key slots (journaled for FixKey), and the pbuf/pbsf input pointers.
typedef struct {
    uint64_t selector;
    uint64x2_t *prand;
    uint64x2_t *prandex;
    const uint64x2_t *pbuf;
    const uint64x2_t *pbsf;
} verus_iter_ctx_t;

static inline verus_iter_ctx_t verus_clhash_prologue(uint64x2_t acc,
        uint64x2_t * __restrict randomsource,
        const uint64x2_t * __restrict pbuf_copy,
        uint64_t keyMask,
        uint16_t * __restrict fixrand_slot, uint16_t * __restrict fixrandex_slot,
        uint64x2_t * __restrict g_prand_slot, uint64x2_t * __restrict g_prandex_slot)
    __attribute__((always_inline));
static inline verus_iter_ctx_t verus_clhash_prologue(uint64x2_t acc,
        uint64x2_t * __restrict randomsource,
        const uint64x2_t * __restrict pbuf_copy,
        uint64_t keyMask,
        uint16_t * __restrict fixrand_slot, uint16_t * __restrict fixrandex_slot,
        uint64x2_t * __restrict g_prand_slot, uint64x2_t * __restrict g_prandex_slot)
{
        verus_iter_ctx_t ctx;

        // Extract selector from accumulator (same as portable)
        const uint64_t selector = vgetq_lane_u64(acc, 0);
        const int64_t selector_fudge = selector & 1 ? 1 : -1;

        // Calculate random locations in key (same as portable)
        const uint16_t fixrand_val = (uint16_t)((selector >> 5) & keyMask);
        const uint16_t fixrandex_val = (uint16_t)((selector >> 32) & keyMask);
        *fixrand_slot = fixrand_val;
        *fixrandex_slot = fixrandex_val;

        // Get pointers to random locations.
        // NOTE: prand and prandex CAN alias (fixrand_val == fixrandex_val when
        // selector bits 5..13 equal bits 32..40 — ~6% of hashes hit this on
        // some iteration), so they must NOT be __restrict-qualified.
        ctx.prand = randomsource + fixrand_val;
        ctx.prandex = randomsource + fixrandex_val;

        // CRITICAL FIX: Must store to g_prand/g_prandex for FixKey to work!
        // These arrays hold the original values before modification so FixKey can restore them
        // PERFORMANCE FIX: Use explicit vld1q loads like portable version for better scheduling
        *g_prand_slot = vld1q_u64((uint64_t*)ctx.prand);
        *g_prandex_slot = vld1q_u64((uint64_t*)ctx.prandex);

        // CRITICAL FIX: Use pbuf_copy like portable, NOT original buf!
        // Portable accesses pbuf_copy, not original buf
        // PERFORMANCE: Calculate indices once
        const uint64_t pbuf_idx = selector & 3;
        ctx.pbuf = pbuf_copy + pbuf_idx;
        ctx.pbsf = ctx.pbuf - selector_fudge;
        ctx.selector = selector;

        return ctx;
}

// The same prologue with the neighbour index written as pbuf_idx ^ 1 -- the
// same pointer as pbuf - (odd ? 1 : -1), EOR + ADD instead of TST + CNEG + ADD.
// Used by x1 and plain x2 only: measured Mongoose M3 +1.32%, Cortex-A55 +0.36%
// (both disjoint), A53 +0.68%, unchanged elsewhere. The fused x2f body was 0.4%
// slower with it on the A76, so x2f keeps verus_clhash_prologue above.
static inline verus_iter_ctx_t verus_clhash_prologue_x(uint64x2_t acc,
        uint64x2_t * __restrict randomsource,
        const uint64x2_t * __restrict pbuf_copy,
        uint64_t keyMask,
        uint16_t * __restrict fixrand_slot, uint16_t * __restrict fixrandex_slot,
        uint64x2_t * __restrict g_prand_slot, uint64x2_t * __restrict g_prandex_slot)
    __attribute__((always_inline));
static inline verus_iter_ctx_t verus_clhash_prologue_x(uint64x2_t acc,
        uint64x2_t * __restrict randomsource,
        const uint64x2_t * __restrict pbuf_copy,
        uint64_t keyMask,
        uint16_t * __restrict fixrand_slot, uint16_t * __restrict fixrandex_slot,
        uint64x2_t * __restrict g_prand_slot, uint64x2_t * __restrict g_prandex_slot)
{
        verus_iter_ctx_t ctx;

        // Extract selector from accumulator (same as portable)
        const uint64_t selector = vgetq_lane_u64(acc, 0);

        // Calculate random locations in key (same as portable)
        const uint16_t fixrand_val = (uint16_t)((selector >> 5) & keyMask);
        const uint16_t fixrandex_val = (uint16_t)((selector >> 32) & keyMask);
        *fixrand_slot = fixrand_val;
        *fixrandex_slot = fixrandex_val;

        // Get pointers to random locations.
        // NOTE: prand and prandex CAN alias (fixrand_val == fixrandex_val when
        // selector bits 5..13 equal bits 32..40 — ~6% of hashes hit this on
        // some iteration), so they must NOT be __restrict-qualified.
        ctx.prand = randomsource + fixrand_val;
        ctx.prandex = randomsource + fixrandex_val;

        // CRITICAL FIX: Must store to g_prand/g_prandex for FixKey to work!
        // These arrays hold the original values before modification so FixKey can restore them
        // PERFORMANCE FIX: Use explicit vld1q loads like portable version for better scheduling
        *g_prand_slot = vld1q_u64((uint64_t*)ctx.prand);
        *g_prandex_slot = vld1q_u64((uint64_t*)ctx.prandex);

        // CRITICAL FIX: Use pbuf_copy like portable, NOT original buf!
        // Portable accesses pbuf_copy, not original buf
        // PERFORMANCE: Calculate indices once
        const uint64_t pbuf_idx = selector & 3;
        ctx.pbuf = pbuf_copy + pbuf_idx;
        ctx.pbsf = pbuf_copy + (pbuf_idx ^ 1);   /* == pbuf - (odd ? 1 : -1) */
        ctx.selector = selector;

        return ctx;
}

// VerusHash 2.3 needs *prand ^ *prandex as they stand after the case body.
// The case bodies hand it over in a register (V23_SET: the value stored to
// prand, the value stored to prandex) instead of the step re-reading both
// slots; when the two are one slot the step uses 0, which is what the two
// reads would give. In the v2.2 builds these expand to nothing.
#if defined(PRIMO_CLHASH_V23) && PRIMO_CLHASH_V23
// V23_SET(late, a, b): *prand ^ *prandex == late ^ a ^ b, where late is the
// operand the case computes LAST (a mulhrs result, or acc in case 0x18) and
// a, b are ready earlier. The step's first XOR term (K1, the buffer lanes)
// is folded into the early part, so one EOR separates the late operand
// from the step's first multiply.
#define V23_PARAM , uint64x2_t *v23_x, uint64x2_t v23_k1
#define V23_ARG(p, k1) , (p), (k1)
// The early part goes through an empty asm: without it clang rewrites
// late ^ (a ^ b ^ K1) as (late ^ a) ^ (b ^ K1), reusing the value it stores,
// which puts a second EOR between the mulhrs and the step's multiply.
#define V23_SET(late, a, b) do {                                               \
        uint64x2_t v23_early = veorq_u64(veorq_u64((a), (b)), v23_k1);        \
        __asm__("" : "+w"(v23_early));                                        \
        *v23_x = veorq_u64((late), v23_early);                                \
    } while (0)
#else
#define V23_PARAM
#define V23_ARG(p, k1)
#define V23_SET(late, a, b) do { } while (0)
#endif

// One case body of the CLHash repeat loop. switch_val is a runtime value on
// the classic paths; the fused-dispatch path passes a compile-time constant so
// the switch folds to a straight-line body per fused case.
static inline uint64x2_t verus_clhash_case(uint64_t switch_val, uint64x2_t acc,
        uint64_t selector,
        uint64x2_t *prand, uint64x2_t *prandex,
        const uint64x2_t * __restrict pbuf, const uint64x2_t * __restrict pbsf V23_PARAM)
    __attribute__((always_inline));
static inline uint64x2_t verus_clhash_case(uint64_t switch_val, uint64x2_t acc,
        uint64_t selector,
        uint64x2_t *prand, uint64x2_t *prandex,
        const uint64x2_t * __restrict pbuf, const uint64x2_t * __restrict pbsf V23_PARAM)
{
        // Process switch cases exactly like portable version
        switch (switch_val) {
            case 0: {
                // MATCH PORTABLE CASE 0 EXACTLY!
                const uint64x2_t temp1 = vld1q_u64((uint64_t*)prandex);
                const uint64x2_t temp2 = vld1q_u64((uint64_t*)pbsf);
                const uint64x2_t add1 = veorq_u64(temp1, temp2);
                const uint64x2_t clprod1 = clmul_native(add1, add1, 0x10);
                acc = veorq_u64(clprod1, acc);
                
                // Step 2: tempa1 = mulhrs(acc, temp1)
                // Every mulhrs goes through CLHASH_MULHRS (clhash_native.h):
                // SQRDMULH in the scanning entries, which saturates
                // -32768 x -32768 to 0x7fff where x86's PMULHRSW gives
                // 0x8000 (a few hashes in 10^8 differ; accepted for the
                // scan, see docs/INTERNALS.md "CLHash mulhrs"), and the
                // exact form in clhash_native_exact.c.
                const int16x8_t tempa1 = CLHASH_MULHRS(vreinterpretq_s16_u64(acc), 
                                                       vreinterpretq_s16_u64(temp1));
                
                // Step 3: tempa2 = tempa1 ^ temp1  
                const uint64x2_t tempa2 = veorq_u64(vreinterpretq_u64_s16(tempa1), temp1);
                
                // Step 4: temp12 = *prand
                const uint64x2_t temp12 = vld1q_u64((uint64_t*)prand);
                
                // CRITICAL FIX: Match portable exactly!
                // Step 7: temp12 = *prand (already done above)
                // Step 8: vst1q_u64((uint64_t*)prand, tempa2 (CRITICAL - was wrong before!)
                vst1q_u64((uint64_t*)prand, tempa2);
                
                // Continue with second part of case 0
                const uint64x2_t temp22 = vld1q_u64((uint64_t*)pbuf);
                const uint64x2_t add12 = veorq_u64(temp12, temp22);
                const uint64x2_t clprod12 = clmul_native(add12, add12, 0x10);
                acc = veorq_u64(clprod12, acc);
                
                // Step 9: tempb1 = mulhrs(acc, temp12)
                const int16x8_t tempb1_new = CLHASH_MULHRS(vreinterpretq_s16_u64(acc),
                                                           vreinterpretq_s16_u64(temp12));
                
                // Step 10: vst1q_u64((uint64_t*)prandex, tempb1 ^ temp12 (CRITICAL - match portable exactly!)
                const uint64x2_t tempb2_new = veorq_u64(vreinterpretq_u64_s16(tempb1_new), temp12);
                vst1q_u64((uint64_t*)prandex, tempb2_new);
                V23_SET(vreinterpretq_u64_s16(tempb1_new), temp12, tempa2);
                break;
            }

            case 4: {
                // Case 4: Load temp1 from prand, temp2 from pbuf (exactly like portable)
                const uint64x2_t temp1 = vld1q_u64((uint64_t*)prand);
                const uint64x2_t temp2 = vld1q_u64((uint64_t*)pbuf);
                const uint64x2_t add1 = veorq_u64(temp1, temp2);
                const uint64x2_t clprod1 = clmul_native(add1, add1, 0x10);
                acc = veorq_u64(clprod1, acc);
                const uint64x2_t clprod2 = clmul_native(temp2, temp2, 0x10);
                acc = veorq_u64(clprod2, acc);

                const int16x8_t tempa1 = CLHASH_MULHRS(vreinterpretq_s16_u64(acc),
                                                       vreinterpretq_s16_u64(temp1));
                const uint64x2_t tempa2 = veorq_u64(vreinterpretq_u64_s16(tempa1), temp1);

                const uint64x2_t temp12 = vld1q_u64((uint64_t*)prandex);
                vst1q_u64((uint64_t*)prandex, tempa2);

                // CRITICAL: temp22 loads from pbsf, not pbuf (matches portable Case 4)!
                const uint64x2_t temp22 = vld1q_u64((uint64_t*)pbsf);
                const uint64x2_t add12 = veorq_u64(temp12, temp22);
                acc = veorq_u64(add12, acc);

                const int16x8_t tempb1 = CLHASH_MULHRS(vreinterpretq_s16_u64(acc),
                                                       vreinterpretq_s16_u64(temp12));
                const uint64x2_t tempb2 = veorq_u64(vreinterpretq_u64_s16(tempb1), temp12);
                vst1q_u64((uint64_t*)prand, tempb2);
                V23_SET(vreinterpretq_u64_s16(tempb1), temp12, tempa2);
                break;
            }

            case 8: {
                const uint64x2_t temp1 = vld1q_u64((uint64_t*)prandex);
                const uint64x2_t temp2 = vld1q_u64((uint64_t*)pbuf);
                const uint64x2_t add1 = veorq_u64(temp1, temp2);
                acc = veorq_u64(add1, acc);
                
                const int16x8_t tempa1 = CLHASH_MULHRS(vreinterpretq_s16_u64(acc),
                                                       vreinterpretq_s16_u64(temp1));
                const uint64x2_t tempa2 = veorq_u64(vreinterpretq_u64_s16(tempa1), temp1);
                
                const uint64x2_t temp12 = vld1q_u64((uint64_t*)prand);
                vst1q_u64((uint64_t*)prand, tempa2);
                
                const uint64x2_t temp22 = vld1q_u64((uint64_t*)pbsf);
                const uint64x2_t add12 = veorq_u64(temp12, temp22);
                const uint64x2_t clprod12 = clmul_native(add12, add12, 0x10);
                acc = veorq_u64(clprod12, acc);
                const uint64x2_t clprod22 = clmul_native(temp22, temp22, 0x10);
                acc = veorq_u64(clprod22, acc);
                
                const int16x8_t tempb1 = CLHASH_MULHRS(vreinterpretq_s16_u64(acc),
                                                       vreinterpretq_s16_u64(temp12));
                const uint64x2_t tempb2 = veorq_u64(vreinterpretq_u64_s16(tempb1), temp12);
                vst1q_u64((uint64_t*)prandex, tempb2);
                V23_SET(vreinterpretq_u64_s16(tempb1), temp12, tempa2);
                break;
            }
            
            case 0xc: {
                const uint64x2_t temp1 = vld1q_u64((uint64_t*)prand);
                const uint64x2_t temp2 = vld1q_u64((uint64_t*)pbsf);
                const uint64x2_t add1 = veorq_u64(temp1, temp2);

                // Division operation matching portable version exactly
                // CRITICAL FIX: portable uses int32_t, not uint32_t!
                const int32_t divisor = (uint32_t)selector;

                acc = veorq_u64(add1, acc);

                const int64_t dividend = vgetq_lane_s64(vreinterpretq_s64_u64(acc), 0);
                // CRITICAL: Result can be negative! Must use SIGNED int32_t, not unsigned uint32_t!
                const int32_t modulo_result = (int32_t)(dividend % divisor);
                acc = xor_low32_lane_native_asm(acc, (uint32_t)modulo_result);
                
                const int16x8_t tempa1 = CLHASH_MULHRS(vreinterpretq_s16_u64(acc),
                                                       vreinterpretq_s16_u64(temp1));
                const uint64x2_t tempa2 = veorq_u64(vreinterpretq_u64_s16(tempa1), temp1);

                // Branch based on dividend parity (same as portable)
                if (dividend & 1) {
                    const uint64x2_t temp12 = vld1q_u64((uint64_t*)prandex);
                    vst1q_u64((uint64_t*)prandex, tempa2);

                    const uint64x2_t temp22 = vld1q_u64((uint64_t*)pbuf);
                    const uint64x2_t add12 = veorq_u64(temp12, temp22);
                    const uint64x2_t clprod12 = clmul_native(add12, add12, 0x10);
                    acc = veorq_u64(clprod12, acc);
                    const uint64x2_t clprod22 = clmul_native(temp22, temp22, 0x10);
                    acc = veorq_u64(clprod22, acc);

                    const int16x8_t tempb1 = CLHASH_MULHRS(vreinterpretq_s16_u64(acc),
                                                           vreinterpretq_s16_u64(temp12));
                    const uint64x2_t tempb2 = veorq_u64(vreinterpretq_u64_s16(tempb1), temp12);
                    vst1q_u64((uint64_t*)prand, tempb2);
                    V23_SET(vreinterpretq_u64_s16(tempb1), temp12, tempa2);
                } else {
                    /* VerusCoin order: load prandex, store prandex, then
                     * prand -- see the slot-collision note at case 0x14 */
                    const uint64x2_t tempb3 = vld1q_u64((uint64_t*)prandex);
                    vst1q_u64((uint64_t*)prandex, tempa2);
                    vst1q_u64((uint64_t*)prand, tempb3);
                    V23_SET(vreinterpretq_u64_s16(tempa1), temp1, tempb3);
                    const uint64x2_t tempb4 = vld1q_u64((uint64_t*)pbuf);
                    acc = veorq_u64(tempb4, acc);
                }
                break;
            }

            case 0x10: {
                const uint8x16_t *rc = (const uint8x16_t *)prand;
                uint64x2_t temp1 = vld1q_u64((const uint64_t*)pbsf);
                uint64x2_t temp2 = vld1q_u64((const uint64_t*)pbuf);

                aes_rounds_4_native(&temp1, &temp2, rc, 0);
                mix2_emu_simple_native(&temp1, &temp2);
                aes_rounds_4_native(&temp1, &temp2, rc, 1);
                mix2_emu_simple_native(&temp1, &temp2);
                aes_rounds_4_native(&temp1, &temp2, rc, 2);
                mix2_emu_simple_native(&temp1, &temp2);

                acc = veorq_u64(acc, temp1);
                acc = veorq_u64(acc, temp2);

                const uint64x2_t tempa1 = vld1q_u64((const uint64_t *)prand);
                const int16x8_t tempa2 = CLHASH_MULHRS(vreinterpretq_s16_u64(acc), vreinterpretq_s16_u64(tempa1));
                /* VerusCoin order (see case 0x14) */
                const uint64x2_t tempa4 = vld1q_u64((const uint64_t *)prandex);
                const uint64x2_t tempa5 = veorq_u64(tempa1, vreinterpretq_u64_s16(tempa2));
                vst1q_u64((uint64_t *)prandex, tempa5);
                vst1q_u64((uint64_t *)prand, tempa4);
                V23_SET(vreinterpretq_u64_s16(tempa2), tempa1, tempa4);
                break;
            }

            case 0x14: {
                // CRITICAL BUG FIX: Case 0x14 uses complex 8-iteration loop, not simple operations!
                // Must match portable exactly: unrolled 8-iteration loop with conditional logic
                int64_t rounds = selector >> 61;  // loop randomly between 1 and 8 times
                uint64x2_t *rc = prand;
                uint64_t aesround = 0;
                uint64x2_t onekey;

                // 8-iteration unrolled loop matching portable exactly
#pragma clang loop unroll(full)
                for (uint64_t count = 8; count--; ) {
                    if (rounds >= 0) {
                        onekey = *rc++;
                        const uint64x2_t * __restrict sel_cl = (rounds & 1) ? pbuf : pbsf;
                        const uint64x2_t * __restrict sel_aes = (rounds & 1) ? pbsf : pbuf;

                        if (selector & (0x10000000L << rounds)) {
                            // CLHash path
                            const uint64x2_t temp2 = *sel_cl;
                            const uint64x2_t add1 = veorq_u64(onekey, temp2);
                            const uint64x2_t clprod1 = clmul_native(add1, add1, 0x10);
                            acc = veorq_u64(clprod1, acc);
                        } else {
                            // AES path
                            uint64x2_t temp2 = *sel_aes;
                            const uint64_t round_block = aesround++;

                            const uint8x16_t *rk = ((const uint8x16_t*)rc) + (round_block << 2);
                            const uint64x2_t mixxor = aes_rounds_4_mix2_xor_native_asm(onekey, temp2, rk);
                            acc = veorq_u64(acc, mixxor);
                        }
                        rounds--;
                    }
                }
                
                // Final swap, in VerusCoin's order (verus_clhash.cpp and
                // verus_clhash_portable.cpp, __verusclmulwithoutreduction64-
                // alignedrepeat_sv2_2): load prandex, store prandex, THEN
                // store prand. The order only matters when the selector picks
                // the same key slot twice (prand == prandex, 1 in 512 rounds):
                // the slot must end up holding its ORIGINAL value. The ARM
                // ccminer portable this was ported from stores prand first,
                // which leaves the new value instead -- wrong for 0.39% of all
                // VerusHash outputs (measured against an independent port of
                // the VerusCoin code), the "normal" ~0.4% low-difficulty rejects.
                // Same fix in case 0x10 and the even branch of case 0x0c.
                const uint64x2_t tempa1 = vld1q_u64((uint64_t*)prand);
                const int16x8_t tempa2 = CLHASH_MULHRS(vreinterpretq_s16_u64(acc), 
                                                       vreinterpretq_s16_u64(tempa1));
                const uint64x2_t tempa4 = vld1q_u64((uint64_t*)prandex);
                const uint64x2_t tempa5 = veorq_u64(tempa1, vreinterpretq_u64_s16(tempa2));
                vst1q_u64((uint64_t*)prandex, tempa5);
                vst1q_u64((uint64_t*)prand, tempa4);
                V23_SET(vreinterpretq_u64_s16(tempa2), tempa1, tempa4);
                break;
            }
            
            case 0x18: {
                // CRITICAL BUG FIX: Case 0x18 uses complex 8-iteration loop with division operations!
                // Must match portable exactly: unrolled 8-iteration loop with conditional division/clmul paths
                const int64_t rounds = (int64_t)(selector >> 61);
                uint64x2_t *rc = prand;
                const uint64x2_t onekey = case18_inner_loop_native_asm(&acc, rc, rounds, selector, pbuf, pbsf);

                // Final operations matching portable EXACTLY
                // Portable lines 1000-1004:
                // const __m128i tempa3 = _mm_load_si128_emu(prandex);
                // const __m128i tempa4 = _mm_xor_si128_emu(tempa3, acc);
                // _mm_store_si128_emu(prandex, onekey);
                // _mm_store_si128_emu(prand, tempa4);
                const uint64x2_t tempa3 = vld1q_u64((uint64_t*)prandex);
                const uint64x2_t tempa4 = veorq_u64(tempa3, acc);
                vst1q_u64((uint64_t*)prandex, onekey);
                vst1q_u64((uint64_t*)prand, tempa4);
                V23_SET(acc, tempa3, onekey);
                break;
            }

            default: {
                // Default case - handles both 0x1c and other unhandled cases
                // Matches portable default case (lines 1007-1028)
                const uint64x2_t temp1 = vld1q_u64((uint64_t*)pbuf);
                const uint64x2_t temp2 = vld1q_u64((uint64_t*)prandex);
                const uint64x2_t add1 = veorq_u64(temp1, temp2);
                const uint64x2_t clprod1 = clmul_native(add1, add1, 0x10);
                acc = veorq_u64(clprod1, acc);
                
                const int16x8_t tempa1 = CLHASH_MULHRS(vreinterpretq_s16_u64(acc), vreinterpretq_s16_u64(temp2));
                const uint64x2_t tempa2 = veorq_u64(vreinterpretq_u64_s16(tempa1), temp2);
                
                const uint64x2_t tempa3 = vld1q_u64((uint64_t*)prand);
                vst1q_u64((uint64_t*)prand, tempa2);
                
                acc = veorq_u64(tempa3, acc);
                const uint64x2_t temp4 = vld1q_u64((uint64_t*)pbsf);
                acc = veorq_u64(temp4, acc);
                const int16x8_t tempb1 = CLHASH_MULHRS(vreinterpretq_s16_u64(acc), vreinterpretq_s16_u64(tempa3));
                const uint64x2_t tempb2 = veorq_u64(vreinterpretq_u64_s16(tempb1), tempa3);
                vst1q_u64((uint64_t*)prandex, tempb2);
                V23_SET(vreinterpretq_u64_s16(tempb1), tempa3, tempa2);
                break;
            }
        }

        return acc;
}

// One iteration of the CLHash repeat loop, factored out so the x2 path can
// interleave two independent accumulator chains through the same case bodies.
// always_inline: this must collapse back into the caller's loop exactly as the
// previous hand-laid loop body did.
// Single-chain iteration that records the mutated slot INDICES but not their
// old values: FixKey restores those from an untouched key copy instead (see
// clhash_native.h). Deliberately a
// separate copy of the prologue rather than a `journal` flag on the shared
// one: routing the two stores through a folded `if (journal_values)` grew the
// fused x2 body by 212 instructions EVEN WHEN THE FLAG WAS FALSE, i.e. it
// perturbed the big-core path this experiment must leave alone. Duplicating
// ~15 lines keeps x2/x2f byte-identical.
static inline uint64x2_t verus_clhash_iter_nojournal(uint64x2_t acc,
        uint64x2_t * __restrict randomsource,
        const uint64x2_t * __restrict pbuf_copy,
        uint64_t keyMask,
        uint16_t * __restrict fixrand_slot, uint16_t * __restrict fixrandex_slot V23_PARAM)
    __attribute__((always_inline));
static inline uint64x2_t verus_clhash_iter_nojournal(uint64x2_t acc,
        uint64x2_t * __restrict randomsource,
        const uint64x2_t * __restrict pbuf_copy,
        uint64_t keyMask,
        uint16_t * __restrict fixrand_slot, uint16_t * __restrict fixrandex_slot V23_PARAM)
{
        const uint64_t selector = vgetq_lane_u64(acc, 0);

        const uint16_t fixrand_val = (uint16_t)((selector >> 5) & keyMask);
        const uint16_t fixrandex_val = (uint16_t)((selector >> 32) & keyMask);
        *fixrand_slot = fixrand_val;
        *fixrandex_slot = fixrandex_val;

        // prand and prandex CAN alias — never __restrict-qualify them.
        uint64x2_t *prand = randomsource + fixrand_val;
        uint64x2_t *prandex = randomsource + fixrandex_val;

        const uint64_t pbuf_idx = selector & 3;
        const uint64x2_t * __restrict pbuf = pbuf_copy + pbuf_idx;
        const uint64x2_t * __restrict pbsf = pbuf_copy + (pbuf_idx ^ 1);   /* see verus_clhash_prologue_x */

        return verus_clhash_case(selector & 0x1c, acc, selector, prand, prandex, pbuf, pbsf V23_ARG(v23_x, v23_k1));
}

static inline uint64x2_t verus_clhash_iter(uint64x2_t acc,
        uint64x2_t * __restrict randomsource,
        const uint64x2_t * __restrict pbuf_copy,
        uint64_t keyMask,
        uint16_t * __restrict fixrand_slot, uint16_t * __restrict fixrandex_slot,
        uint64x2_t * __restrict g_prand_slot, uint64x2_t * __restrict g_prandex_slot V23_PARAM)
    __attribute__((always_inline));
static inline uint64x2_t verus_clhash_iter(uint64x2_t acc,
        uint64x2_t * __restrict randomsource,
        const uint64x2_t * __restrict pbuf_copy,
        uint64_t keyMask,
        uint16_t * __restrict fixrand_slot, uint16_t * __restrict fixrandex_slot,
        uint64x2_t * __restrict g_prand_slot, uint64x2_t * __restrict g_prandex_slot V23_PARAM)
{
        const verus_iter_ctx_t ctx = verus_clhash_prologue_x(acc, randomsource, pbuf_copy,
                keyMask, fixrand_slot, fixrandex_slot, g_prand_slot, g_prandex_slot);
        return verus_clhash_case(ctx.selector & 0x1c, acc, ctx.selector,
                ctx.prand, ctx.prandex, ctx.pbuf, ctx.pbsf V23_ARG(v23_x, v23_k1));
}

// VerusHash 2.3 (solution version 9): one more step at the end of EVERY
// iteration, after the case body has written its two key slots. VerusCoin
// (miketout/VerusCoin dev, src/crypto/verus_clhash.cpp, verusclhash_sv2_2_loop
// with v2_3 set):
//   pi = selector & 3; p, q, px, qx = pbuf_copy[pi], [pi^1], [pi^2], [pi^3]
//   rcst = _mm_set_epi64x(-1, i + 1)          (low = i + 1, high = all ones)
//   addp = p ^ qx ^ *prand ^ *prandex          (the slots AS JUST STORED)
//   clp  = clmul(addp, addp, 0x10);  p2 = p ^ clp ^ rcst
//   addq = q ^ px ^ p2;              clq = clmul(addq, addq, 0x10)
//   acc ^= clp ^ clq ^ rcst
// clmul(x, x, 0x10) is lo(x) * hi(x), the same product clmul_native gives.
// prand and prandex are re-read from memory: they can be the same slot, and
// then both reads must see the case body's LAST store to it.
// Compiled only into the PRIMO_CLHASH_V23 TUs (clhash_native_v23*.c); the
// v2.2 entries are untouched by it.
#if defined(PRIMO_CLHASH_V23) && PRIMO_CLHASH_V23
// Per hash, the step's buffer terms take few values: p ^ qx is b0^b3 for
// pi = 0 or 3 and b1^b2 for pi = 1 or 2; q ^ px ^ p is (b0^b1^b2^b3) ^ b[pi^3]
// (b = pbuf_copy). verus_v23_tables computes them once per hash, so an
// iteration loads one entry of each.
typedef struct {
    uint64x2_t k1[4];   /* p ^ qx      by pi */
    uint64x2_t k2[4];   /* q ^ px ^ p  by pi */
} verus_v23_tables_t;

static inline void verus_v23_tables(verus_v23_tables_t *t, const uint64x2_t *b)
    __attribute__((always_inline));
static inline void verus_v23_tables(verus_v23_tables_t *t, const uint64x2_t *b)
{
        const uint64x2_t a03 = veorq_u64(b[0], b[3]);
        const uint64x2_t a12 = veorq_u64(b[1], b[2]);
        const uint64x2_t all = veorq_u64(a03, a12);
        t->k1[0] = a03; t->k1[1] = a12; t->k1[2] = a12; t->k1[3] = a03;
        for (int pi = 0; pi < 4; pi++)
            t->k2[pi] = veorq_u64(all, b[pi ^ 3]);
}

// The step itself. x = *prand ^ *prandex after the case body (V23_SET), or 0
// when the two are one slot; rcst = {i + 1, all ones}.
// addp = *prand ^ *prandex ^ K1 as V23_SET formed it, or K1 alone when the
// two are one slot (the two reads would cancel); k2r = K2 ^ rcst.
static inline uint64x2_t verus_clhash_v23_step(uint64x2_t acc, uint64x2_t addp, int same_slot,
        uint64x2_t k1, uint64x2_t k2r, uint64x2_t rcst)
    __attribute__((always_inline));
static inline uint64x2_t verus_clhash_v23_step(uint64x2_t acc, uint64x2_t addp, int same_slot,
        uint64x2_t k1, uint64x2_t k2r, uint64x2_t rcst)
{
        if (__builtin_expect(same_slot, 0))
            addp = k1;
        const uint64x2_t clp = clmul_native(addp, addp, 0x10);
        const uint64x2_t addq = veorq_u64(clp, k2r);
        const uint64x2_t clq = clmul_native(addq, addq, 0x10);
        return veorq_u64(veorq_u64(veorq_u64(acc, rcst), clp), clq);
}

// prand and prandex are one slot when selector bits 5.. and 32.. agree under
// the key mask: one EOR with a shift and one TST.
#define VERUS_V23_SAME_SLOT(sel, mask) \
        ((((sel) ^ ((sel) >> 27)) & ((uint64_t)(mask) << 5)) == 0)
#endif

// Core native CLHash implementation matching __verusclmulwithoutreduction64alignedrepeat_port2_2
// Internal to this TU (called only by the x1 entry below), so static — each
// compiled variant gets its own copy, no cross-variant symbol clash.
// Inline the private body into each differently tuned x1 entry. Keep the
// public entries noinline: their boundary is required by the aliasing contract.
static __attribute__((always_inline)) inline uint64x2_t __verusclmulwithoutreduction64alignedrepeat_port2_2_native(uint64x2_t *randomsource, const uint64x2_t buf[4], uint64_t keyMask,
                                                                       uint16_t *__restrict fixrand, uint16_t *__restrict fixrandex,
                                                                       uint64x2_t *g_prand, uint64x2_t *g_prandex) {

    // Create pbuf_copy matching portable version exactly
    const uint64x2_t pbuf_copy[4] = {
        veorq_u64(buf[0], buf[2]),
        veorq_u64(buf[1], buf[3]),
        buf[2],
        buf[3]
    };

    // Initialize accumulator from randomsource + (keyMask + 2)
    uint64x2_t acc = randomsource[keyMask + 2];

    // Main loop - 32 iterations matching portable version exactly
#if defined(PRIMO_CLHASH_V23) && PRIMO_CLHASH_V23
    verus_v23_tables_t v23t;
    verus_v23_tables(&v23t, pbuf_copy);
    uint64x2_t rcst = vcombine_u64(vcreate_u64(0), vcreate_u64(~0ULL));
    const uint64x2_t rcst_step = vcombine_u64(vcreate_u64(1), vcreate_u64(0));
    for (uint64_t i = 0; i < 32; i++) {
        const uint64_t sel = vgetq_lane_u64(acc, 0);
        uint64x2_t x;
        rcst = vaddq_u64(rcst, rcst_step);
        const uint64x2_t k1 = v23t.k1[sel & 3];
        const uint64x2_t k2r = veorq_u64(v23t.k2[sel & 3], rcst);
        acc = verus_clhash_iter_nojournal(acc, randomsource, pbuf_copy, keyMask,
                                          fixrand + i, fixrandex + i V23_ARG(&x, k1));
        acc = verus_clhash_v23_step(acc, x, VERUS_V23_SAME_SLOT(sel, keyMask), k1, k2r, rcst);
    }
#else
    for (uint64_t i = 0; i < 32; i++) {
        acc = verus_clhash_iter_nojournal(acc, randomsource, pbuf_copy, keyMask,
                                          fixrand + i, fixrandex + i);
    }
#endif


    // Return unreduced accumulator (this function should return uint64x2_t)
    // NOTE: 0x10000 constant is applied in the wrapper function, not here
    return acc;
}

// CLHASH_X1_ONLY (clhash_native_exact.c): build the single-nonce entry alone.
#ifndef CLHASH_X1_ONLY
// Two-nonce interleaved CLHash. Runs two fully independent accumulator chains
// (separate key buffers, separate bufs) through the same 32-iteration loop.
// Each chain's iteration is a serial selector->load->pmull->eor latency chain;
// interleaving two of them lets an out-of-order core overlap the stalls of one
// chain with the compute of the other. Each chain's result is bit-identical to
// the single-chain path. Reduction is folded in here so callers get the final
// 64-bit intermediates directly.
__attribute__((noinline))
void CLHASH_X2_SYM(CLHASH_SYM(verusclhash_port2_2_x2_native))(void * __restrict random1, void * __restrict random2,
                                   const unsigned char buf1[64], const unsigned char buf2[64],
                                   uint64_t keyMask,
                                   uint16_t * __restrict fixrand1, uint16_t * __restrict fixrandex1,
                                   uint64x2_t * __restrict g_prand1, uint64x2_t * __restrict g_prandex1,
                                   uint16_t * __restrict fixrand2, uint16_t * __restrict fixrandex2,
                                   uint64x2_t * __restrict g_prand2, uint64x2_t * __restrict g_prandex2,
                                   uint64_t * __restrict result1, uint64_t * __restrict result2) {

    uint64x2_t * __restrict rs1 = (uint64x2_t *)random1;
    uint64x2_t * __restrict rs2 = (uint64x2_t *)random2;
    const uint64x2_t *b1 = (const uint64x2_t *)buf1;
    const uint64x2_t *b2 = (const uint64x2_t *)buf2;

    const uint64x2_t pbuf_copy1[4] = {
        veorq_u64(b1[0], b1[2]),
        veorq_u64(b1[1], b1[3]),
        b1[2],
        b1[3]
    };
    const uint64x2_t pbuf_copy2[4] = {
        veorq_u64(b2[0], b2[2]),
        veorq_u64(b2[1], b2[3]),
        b2[2],
        b2[3]
    };

    uint64x2_t acc1 = rs1[keyMask + 2];
    uint64x2_t acc2 = rs2[keyMask + 2];

#if defined(PRIMO_CLHASH_V23) && PRIMO_CLHASH_V23
    verus_v23_tables_t v23t1, v23t2;
    verus_v23_tables(&v23t1, pbuf_copy1);
    verus_v23_tables(&v23t2, pbuf_copy2);
    uint64x2_t rcst = vcombine_u64(vcreate_u64(0), vcreate_u64(~0ULL));
    const uint64x2_t rcst_step = vcombine_u64(vcreate_u64(1), vcreate_u64(0));
    for (uint64_t i = 0; i < 32; i++) {
        const uint64_t sel1 = vgetq_lane_u64(acc1, 0);
        const uint64_t sel2 = vgetq_lane_u64(acc2, 0);
        uint64x2_t x1, x2;
        rcst = vaddq_u64(rcst, rcst_step);
        const uint64x2_t k11 = v23t1.k1[sel1 & 3], k12 = v23t2.k1[sel2 & 3];
        const uint64x2_t k2r1 = veorq_u64(v23t1.k2[sel1 & 3], rcst);
        const uint64x2_t k2r2 = veorq_u64(v23t2.k2[sel2 & 3], rcst);
        acc1 = verus_clhash_iter(acc1, rs1, pbuf_copy1, keyMask,
                                 fixrand1 + i, fixrandex1 + i,
                                 VERUS_X2_JSLOT_A(g_prand1, i), VERUS_X2_JSLOT_B(g_prandex1, i) V23_ARG(&x1, k11));
        acc2 = verus_clhash_iter(acc2, rs2, pbuf_copy2, keyMask,
                                 fixrand2 + i, fixrandex2 + i,
                                 VERUS_X2_JSLOT_A(g_prand2, i), VERUS_X2_JSLOT_B(g_prandex2, i) V23_ARG(&x2, k12));
        acc1 = verus_clhash_v23_step(acc1, x1, VERUS_V23_SAME_SLOT(sel1, keyMask), k11, k2r1, rcst);
        acc2 = verus_clhash_v23_step(acc2, x2, VERUS_V23_SAME_SLOT(sel2, keyMask), k12, k2r2, rcst);
    }
#else
    for (uint64_t i = 0; i < 32; i++) {
        acc1 = verus_clhash_iter(acc1, rs1, pbuf_copy1, keyMask,
                                 fixrand1 + i, fixrandex1 + i,
                                 VERUS_X2_JSLOT_A(g_prand1, i), VERUS_X2_JSLOT_B(g_prandex1, i));
        acc2 = verus_clhash_iter(acc2, rs2, pbuf_copy2, keyMask,
                                 fixrand2 + i, fixrandex2 + i,
                                 VERUS_X2_JSLOT_A(g_prand2, i), VERUS_X2_JSLOT_B(g_prandex2, i));
    }
#endif


    const uint64x2_t fold = vcombine_u64(vcreate_u64(0x10000), vcreate_u64(0));
    *result1 = precompReduction64_native(veorq_u64(acc1, fold));
    *result2 = precompReduction64_native(veorq_u64(acc2, fold));
}

// Fused-dispatch two-nonce CLHash. Identical work to the x2 path, but both
// chains' case dispatches are fused into ONE 64-way switch on the
// concatenated selector bits. Rationale (perf-counter measured): each chain's
// 3 dispatch bits are cryptographically random, so both per-chain indirect
// branches mispredict nearly every iteration and their flush bubbles
// serialize (~2x11 cycles/iter on A76 — about a third of all Verus cycles).
// One fused dispatch carries the same 6 bits of entropy but pays ONE bubble.
// Cost: 64 stamped case-pair bodies (~37KB of code, exactly 1 indirect br) —
// wins on ARM A75+ front-ends (+6-9%), loses badly on Samsung Mongoose M4
// (-24%), so it is auto-selected per core (verus_use_fused_for_current_cpu
// in verus.cpp); VERUS_FUSE=0/1 forces.
// The 64-way dispatch itself is either the compiler's switch jump table or a
// computed goto over label offsets -- see PRIMO_CLHASH_COMPUTED_GOTO in
// clhash_native.h and the block above the dispatch below.
// noclone: the computed-goto form takes label addresses, and GCC documents
// that those may differ in a cloned copy. Clang does not implement the
// attribute, hence the __has_attribute guard.
__attribute__((noinline))
#if defined(__has_attribute)
#if __has_attribute(noclone)
__attribute__((noclone))
#endif
#endif
void CLHASH_X2_SYM(CLHASH_SYM(verusclhash_port2_2_x2f_native))(void * __restrict random1, void * __restrict random2,
                                    const unsigned char buf1[64], const unsigned char buf2[64],
                                    uint64_t keyMask,
                                    uint16_t * __restrict fixrand1, uint16_t * __restrict fixrandex1,
                                    uint64x2_t * __restrict g_prand1, uint64x2_t * __restrict g_prandex1,
                                    uint16_t * __restrict fixrand2, uint16_t * __restrict fixrandex2,
                                    uint64x2_t * __restrict g_prand2, uint64x2_t * __restrict g_prandex2,
                                    uint64_t * __restrict result1, uint64_t * __restrict result2) {

    uint64x2_t * __restrict rs1 = (uint64x2_t *)random1;
    uint64x2_t * __restrict rs2 = (uint64x2_t *)random2;
    const uint64x2_t *b1 = (const uint64x2_t *)buf1;
    const uint64x2_t *b2 = (const uint64x2_t *)buf2;

    const uint64x2_t pbuf_copy1[4] = {
        veorq_u64(b1[0], b1[2]),
        veorq_u64(b1[1], b1[3]),
        b1[2],
        b1[3]
    };
    const uint64x2_t pbuf_copy2[4] = {
        veorq_u64(b2[0], b2[2]),
        veorq_u64(b2[1], b2[3]),
        b2[2],
        b2[3]
    };

    uint64x2_t acc1 = rs1[keyMask + 2];
    uint64x2_t acc2 = rs2[keyMask + 2];

    // One fused case-pair body. Both verus_clhash_case calls take
    // compile-time-constant case ids, so each stamp folds to straight-line
    // code. The bodies stay duplicated on purpose: sharing or outlining them
    // (case 0x18 in particular) was measured and rejected.
#define VERUS_FUSE_BODY(I, J)                                                  \
            acc1 = verus_clhash_case((uint64_t)(I) << 2, acc1, c1.selector,   \
                    c1.prand, c1.prandex, c1.pbuf, c1.pbsf V23_ARG(&x1, k11));\
            acc2 = verus_clhash_case((uint64_t)(J) << 2, acc2, c2.selector,   \
                    c2.prand, c2.prandex, c2.pbuf, c2.pbsf V23_ARG(&x2, k12));

#if PRIMO_CLHASH_COMPUTED_GOTO
#define VERUS_FUSE_LBL(I, J) vf_case_##I##_##J
#define VERUS_FUSE_CASE(I, J)                                                  \
        VERUS_FUSE_LBL(I, J):                                                  \
            VERUS_FUSE_BODY(I, J)                                              \
            goto vf_case_done;
#define VERUS_FUSE_OFF(I, J)                                                   \
        (int32_t)((const char *)&&VERUS_FUSE_LBL(I, J) -                       \
                  (const char *)&&VERUS_FUSE_LBL(0, 0)),
#define VERUS_FUSE_OFF_ROW(I)                                                  \
        VERUS_FUSE_OFF(I, 0) VERUS_FUSE_OFF(I, 1) VERUS_FUSE_OFF(I, 2)         \
        VERUS_FUSE_OFF(I, 3) VERUS_FUSE_OFF(I, 4) VERUS_FUSE_OFF(I, 5)         \
        VERUS_FUSE_OFF(I, 6) VERUS_FUSE_OFF(I, 7)
    // Label differences are compile-time constants, so the table lands in
    // .rodata. The base is the first case label rather than a separate label
    // at the dispatch site, which would perturb block placement.
    static const int32_t vf_case_off[64] = {
        VERUS_FUSE_OFF_ROW(0) VERUS_FUSE_OFF_ROW(1)
        VERUS_FUSE_OFF_ROW(2) VERUS_FUSE_OFF_ROW(3)
        VERUS_FUSE_OFF_ROW(4) VERUS_FUSE_OFF_ROW(5)
        VERUS_FUSE_OFF_ROW(6) VERUS_FUSE_OFF_ROW(7)
    };
#else
#define VERUS_FUSE_CASE(I, J)                                                  \
        case (((I) << 3) | (J)):                                              \
            VERUS_FUSE_BODY(I, J)                                             \
            break;
#endif
#define VERUS_FUSE_ROW(I)                                                      \
        VERUS_FUSE_CASE(I, 0) VERUS_FUSE_CASE(I, 1) VERUS_FUSE_CASE(I, 2)     \
        VERUS_FUSE_CASE(I, 3) VERUS_FUSE_CASE(I, 4) VERUS_FUSE_CASE(I, 5)     \
        VERUS_FUSE_CASE(I, 6) VERUS_FUSE_CASE(I, 7)

#if defined(PRIMO_CLHASH_V23) && PRIMO_CLHASH_V23
    verus_v23_tables_t v23t1, v23t2;
    verus_v23_tables(&v23t1, pbuf_copy1);
    verus_v23_tables(&v23t2, pbuf_copy2);
    uint64x2_t rcst = vcombine_u64(vcreate_u64(0), vcreate_u64(~0ULL));
    const uint64x2_t rcst_step = vcombine_u64(vcreate_u64(1), vcreate_u64(0));
#endif
    for (uint64_t i = 0; i < 32; i++) {
#if defined(PRIMO_CLHASH_V23) && PRIMO_CLHASH_V23
        uint64x2_t x1, x2;
        rcst = vaddq_u64(rcst, rcst_step);
#endif
        const verus_iter_ctx_t c1 = verus_clhash_prologue(acc1, rs1, pbuf_copy1, keyMask,
                fixrand1 + i, fixrandex1 + i,
                VERUS_X2_JSLOT_A(g_prand1, i), VERUS_X2_JSLOT_B(g_prandex1, i));
        const verus_iter_ctx_t c2 = verus_clhash_prologue(acc2, rs2, pbuf_copy2, keyMask,
                fixrand2 + i, fixrandex2 + i,
                VERUS_X2_JSLOT_A(g_prand2, i), VERUS_X2_JSLOT_B(g_prandex2, i));

#if defined(PRIMO_CLHASH_V23) && PRIMO_CLHASH_V23
        const uint64x2_t k11 = v23t1.k1[c1.selector & 3], k12 = v23t2.k1[c2.selector & 3];
        const uint64x2_t k2r1 = veorq_u64(v23t1.k2[c1.selector & 3], rcst);
        const uint64x2_t k2r2 = veorq_u64(v23t2.k2[c2.selector & 3], rcst);
#endif
        // 6-bit fused dispatch index: chain1's case in bits [5:3], chain2's in [2:0]
        const uint32_t fused = (uint32_t)(((c1.selector & 0x1c) << 1) |
                                          ((c2.selector & 0x1c) >> 2));

#if PRIMO_CLHASH_COMPUTED_GOTO
        // Computed-goto dispatch: the same 64 stamped case-pair bodies, but the
        // branch target is read from a table of signed 32-bit offsets from the
        // first case label instead of the compiler's own jump table. Emits
        // LDRSW + ADD + BR with the table address and label base hoisted out of
        // the 32-round loop (versus the switch's ADR + LDRSW + ADD + BR) and --
        // the larger effect -- changes address-taken block placement. Measured
        // per completed hash on an A76: cycles -2.67%, branch misses -5.12%,
        // L1-I misses -97%, retired instructions +0.55%. It is a code-shape
        // win, NOT an instruction-count win; do not evaluate changes to it by
        // instruction count. +2.72% on 4x A76; A55 is untouched (it runs x1,
        // where the same trick measured -3.5% -- an in-order core cannot hide
        // the hoisted target load).
        // Storing label DIFFERENCES rather than absolute addresses is the form
        // GCC documents for position-independent code, and it keeps the table
        // free of R_AARCH64_RELATIVE relocations (the absolute form added 128).
        goto *(void *)((char *)&&VERUS_FUSE_LBL(0, 0) + vf_case_off[fused]);
        VERUS_FUSE_ROW(0) VERUS_FUSE_ROW(1) VERUS_FUSE_ROW(2) VERUS_FUSE_ROW(3)
        VERUS_FUSE_ROW(4) VERUS_FUSE_ROW(5) VERUS_FUSE_ROW(6) VERUS_FUSE_ROW(7)
vf_case_done: ;
#else
        switch (fused) {
        VERUS_FUSE_ROW(0) VERUS_FUSE_ROW(1) VERUS_FUSE_ROW(2) VERUS_FUSE_ROW(3)
        VERUS_FUSE_ROW(4) VERUS_FUSE_ROW(5) VERUS_FUSE_ROW(6) VERUS_FUSE_ROW(7)
        }
#endif
#if defined(PRIMO_CLHASH_V23) && PRIMO_CLHASH_V23
        acc1 = verus_clhash_v23_step(acc1, x1, c1.prand == c1.prandex, k11, k2r1, rcst);
        acc2 = verus_clhash_v23_step(acc2, x2, c2.prand == c2.prandex, k12, k2r2, rcst);
#endif
    }
#undef VERUS_FUSE_ROW
#undef VERUS_FUSE_CASE
#undef VERUS_FUSE_BODY
#if PRIMO_CLHASH_COMPUTED_GOTO
#undef VERUS_FUSE_OFF_ROW
#undef VERUS_FUSE_OFF
#undef VERUS_FUSE_LBL
#endif

    const uint64x2_t fold = vcombine_u64(vcreate_u64(0x10000), vcreate_u64(0));
    *result1 = precompReduction64_native(veorq_u64(acc1, fold));
    *result2 = precompReduction64_native(veorq_u64(acc2, fold));
}
#endif /* !CLHASH_X1_ONLY */

__attribute__((noinline))
uint64_t CLHASH_X1_SYM(CLHASH_SYM(verusclhash_port2_2_native))(void *random, const unsigned char buf[64], uint64_t keyMask,
                                    uint16_t *__restrict fixrand, uint16_t *__restrict fixrandex,
                                    uint64x2_t *g_prand, uint64x2_t *g_prandex) {

    uint64x2_t *rs64 = (uint64x2_t *)random;
    const uint64x2_t *string = (const uint64x2_t *)buf;

    uint64x2_t acc = __verusclmulwithoutreduction64alignedrepeat_port2_2_native(rs64, string, keyMask, fixrand, fixrandex, g_prand, g_prandex);

    acc = veorq_u64(acc, vcombine_u64(vcreate_u64(0x10000), vcreate_u64(0)));

    return precompReduction64_native(acc);
}

// A55-only scheduling; target("tune=") does not enable a newer instruction ISA.
// Other CPU types and the no-asm correctness reference keep their original entry.
#if defined(CLHASH_BUILD_A55_ENTRY)
#ifndef CLHASH_A55_NAME
#define CLHASH_A55_NAME verusclhash_port2_2_native_a55
#endif
__attribute__((target("tune=cortex-a55")))
__attribute__((noinline))
uint64_t CLHASH_X1_SYM(CLHASH_A55_NAME)(void *random, const unsigned char buf[64], uint64_t keyMask,
                                    uint16_t *__restrict fixrand, uint16_t *__restrict fixrandex,
                                    uint64x2_t *g_prand, uint64x2_t *g_prandex) {

    uint64x2_t *rs64 = (uint64x2_t *)random;
    const uint64x2_t *string = (const uint64x2_t *)buf;

    uint64x2_t acc = __verusclmulwithoutreduction64alignedrepeat_port2_2_native(rs64, string, keyMask, fixrand, fixrandex, g_prand, g_prandex);

    acc = veorq_u64(acc, vcombine_u64(vcreate_u64(0x10000), vcreate_u64(0)));

    return precompReduction64_native(acc);
}

#endif
