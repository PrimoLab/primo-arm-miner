/*
 * SPDX-License-Identifier: GPL-3.0-or-later AND Apache-2.0
 * Copyright (C) 2026 PrimoLab (primolab.dev), for the changes and
 * additions described below.
 * Part of Primo ARM Miner. Additional terms under section 7 of the GNU GPL
 * version 3 apply to this file: see the NOTICE file.
 */
/*
 * CLHash for VerusHash v2.2 — ARM NEON interface and inline helpers.
 * The hashing core is a translation of the Verus CLHash variant,
 * Copyright (c) 2018 Michael Toutonghi (Apache-2.0, see
 * LICENSES/Apache-2.0.txt), based on CLHash, Copyright (c) 2017, 2018
 * Daniel Lemire and Owen Kaser. See src/algorithm/clhash_native.c for the
 * full notice.
 */

#ifndef CLHASH_NATIVE_H_
#define CLHASH_NATIVE_H_

#include <stdint.h>
#include <arm_neon.h>

// Hand-tuned CLHash asm helpers. NOT A76-specific despite the historical name
// (they're standard ARMv8 with bit-exact C fallbacks, net-positive on A76,
// Mongoose M4 and A55). Default on; clhash_native_noasm.c sets them to 0 to
// build the portable C variant. Selected per thread at runtime — see the
// dispatch contract further down and verus_use_asm_for_current_cpu().
#ifndef CLHASH_ASM_AES_MIX2
#define CLHASH_ASM_AES_MIX2 1
#endif

#ifndef CLHASH_ASM_CASE18_CLMUL
#define CLHASH_ASM_CASE18_CLMUL 1
#endif

#ifndef CLHASH_ASM_XOR_LOW32
#define CLHASH_ASM_XOR_LOW32 1
#endif

// CLHash's "mulhrs" (x86 PMULHRSW: (a * b + 0x4000) >> 15 per signed 16-bit
// lane). Every entry that scans computes it with SQRDMULH, which gives the
// same value in every case but one: -32768 x -32768 saturates to 0x7fff where
// PMULHRSW wraps to 0x8000. That lane pair turns up in about 1.1 hashes in
// 10^7, and in about 4 in 10^8 the hash then differs from the chain's
// (measured; see docs/INTERNALS.md, "CLHash mulhrs").
// PRIMO_CLHASH_EXACT_MULHRS (clhash_native_exact.c only) builds the exact
// form: the same SQRDMULH with the one saturated lane flipped back. It costs
// three vector operations per site and is used where a hash is decided for
// good -- the re-check of a share before it is submitted -- never in a scan.
#if defined(PRIMO_CLHASH_EXACT_MULHRS) && PRIMO_CLHASH_EXACT_MULHRS
static inline int16x8_t verus_mulhrs_exact_s16(int16x8_t a, int16x8_t b)
    __attribute__((always_inline));
static inline int16x8_t verus_mulhrs_exact_s16(int16x8_t a, int16x8_t b)
{
    const int16x8_t lowest = vdupq_n_s16(INT16_MIN);
    const uint16x8_t both = vandq_u16(vceqq_s16(a, lowest), vceqq_s16(b, lowest));
    /* 0x7fff ^ 0xffff = 0x8000 in exactly the lanes that saturated */
    return veorq_s16(vqrdmulhq_s16(a, b), vreinterpretq_s16_u16(both));
}
#define CLHASH_MULHRS(a, b) verus_mulhrs_exact_s16((a), (b))
#else
#define CLHASH_MULHRS(a, b) vqrdmulhq_s16((a), (b))
#endif

#ifndef CLHASH_ASM_CASE18_FIXEDCOUNT
#define CLHASH_ASM_CASE18_FIXEDCOUNT 1
#endif

#ifndef CLHASH_ASM_CASE18_MASK_PTRS
#define CLHASH_ASM_CASE18_MASK_PTRS 1
#endif

// Dispatch shape of the FUSED two-nonce CLHash (verusclhash_port2_2_x2f_native)
// only. 1 = computed goto over a table of signed 32-bit label offsets (GNU
// labels-as-values), 0 = the compiler's switch jump table. The 64 case-pair
// bodies are identical either way; only the way the branch target is formed and
// the resulting block placement change. Measured +2.72% on 4x A76 with clang-16
// LTO (+4.58% on a clang-21 link, i.e. the direction is not one compiler
// release), zero added R_AARCH64_RELATIVE relocations, x1/A55 unaffected.
// clhash_native_noasm.c sets this to 0: keeping the plain switch on the
// portable variant means VERUS_X2_SELFTEST=1 and the per-share full-hash
// recheck compare two DIFFERENT dispatch shapes, which strengthens the
// cross-check. Set to 0 project-wide for a one-flag A/B.
// Journal layout for the TWO-CHAIN entries only. 1 = each round's two saved
// key vectors are written adjacently; 0 (DEFAULT, see below) = the historical
// split layout (two separate arrays). x1 always keeps the split layout --
// interleaving it universally measured -0.70% on an A55.
//
// Measured on this RK3588 (reversed brackets, API KHS): A76 4T +0.471% over
// 5 baseline vs 4 candidate runs with NO overlap (worst candidate beat best
// baseline by 0.256%), A76 1T +0.568%, A55 4T +0.02% = flat. The candidate is
// also far more repeatable (sd 1.1 vs 8.5 kH/s).
//
// DEFAULT OFF since the Exynos 9820 (S10+) measurement below, and since
// re-measured as a LOSS everywhere once the hot code was pinned in place
// (A76 -1.21%, Mongoose M3 -2.40%): the +0.47% above
// predates that layout and no longer holds. Kept only as a documented,
// reversible knob. The original reasons it was turned off:
//   * Samsung Mongoose M4 (2x, cpu 6-7), thermally-matched runs, 60 s warmup:
//     branch-with-pairs -0.98% vs base, branch-without-pairs -0.52%, i.e.
//     **the paired journal alone costs the M4 ~0.2-0.5%**, the same direction
//     in both rounds though at that device's noise floor (same-binary spread
//     across rounds 0.34-0.6%).
//   * The M4 runs PLAIN x2 (it is the one core excluded from fused dispatch),
//     so unlike the computed goto, VERUS_FUSE=0 is not an escape hatch --
//     this knob is the only thing that gates it.
// Trading +0.47% on one big-core family for -0.2-0.5% on another, with no
// understood mechanism (see the caveat below), is a bad deal for a shipping
// miner. Re-enable per-device with PRIMO_EXTRA_CPPFLAGS if a test device ever
// shows a clear win.
//
// HONEST CAVEAT: the STP/LDP pairing this layout was designed to enable is
// NOT where the gain comes from. Inlined into the scanner the journal sits at
// sp+4288.., outside the +-1024 scaled immediate range of LDP/STP q, so ZERO
// pairs form; an out-of-line restore that DOES form 32 LDPs measured a dead
// heat with the inlined one (0.04% apart). The win is therefore some other
// layout/scheduling effect we have not identified -- treat it as fragile
// until a second core family confirms it, and note it touches the PLAIN x2
// path too, so VERUS_FUSE=0 is not an escape hatch for it.
// The layout is a CONTRACT between the CLHash entries and the restore loop in
// verus.cpp, so it must be defined for every TU at once:
//   make PRIMO_EXTRA_CPPFLAGS=-DPRIMO_CLHASH_X2_JOURNAL_PAIRS=1
// (CLHASH_EXTRA_FLAGS would reach only the CLHash TUs; the Makefile refuses it,
// and the x2 symbol names -- CLHASH_X2_SYM below -- turn any other
// half-application into a link error).
#ifndef PRIMO_CLHASH_X2_JOURNAL_PAIRS
#define PRIMO_CLHASH_X2_JOURNAL_PAIRS 0
#endif

#if PRIMO_CLHASH_X2_JOURNAL_PAIRS
#define VERUS_X2_JSLOT_A(base, i) ((base) + 2 * (i))
#define VERUS_X2_JSLOT_B(base, i) ((base) + 2 * (i) + 1)
#else
#define VERUS_X2_JSLOT_A(base, i) ((base) + (i))
#define VERUS_X2_JSLOT_B(base, i) ((base) + (i))
#endif

// Restore mutated key slots from an UNTOUCHED copy of the key instead of from
// a per-round journal of saved values -- for the SINGLE-CHAIN (x1) entry only.
//
// The journal exists only so FixKey can put back what CLHash overwrote, but
// the pristine value of every slot is also sitting in a clean copy of the key.
// Dropping it removes 64 vector STORES per hash; restore becomes
// `key[slot] = pristine[slot]`. The 16-bit slot-index arrays are still written
// -- they are what says WHICH slots to fix. Restore also becomes
// ORDER-INDEPENDENT (rewriting a repeated slot with its pristine value is
// idempotent), so the reverse-order rule does not apply to this path.
//
// x1 ONLY, and that is the whole point: measured with it applied to every
// entry, **A55 4T +3.22%** (2272.4 -> 2345.5 kH/s, disjoint ranges) but
// **A76 4T -0.62%**. Restricted to x1 the measured result is A55 4T +3.13%,
// A55 1T +3.26%, A76 4T -0.177% (n=3 each; the big-core cost is layout, not
// the CLHash body -- the fused x2f symbol is byte-identical), and **all-core
// 8T +1.46%**, which beats the per-cluster arithmetic (+0.74%) because the
// deleted stores also take traffic off the shared L3/memory path. The in-order LITTLE core retires one store per cycle and
// gains from deleting 64 of them; the out-of-order big core does not care
// about the stores and does care about the extra 8,832-byte L1 footprint and
// the random pristine loads. Since LITTLE cores run x1 and big cores run
// x2/x2f, making the journal a compile-time property of the ENTRY gives each
// core type its best form out of ONE binary -- no third TU (the _asm/_noasm
// split costs ~40 KB) and no runtime dispatch. The x2/x2f entries still
// WRITE their journal and are byte-identical to before, but the shipping
// scanner restores their keys from the pristine copy too (restore_cl_key_slots
// in verus.cpp); the journal is READ only in PRIMO_CLHASH_X2_JOURNAL_PAIRS=1
// builds.
//
// The x1 entries record only the mutated slot indices, and restore_cl_key_slots()
// in verus.cpp restores those slots from the pristine key copy.
#ifdef PRIMO_CLHASH_X1_PRISTINE_RESTORE
#error "PRIMO_CLHASH_X1_PRISTINE_RESTORE was removed: x1 always restores from the pristine key copy"
#endif

#ifndef PRIMO_CLHASH_COMPUTED_GOTO
#if defined(__aarch64__) && (defined(__clang__) || defined(__GNUC__))
#define PRIMO_CLHASH_COMPUTED_GOTO 1
#else
#define PRIMO_CLHASH_COMPUTED_GOTO 0
#endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

// Native CLHash using ARMv8 PMULL instructions
// Replacement for verusclhash_port2_2 with native polynomial multiplication

// Core polynomial multiplication function matching the original portable lane
// selection used by the Verus reference path: High(A) x Low(B).
static inline uint64x2_t clmul_native(uint64x2_t a, uint64x2_t b, int selector) __attribute__((always_inline));
static inline uint64x2_t clmul_native(uint64x2_t a, uint64x2_t b, int selector) {
    // Step 1: Extract high part of a and low part of b as uint64x1_t vectors
    uint64x1_t a_high_vec = vget_high_u64(a);
    uint64x1_t b_low_vec = vget_low_u64(b);
    // Step 2: Convert to poly64_t for polynomial multiplication
    poly64_t a_high = vget_lane_p64(vreinterpret_p64_u64(a_high_vec), 0);
    poly64_t b_low = vget_lane_p64(vreinterpret_p64_u64(b_low_vec), 0);
    // Step 3: Perform polynomial multiplication and return as uint64x2_t
    return vreinterpretq_u64_p128(vmull_p64(a_high, b_low));
}

// Removed clmul_reduction_native - it's identical to clmul_native, using that instead

// Polynomial reduction for GF(2^64) matching the original portable algorithm
// Implements reduction modulo 2^64 + 2^4 + 2^3 + 2^1 + 1
// PERFORMANCE: Force inline to eliminate function call overhead
static inline uint64_t precompReduction64_native(uint64x2_t A) __attribute__((always_inline));
static inline uint64_t precompReduction64_native(uint64x2_t A) {
    // Reduction polynomial: (1<<4)+(1<<3)+(1<<1)+(1<<0) = 0x1B
    // CRITICAL CONSENSUS FIX: Create C vector exactly like portable version
    // _mm_cvtsi64_si128_emu(0x1B) puts 0x1B in LOW position: [0x1B, 0x0]
    // Since clmul_reduction_native always does High(A) × Low(C), we need 0x1B in LOW position
    uint64x2_t C = vcombine_u64(vcreate_u64(0x1B), vcreate_u64(0));
    
    // Q2 = _mm_clmulepi64_si128_emu(A, C, 0x01); // Low of A × High of C
    // CRITICAL BUG FIX: The portable _mm_clmulepi64_si128_emu IGNORES the imm parameter!
    // It always does: vmull_p64(vgetq_lane_u64(a, 1), vgetq_lane_u64(b,0))
    // This is High(A) × Low(C), which is exactly what clmul_reduction_native does!
    uint64x2_t Q2 = clmul_native(A, C, 0x01);
    
    // PURE NEON: Table lookup for reduction (replaces _mm_shuffle_epi8)
    // Original: _mm_shuffle_epi8(table, _mm_srli_si128(Q2, 8))
    // _mm_srli_si128(Q2, 8) extracts high 64 bits of Q2
    // _mm_shuffle_epi8 does table lookup

    // Shuffle table for GF(2^64) reduction
    // Brace init, NOT a compound literal `(int8x16_t){...}`: GCC rejects a
    // compound literal as a static initializer ("initializer element is not
    // constant") and that single line was the ONLY thing standing between this
    // file and a working GCC build. Clang accepts both forms identically.
    static const int8x16_t shuffle_table = {0, 27, 54, 45, 108, 119, 90, 65,
                                                        (int8_t)216, (int8_t)195, (int8_t)238, (int8_t)245,
                                                        (int8_t)180, (int8_t)175, (int8_t)130, (int8_t)153};

    // Extract high 64 bits of Q2 as index (replaces _mm_srli_si128)
    // Shift right 8 bytes = move high 64 bits to low position
    uint8x16_t Q2_shifted = vextq_u8(vreinterpretq_u8_u64(Q2), vdupq_n_u8(0), 8);

    // Table lookup (replaces _mm_shuffle_epi8)
    // Mask index to keep only the bits used by the original table lookup
    uint8x16_t idx_masked = vandq_u8(Q2_shifted, vdupq_n_u8(0x8F));
    int8x16_t Q3_s8 = vqtbl1q_s8(shuffle_table, idx_masked);
    uint64x2_t Q3 = vreinterpretq_u64_s8(Q3_s8);
    
    // Q4 = _mm_xor_si128_emu(Q2, A);
    uint64x2_t Q4 = veorq_u64(Q2, A);
    
    // final = _mm_xor_si128_emu(Q3, Q4);
    uint64x2_t final = veorq_u64(Q3, Q4);
    
    // Return low 64 bits (high 64 bits contain garbage as per portable version)
    return vgetq_lane_u64(final, 0);
}

// ---------------------------------------------------------------------------
// Runtime-selectable CLHash variants.
//
// The hot CLHash loop is compiled twice into distinct symbols: a "_asm" variant
// with the hand-asm helpers (the CLHASH_ASM_* blocks above) and a portable
// "_noasm" C variant. verus.cpp picks per thread via
// verus_use_asm_for_current_cpu(), which currently returns _asm on every core —
// no core has shown an asm regression, so the blocklist there is empty. One
// binary is optimal everywhere; there is no rk3588-vs-generic build split. The
// _noasm build stays live as the forced VERUS_ASM=0 path and as the
// cross-check reference: the two variants are bit-identical, and both
// VERUS_X2_SELFTEST=1 and the full-hash resolution on every candidate share
// reference _noasm, so they validate _asm == _noasm at runtime.
//
//   x1  = verusclhash_port2_2_native       single nonce / odd remainder
//   x2  = verusclhash_port2_2_x2_native    two interleaved nonce chains
//   x2f = verusclhash_port2_2_x2f_native   x2 with one fused 64-way dispatch
//
// All three carry a second name component after the suffix -- the journal
// layout tag, see CLHASH_X1_SYM / CLHASH_X2_SYM below -- so reach them
// through those macros, not by spelling the name out.
//
// clhash_native.c defines whichever variant CLHASH_SYM_SUFFIX selects (default
// _asm); clhash_native_noasm.c sets the suffix to _noasm + the CLHASH_ASM_*=0
// macros and #includes clhash_native.c.
#define CLHASH_CAT2_(a, b) a##b
#define CLHASH_CAT_(a, b) CLHASH_CAT2_(a, b)
#define CLHASH_SYM(name) CLHASH_CAT_(name, CLHASH_SYM_SUFFIX)

// THE ENTRY NAMES ENCODE THEIR JOURNAL LAYOUT, ON PURPOSE.
//
// The x1 entries carry _pr: pristine restore, no journal of values.
//
// The two-chain entries carry the same kind of tag for
// PRIMO_CLHASH_X2_JOURNAL_PAIRS, the contract between the x2/x2f entries
// (adjacent or split journal) and verus.cpp's restore loop -- reach them
// through CLHASH_X2_SYM:
//
//   _js = split journal (two arrays, default)
//   _jp = paired journal (one array, 2i/2i+1)
//
// tests/run_tests.sh T8 matches the fused entry by either tag and FAILS (not
// skips) when no fused entry is in the binary, so the rename cannot silently
// disable that gate.
#define CLHASH_X1_LAYOUT_TAG _pr
#define CLHASH_X1_SYM(name) CLHASH_CAT_(name, CLHASH_X1_LAYOUT_TAG)
#if PRIMO_CLHASH_X2_JOURNAL_PAIRS
#define CLHASH_X2_LAYOUT_TAG _jp
#else
#define CLHASH_X2_LAYOUT_TAG _js
#endif
#define CLHASH_X2_SYM(name) CLHASH_CAT_(name, CLHASH_X2_LAYOUT_TAG)

#define CLHASH_DECLARE_VARIANT(sfx)                                                             \
    uint64_t CLHASH_X1_SYM(verusclhash_port2_2_native##sfx)(void *random,                       \
        const unsigned char buf[64],                                                            \
        uint64_t keyMask, uint16_t *__restrict fixrand, uint16_t *__restrict fixrandex,          \
        uint64x2_t *g_prand, uint64x2_t *g_prandex);                                             \
    void CLHASH_X2_SYM(verusclhash_port2_2_x2_native##sfx)(void *__restrict random1,            \
        void *__restrict random2,                                                                \
        const unsigned char buf1[64], const unsigned char buf2[64], uint64_t keyMask,            \
        uint16_t *__restrict fixrand1, uint16_t *__restrict fixrandex1,                          \
        uint64x2_t *__restrict g_prand1, uint64x2_t *__restrict g_prandex1,                      \
        uint16_t *__restrict fixrand2, uint16_t *__restrict fixrandex2,                          \
        uint64x2_t *__restrict g_prand2, uint64x2_t *__restrict g_prandex2,                      \
        uint64_t *__restrict result1, uint64_t *__restrict result2);                             \
    void CLHASH_X2_SYM(verusclhash_port2_2_x2f_native##sfx)(void *__restrict random1,           \
        void *__restrict random2,                                                                \
        const unsigned char buf1[64], const unsigned char buf2[64], uint64_t keyMask,            \
        uint16_t *__restrict fixrand1, uint16_t *__restrict fixrandex1,                          \
        uint64x2_t *__restrict g_prand1, uint64x2_t *__restrict g_prandex1,                      \
        uint16_t *__restrict fixrand2, uint16_t *__restrict fixrandex2,                          \
        uint64x2_t *__restrict g_prand2, uint64x2_t *__restrict g_prandex2,                      \
        uint64_t *__restrict result1, uint64_t *__restrict result2);

CLHASH_DECLARE_VARIANT(_asm)
CLHASH_DECLARE_VARIANT(_noasm)
// VerusHash 2.3 (solution version 9): the _asm bodies plus the v2.3 step,
// built by clhash_native_v23.c. verus.cpp picks them per job.
CLHASH_DECLARE_VARIANT(_v23)

// The exact v2.3 x1 entry (clhash_native_v23_exact.c): the v2.3 twin of
// verusclhash_port2_2_native_exact below, for the share re-check.
uint64_t CLHASH_X1_SYM(verusclhash_port2_2_native_v23exact)(void *random,
    const unsigned char buf[64], uint64_t keyMask,
    uint16_t *__restrict fixrand, uint16_t *__restrict fixrandex,
    uint64x2_t *g_prand, uint64x2_t *g_prandex);

// Fourth x1 entry: the portable body with the EXACT mulhrs (see CLHASH_MULHRS
// above), built by clhash_native_exact.c, which builds nothing else. Not a
// scan entry: verus.cpp re-checks a share with it before submitting, so no
// hash goes out that the chain would compute differently.
uint64_t CLHASH_X1_SYM(verusclhash_port2_2_native_exact)(void *random,
    const unsigned char buf[64], uint64_t keyMask,
    uint16_t *__restrict fixrand, uint16_t *__restrict fixrandex,
    uint64x2_t *g_prand, uint64x2_t *g_prandex);

// Third x1 entry: the same body recompiled under target("tune=cortex-a55") --
// a schedule, not a new ISA. Only the _asm TU builds it (see
// CLHASH_BUILD_A55_ENTRY in clhash_native.c), so it is not part of
// CLHASH_DECLARE_VARIANT, but it IS an x1 entry and so carries the journal
// layout tag like the others. verus.cpp selects it per thread via
// verus_use_a55_tune_for_current_cpu().
uint64_t CLHASH_X1_SYM(verusclhash_port2_2_native_a55)(void *random,
    const unsigned char buf[64], uint64_t keyMask,
    uint16_t *__restrict fixrand, uint16_t *__restrict fixrandex,
    uint64x2_t *g_prand, uint64x2_t *g_prandex);
// Its VerusHash 2.3 twin, built by clhash_native_v23.c.
uint64_t CLHASH_X1_SYM(verusclhash_port2_2_native_v23a55)(void *random,
    const unsigned char buf[64], uint64_t keyMask,
    uint16_t *__restrict fixrand, uint16_t *__restrict fixrandex,
    uint64x2_t *g_prand, uint64x2_t *g_prandex);

// =============================================================================
// PHASE 1 OPTIMIZATION: Code size reduction helpers
// =============================================================================

// Need aes_encrypt_round_native from haraka_native.h for AES helper
#ifndef HARAKA_NATIVE_H_
// Define inline if haraka_native.h not included yet
static inline uint8x16_t aes_encrypt_round_native_inline(uint8x16_t state, uint8x16_t round_key) {
    return vaesmcq_u8(vaeseq_u8(state, (uint8x16_t){})) ^ round_key;
}
#define AES_ROUND aes_encrypt_round_native_inline
#else
#define AES_ROUND aes_encrypt_round_native
#endif

// ARM-specific: Extract duplicate AES round sequences to reduce i-cache pressure
// Forces inline to avoid call overhead while reducing duplicate code in switch cases
static inline void aes_rounds_4_native(uint64x2_t *temp1, uint64x2_t *temp2,
                                       const uint8x16_t *rc, uint64_t round_block)
    __attribute__((always_inline));
static inline void aes_rounds_4_native(uint64x2_t *temp1, uint64x2_t *temp2,
                                       const uint8x16_t *rc, uint64_t round_block) {
    // Pre-compute pointer so compiler can use LDP (load pair) instead of
    // BFI+LDR for each key. This matches how portable accesses round keys.
    const uint8x16_t *rk = rc + (round_block << 2);
    *temp1 = vreinterpretq_u64_u8(AES_ROUND(vreinterpretq_u8_u64(*temp1), rk[0]));
    *temp2 = vreinterpretq_u64_u8(AES_ROUND(vreinterpretq_u8_u64(*temp2), rk[1]));
    *temp1 = vreinterpretq_u64_u8(AES_ROUND(vreinterpretq_u8_u64(*temp1), rk[2]));
    *temp2 = vreinterpretq_u64_u8(AES_ROUND(vreinterpretq_u8_u64(*temp2), rk[3]));
}

// ARM-specific: MIX2_EMU pattern extraction for case 0x10/0x14
// Uses ARM vzip1q/vzip2q (unpack lo/hi) matching portable's _mm_unpacklo/hi_epi32
// Note: portable's "best" __builtin_shufflevector version compiles to identical zip1/zip2
// instructions, confirmed by disassembly comparison of both binaries
static inline void mix2_emu_simple_native(uint64x2_t *temp1, uint64x2_t *temp2)
    __attribute__((always_inline));
static inline void mix2_emu_simple_native(uint64x2_t *temp1, uint64x2_t *temp2) {
    uint64x2_t tmp = vreinterpretq_u64_u32(vzip1q_u32(vreinterpretq_u32_u64(*temp1),
                                                       vreinterpretq_u32_u64(*temp2)));
    *temp2 = vreinterpretq_u64_u32(vzip2q_u32(vreinterpretq_u32_u64(*temp1),
                                               vreinterpretq_u32_u64(*temp2)));
    *temp1 = tmp;
}

// Hand-tuned A76 path for one AES2 + MIX2 block used in case 0x14.
// Returns MIX2(temp1, temp2) lane-wise XOR (i.e., zip1 ^ zip2) directly.
// This matches the case 0x14 usage pattern (acc ^= onekey ^ temp2) while
// avoiding an extra move/combine sequence in the hot loop.
static inline uint64x2_t aes_rounds_4_mix2_xor_native_asm(uint64x2_t temp1, uint64x2_t temp2,
                                                           const uint8x16_t *rk)
    __attribute__((always_inline));
static inline uint64x2_t aes_rounds_4_mix2_xor_native_asm(uint64x2_t temp1, uint64x2_t temp2,
                                                           const uint8x16_t *rk) {
#if CLHASH_ASM_AES_MIX2 && defined(__aarch64__) && (defined(__clang__) || defined(__GNUC__))
    uint8x16_t s0 = vreinterpretq_u8_u64(temp1);
    uint8x16_t s1 = vreinterpretq_u8_u64(temp2);
    const uint8x16_t z = vdupq_n_u8(0);
    uint8x16_t k0, k1, k2, k3, t;

    asm volatile(
        "ldp %q[k0], %q[k1], [%[rk]]\n\t"
        "aese %[s0].16b, %[z].16b\n\t"
        "aesmc %[s0].16b, %[s0].16b\n\t"
        "aese %[s1].16b, %[z].16b\n\t"
        "aesmc %[s1].16b, %[s1].16b\n\t"
        // Fold round-1 key into round-2 AESE (compiler does this automatically in C path).
        "aese %[s0].16b, %[k0].16b\n\t"
        "aesmc %[s0].16b, %[s0].16b\n\t"
        "ldp %q[k2], %q[k3], [%[rk], #32]\n\t"
        "aese %[s1].16b, %[k1].16b\n\t"
        "aesmc %[s1].16b, %[s1].16b\n\t"
        "eor %[s0].16b, %[s0].16b, %[k2].16b\n\t"
        "eor %[s1].16b, %[s1].16b, %[k3].16b\n\t"
        // Preserve source regs for both ZIP ops and fold zip1^zip2 here.
        "zip2 %[t].4s, %[s0].4s, %[s1].4s\n\t"
        "zip1 %[s0].4s, %[s0].4s, %[s1].4s\n\t"
        "eor %[s0].16b, %[s0].16b, %[t].16b\n\t"
        : [s0] "+w"(s0), [s1] "+w"(s1), [k0] "=&w"(k0), [k1] "=&w"(k1),
          [k2] "=&w"(k2), [k3] "=&w"(k3), [t] "=&w"(t)
        : [rk] "r"(rk), [z] "w"(z)
        : "memory");

    return vreinterpretq_u64_u8(s0);
#else
    aes_rounds_4_native(&temp1, &temp2, rk, 0);
    mix2_emu_simple_native(&temp1, &temp2);
    return veorq_u64(temp1, temp2);
#endif
}

// XOR a 32-bit scalar into low 32 bits of acc with minimal lane traffic.
// Bit-for-bit equivalent to: acc ^= cvtsi32_si128(modulo_result)
static inline uint64x2_t xor_low32_lane_native_asm(uint64x2_t acc, uint32_t x)
    __attribute__((always_inline));
static inline uint64x2_t xor_low32_lane_native_asm(uint64x2_t acc, uint32_t x) {
#if CLHASH_ASM_XOR_LOW32 && defined(__aarch64__) && (defined(__clang__) || defined(__GNUC__))
    uint32_t t;
    asm volatile(
        "umov %w[t], %[acc].s[0]\n\t"
        "eor %w[t], %w[t], %w[x]\n\t"
        "ins %[acc].s[0], %w[t]\n\t"
        : [acc] "+w"(acc), [t] "=&r"(t)
        : [x] "r"(x));
    return acc;
#else
    uint32x4_t a = vreinterpretq_u32_u64(acc);
    a = vsetq_lane_u32(vgetq_lane_u32(a, 0) ^ x, a, 0);
    return vreinterpretq_u64_u32(a);
#endif
}

// Hand-tuned CLMUL + mulhrs + xor block for case 0x18 non-division branch.
// Computes:
//   onekey = clmul((onekey ^ temp), (onekey ^ temp))
//   acc ^= mulhrs(acc, onekey)
// Returns updated onekey and updates *acc in place. mulhrs = SQRDMULH, which
// saturates where x86's PMULHRSW wraps (the scan's accepted divergence; see
// CLHASH_MULHRS above and docs/INTERNALS.md "CLHash mulhrs").
static inline uint64x2_t case18_clmul_mulhrs_xor_native_asm(uint64x2_t *acc,
                                                             uint64x2_t onekey,
                                                             uint64x2_t temp)
    __attribute__((always_inline));
static inline uint64x2_t case18_clmul_mulhrs_xor_native_asm(uint64x2_t *acc,
                                                             uint64x2_t onekey,
                                                             uint64x2_t temp) {
#if CLHASH_ASM_CASE18_CLMUL && defined(__aarch64__) && (defined(__clang__) || defined(__GNUC__))
    uint64x2_t a = *acc;
    uint64x2_t t;
    asm volatile(
        "eor %[k].16b, %[k].16b, %[tmp].16b\n\t"
        "dup %[t].2d, %[k].d[0]\n\t"
        "pmull2 %[k].1q, %[k].2d, %[t].2d\n\t"
        "sqrdmulh %[t].8h, %[a].8h, %[k].8h\n\t"
        "eor %[a].16b, %[a].16b, %[t].16b\n\t"
        : [a] "+w"(a), [k] "+w"(onekey), [t] "=&w"(t)
        : [tmp] "w"(temp));
    *acc = a;
    return onekey;
#else
    const uint64x2_t add1 = veorq_u64(onekey, temp);
    onekey = clmul_native(add1, add1, 0x10);
    *acc = veorq_u64(vreinterpretq_u64_s16(
        CLHASH_MULHRS(vreinterpretq_s16_u64(*acc), vreinterpretq_s16_u64(onekey))), *acc);
    return onekey;
#endif
}

// Inner loop helper for case 0x18 (branch/control + compute path).
// Updates *acc and returns the final onekey for post-loop stores.
static inline uint64x2_t case18_inner_loop_native_asm(uint64x2_t *acc,
                                                       uint64x2_t *rc,
                                                       int64_t rounds,
                                                       uint64_t selector,
                                                       const uint64x2_t *pbuf,
                                                       const uint64x2_t *pbsf)
    __attribute__((always_inline));
static inline uint64x2_t case18_inner_loop_native_asm(uint64x2_t *acc,
                                                       uint64x2_t *rc,
                                                       int64_t rounds,
                                                       uint64_t selector,
                                                       const uint64x2_t *pbuf,
                                                       const uint64x2_t *pbsf) {
    uint64x2_t onekey = vdupq_n_u64(0);

#if CLHASH_ASM_CASE18_FIXEDCOUNT
#if CLHASH_ASM_CASE18_MASK_PTRS
    const int32_t divisor = (uint32_t)selector;
    uint64_t mask = (0x10000000ULL << rounds);
    const uint64x2_t * __restrict sel_div = (rounds & 1) ? pbuf : pbsf;
    const uint64x2_t * __restrict sel_cl = (rounds & 1) ? pbsf : pbuf;
#pragma clang loop unroll(full)
    for (uint64_t count = 8; count--; ) {
        if (rounds >= 0) {
            onekey = *rc++;

            if (selector & mask) {
                const uint64x2_t temp2 = *sel_div;
                onekey = veorq_u64(onekey, temp2);
                const int64_t dividend2 = vgetq_lane_s64(vreinterpretq_s64_u64(onekey), 0);
                const int32_t modulo_result = (int32_t)(dividend2 % divisor);
                *acc = xor_low32_lane_native_asm(*acc, (uint32_t)modulo_result);
            } else {
                onekey = case18_clmul_mulhrs_xor_native_asm(acc, onekey, *sel_cl);
            }
            rounds--;
            mask >>= 1;
            const uint64x2_t *tmp = sel_div;
            sel_div = sel_cl;
            sel_cl = tmp;
        }
    }
#else
#pragma clang loop unroll(full)
    for (uint64_t count = 8; count--; ) {
        if (rounds >= 0) {
            onekey = *rc++;
            const uint64x2_t * __restrict sel_div = (rounds & 1) ? pbuf : pbsf;
            const uint64x2_t * __restrict sel_cl = (rounds & 1) ? pbsf : pbuf;

            if (selector & (0x10000000L << rounds)) {
                const uint64x2_t temp2 = *sel_div;
                onekey = veorq_u64(onekey, temp2);
                const int32_t divisor = (uint32_t)selector;
                const int64_t dividend2 = vgetq_lane_s64(vreinterpretq_s64_u64(onekey), 0);
                const int32_t modulo_result = (int32_t)(dividend2 % divisor);
                *acc = xor_low32_lane_native_asm(*acc, (uint32_t)modulo_result);
            } else {
                onekey = case18_clmul_mulhrs_xor_native_asm(acc, onekey, *sel_cl);
            }
            rounds--;
        }
    }
#endif
#else
    for (; rounds >= 0; rounds--) {
        onekey = *rc++;
        const uint64x2_t * __restrict sel_div = (rounds & 1) ? pbuf : pbsf;
        const uint64x2_t * __restrict sel_cl = (rounds & 1) ? pbsf : pbuf;

        if (selector & (0x10000000L << rounds)) {
                const uint64x2_t temp2 = *sel_div;
                onekey = veorq_u64(onekey, temp2);
                const int32_t divisor = (uint32_t)selector;
                const int64_t dividend2 = vgetq_lane_s64(vreinterpretq_s64_u64(onekey), 0);
                const int32_t modulo_result = (int32_t)(dividend2 % divisor);
                *acc = xor_low32_lane_native_asm(*acc, (uint32_t)modulo_result);
        } else {
            onekey = case18_clmul_mulhrs_xor_native_asm(acc, onekey, *sel_cl);
        }
    }
#endif

    return onekey;
}

#ifdef __cplusplus
}
#endif

#endif // CLHASH_NATIVE_H_
