/*
 * Primo ARM Miner - 64-lane VerusHash CLHash scheduler (Apple Silicon).
 *
 * The lane scheduler (verus_mine_lanes, mineclass, the minecase* steps,
 * minelaneclass) and the CLHash helpers below are taken from VerusCoin
 * v1.3.0-3, src/crypto/verus_clhash.cpp (mine_verus_v2_lanes):
 *
 *   Copyright (c) 2018 Michael Toutonghi
 *   Copyright (c) 2018-2025 The VerusCoin developers
 *   Original CLHash (C) 2017, 2018 Daniel Lemire and Owen Kaser
 *   Distributed under the Apache License 2.0 (LICENSES/Apache-2.0.txt).
 *
 * VerusCoin writes it with x86 SSE intrinsics; on AArch64 they are mapped to
 * NEON by sse2neon (third_party/sse2neon, MIT). Only verus_lanes_hash_word7()
 * at the bottom is Primo's: it hashes up to 64 nonces of one job at once,
 * with the nonce placed the way scanhash_verus places it, and returns word 7
 * of each hash for the difficulty prefilter. Shares are still resolved by
 * try_record_share's exact re-hash, so a fault here can cost hashrate but
 * cannot put a wrong share on the wire.
 *
 * Why only Apple Silicon: each in-flight nonce mutates its own copy of the
 * 8.8 KB key, about 570 KB per thread. Apple's cores keep that in cache and
 * gain (M1: 2.85 vs 1.72 MH/s on one thread, 13.3 vs 9.6 MH/s on all eight).
 * A Cortex-A76 (Raspberry Pi 5) does not: best case 4.2 vs Primo's 5.3 MH/s.
 */
#if defined(__aarch64__)
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <arm_neon.h>

#define SSE2NEON_SUPPRESS_WARNINGS
#include "../../third_party/sse2neon/sse2neon.h"

#include "haraka_native.h"

#define AES2(s0, s1, rci) \
  s0 = _mm_aesenc_si128(s0, rc[rci]); \
  s1 = _mm_aesenc_si128(s1, rc[rci + 1]); \
  s0 = _mm_aesenc_si128(s0, rc[rci + 2]); \
  s1 = _mm_aesenc_si128(s1, rc[rci + 3]);

#define MIX2(s0, s1) \
  tmp = _mm_unpacklo_epi32(s0, s1); \
  s1 = _mm_unpackhi_epi32(s0, s1); \
  s0 = tmp;

namespace {

static thread_local void *t_lanes_buffer = nullptr;

    static inline __attribute__((always_inline)) __m128i lazyLengthHash(uint64_t keylength, uint64_t length) {

    const __m128i lengthvector = _mm_set_epi64x(keylength,length);
    const __m128i clprod1 = _mm_clmulepi64_si128( lengthvector, lengthvector, 0x10);
    return clprod1;
}

// modulo reduction to 64-bit value. The high 64 bits contain garbage, see precompReduction64
  static inline __attribute__((always_inline)) __m128i precompReduction64_si128( __m128i A) {
    //const __m128i C = _mm_set_epi64x(1U,(1U<<4)+(1U<<3)+(1U<<1)+(1U<<0)); // C is the irreducible poly. (64,4,3,1,0)
    const __m128i C = _mm_cvtsi64_si128((1U<<4)+(1U<<3)+(1U<<1)+(1U<<0));
    __m128i Q2 = _mm_clmulepi64_si128( A, C, 0x01);
    __m128i Q3 = _mm_shuffle_epi8(_mm_setr_epi8(0, 27, 54, 45, 108, 119, 90, 65, (char)216, (char)195, (char)238, (char)245, (char)180, (char)175, (char)130, (char)153),
                                  _mm_srli_si128(Q2,8));
    __m128i Q4 = _mm_xor_si128(Q2,A);
    const __m128i final = _mm_xor_si128(Q3,Q4);
    return final;/// WARNING: HIGH 64 BITS CONTAIN GARBAGE
}

    static inline __attribute__((always_inline)) uint64_t precompReduction64( __m128i A) {
    return _mm_cvtsi128_si64(precompReduction64_si128(A));
}



enum
{
    VERUS_MINE_LANES = 64,
    VERUS_MINE_ROUNDS = 32,
    VERUS_MINE_CLASSES = 10,
    VERUS_MINE_IDLE = 0xff
};

struct verus_lane_operands
{
    __m128i buf;
    __m128i pairBuf;
    __m128i mixFirst;
    __m128i mixSecond;
};

struct alignas(64) verus_mine_lanes
{
    verus_lane_operands operands[VERUS_MINE_LANES][4];
    __m128i acc[VERUS_MINE_LANES];
    unsigned char buf[VERUS_MINE_LANES][64];
    uint32_t touched[VERUS_MINE_LANES][2 * VERUS_MINE_ROUNDS];
    unsigned char *laneKey[VERUS_MINE_LANES];
    unsigned char nextClass[VERUS_MINE_LANES];
    unsigned char seed[32];
    uint64_t keySize;
    uint32_t keyedLanes;
};

struct verus_lane_step
{
    __m128i acc;
    __m128i rand;
    __m128i randex;
    __m128i buf;
    __m128i pairBuf;
    __m128i *prand;
    __m128i *prandex;
    uint64_t selector;
};

static inline __attribute__((always_inline)) uint64_t lanekeybytes(uint64_t keySize)
{
    return (keySize + 127) & ~static_cast<uint64_t>(63);
}

static verus_mine_lanes *minelanes(uint64_t keySize)
{
    void *buffer = t_lanes_buffer;
    verus_mine_lanes *lanes = reinterpret_cast<verus_mine_lanes *>((reinterpret_cast<uintptr_t>(buffer) + 63) & ~static_cast<uintptr_t>(63));
    if (buffer && lanes->keySize == keySize)
    {
        return lanes;
    }
    if (posix_memalign(&buffer, 64, sizeof(verus_mine_lanes) + VERUS_MINE_LANES * lanekeybytes(keySize) + 64) != 0)
        buffer = nullptr;
    free(t_lanes_buffer);
    t_lanes_buffer = buffer;
    if (!buffer)
    {
        return nullptr;
    }
    lanes = reinterpret_cast<verus_mine_lanes *>((reinterpret_cast<uintptr_t>(buffer) + 63) & ~static_cast<uintptr_t>(63));
    lanes->keySize = keySize;
    lanes->keyedLanes = 0;
    return lanes;
}

static inline __attribute__((always_inline)) unsigned char mineclass(uint64_t selector)
{
    static const unsigned char classes[64] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 3, 3, 3, 3, 3, 3, 3, 3, 4, 4, 4, 4, 4, 4, 4, 4, 5, 8, 5, 8, 5, 8, 5, 8, 6, 9, 6, 9, 6, 9, 6, 9, 7, 7, 7, 7, 7, 7, 7, 7};
    return classes[((selector << 1) | (selector >> 63)) & 0x39];
}

static inline __attribute__((always_inline)) uint64_t classlanes(const unsigned char *nextClass, int minedClass)
{
    const __m128i wanted = _mm_set1_epi8(static_cast<char>(minedClass));
    uint64_t lanes = 0;
    for (int i = 0; i < VERUS_MINE_LANES; i += 16)
    {
        const __m128i classes = _mm_load_si128(reinterpret_cast<const __m128i *>(nextClass + i));
        lanes |= static_cast<uint64_t>(static_cast<uint32_t>(_mm_movemask_epi8(_mm_cmpeq_epi8(classes, wanted)))) << i;
    }
    return lanes;
}

#if defined(__aarch64__)
static inline __attribute__((always_inline)) void laneclasses(const unsigned char *nextClass, uint64_t *pending)
{
    static const uint8_t laneBits[16] = {1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128};
    const uint8x16_t bits = vld1q_u8(laneBits);
    const uint8x16_t classes[4] = {vld1q_u8(nextClass), vld1q_u8(nextClass + 16), vld1q_u8(nextClass + 32), vld1q_u8(nextClass + 48)};
    uint64_t plane[4];
    for (int i = 0; i < 4; i++)
    {
        const uint8x16_t wanted = vdupq_n_u8(static_cast<uint8_t>(1 << i));
        const uint8x16_t low = vpaddq_u8(vandq_u8(vtstq_u8(classes[0], wanted), bits), vandq_u8(vtstq_u8(classes[1], wanted), bits));
        const uint8x16_t high = vpaddq_u8(vandq_u8(vtstq_u8(classes[2], wanted), bits), vandq_u8(vtstq_u8(classes[3], wanted), bits));
        const uint8x16_t nibbles = vpaddq_u8(low, high);
        plane[i] = vgetq_lane_u64(vreinterpretq_u64_u8(vpaddq_u8(nibbles, nibbles)), 0);
    }
    const uint64_t low2[4] = {~(plane[0] | plane[1]), plane[0] & ~plane[1], ~plane[0] & plane[1], plane[0] & plane[1]};
    const uint64_t high2[3] = {~(plane[2] | plane[3]), plane[2] & ~plane[3], ~plane[2] & plane[3]};
    for (int i = 0; i < VERUS_MINE_CLASSES; i++)
    {
        pending[i] = low2[i & 3] & high2[i >> 2];
    }
}

static inline __attribute__((always_inline)) __m128i lanemulhrs(__m128i a, __m128i b)
{
    const int16x8_t x = vreinterpretq_s16_s64(a);
    const int16x8_t y = vreinterpretq_s16_s64(b);
    const uint16x8_t wraps = vceqq_s16(vmaxq_s16(x, y), vdupq_n_s16(INT16_MIN));
    return vreinterpretq_s64_s16(vsubq_s16(vqrdmulhq_s16(x, y), vreinterpretq_s16_u16(wraps)));
}
#else
#define lanemulhrs _mm_mulhrs_epi16
#endif

static inline __attribute__((always_inline)) __m128i selectbits(__m128i whenClear, __m128i whenSet, uint64_t bit)
{
    const __m128i mask = _mm_set1_epi64x(-static_cast<int64_t>(bit));
    return _mm_xor_si128(whenClear, _mm_and_si128(_mm_xor_si128(whenClear, whenSet), mask));
}

static inline __attribute__((always_inline)) int32_t signedremainder(int64_t dividend, uint64_t divisorSize, uint64_t reciprocal)
{
    const uint64_t sign = static_cast<uint64_t>(dividend >> 63);
    const uint64_t dividendSize = (static_cast<uint64_t>(dividend) ^ sign) - sign;
    const uint64_t quotient = static_cast<uint64_t>((static_cast<unsigned __int128>(dividendSize) * reciprocal) >> 64);
    uint64_t remainder = dividendSize - quotient * divisorSize;
    remainder -= divisorSize & (0 - static_cast<uint64_t>(remainder >= divisorSize));
    return static_cast<int32_t>((remainder ^ sign) - sign);
}

static inline __attribute__((always_inline)) verus_lane_step beginlanestep(verus_mine_lanes *lanes, __m128i *laneKey, uint32_t lane, uint32_t round, uint64_t keyMask)
{
    verus_lane_step step;
    step.acc = _mm_load_si128(lanes->acc + lane);
    memcpy(&step.selector, lanes->acc + lane, sizeof(step.selector));
    const uint64_t randOffset = (step.selector >> 1) & (keyMask << 4);
    const uint64_t randexOffset = (step.selector >> 28) & (keyMask << 4);
    const uint64_t offsets = randOffset | (randexOffset << 32);
    memcpy(&lanes->touched[lane][2 * round], &offsets, sizeof(offsets));
    step.prand = reinterpret_cast<__m128i *>(reinterpret_cast<unsigned char *>(laneKey) + randOffset);
    step.prandex = reinterpret_cast<__m128i *>(reinterpret_cast<unsigned char *>(laneKey) + randexOffset);
    step.rand = _mm_load_si128(step.prand);
    step.randex = _mm_load_si128(step.prandex);
    const verus_lane_operands &operands = lanes->operands[lane][step.selector & 3];
    step.buf = operands.buf;
    step.pairBuf = operands.pairBuf;
    return step;
}

static inline __attribute__((always_inline)) void finishlanestep(verus_mine_lanes *lanes, uint32_t lane, uint32_t round, const verus_lane_step &step, bool v2_3)
{
    __m128i acc = step.acc;
    if (v2_3)
    {
        const verus_lane_operands &operands = lanes->operands[lane][step.selector & 3];
        const __m128i rcst = _mm_set_epi64x(-1, static_cast<int64_t>(round) + 1);
        __m128i written = _mm_setzero_si128();
        if (__builtin_expect(step.prand != step.prandex, 1))
            written = _mm_xor_si128(step.rand, step.randex);
        const __m128i addp = _mm_xor_si128(operands.mixFirst, written);
        const __m128i clp = _mm_xor_si128(_mm_clmulepi64_si128(addp, addp, 0x10), rcst);
        const __m128i addq = _mm_xor_si128(operands.mixSecond, clp);
        const __m128i clq = _mm_clmulepi64_si128(addq, addq, 0x10);
        acc = _mm_xor_si128(acc, _mm_xor_si128(clp, clq));
    }
    _mm_store_si128(lanes->acc + lane, acc);
    lanes->nextClass[lane] = mineclass(_mm_cvtsi128_si64(acc));
}

static inline __attribute__((always_inline)) void minecase00(verus_lane_step &step)
{
    const __m128i add1 = _mm_xor_si128(step.randex, step.pairBuf);
    const __m128i clprod1 = _mm_clmulepi64_si128(add1, add1, 0x10);
    __m128i acc = _mm_xor_si128(clprod1, step.acc);
    const __m128i newRand = _mm_xor_si128(lanemulhrs(acc, step.randex), step.randex);
    _mm_store_si128(step.prand, newRand);

    const __m128i add12 = _mm_xor_si128(step.rand, step.buf);
    const __m128i clprod12 = _mm_clmulepi64_si128(add12, add12, 0x10);
    acc = _mm_xor_si128(clprod12, acc);
    const __m128i newRandex = _mm_xor_si128(lanemulhrs(acc, step.rand), step.rand);
    _mm_store_si128(step.prandex, newRandex);

    step.acc = acc;
    step.rand = newRand;
    step.randex = newRandex;
}

static inline __attribute__((always_inline)) void minecase04(verus_lane_step &step)
{
    const __m128i add1 = _mm_xor_si128(step.rand, step.buf);
    const __m128i clprod1 = _mm_clmulepi64_si128(add1, add1, 0x10);
    __m128i acc = _mm_xor_si128(clprod1, step.acc);
    const __m128i clprod2 = _mm_clmulepi64_si128(step.buf, step.buf, 0x10);
    acc = _mm_xor_si128(clprod2, acc);
    const __m128i newRandex = _mm_xor_si128(lanemulhrs(acc, step.rand), step.rand);
    _mm_store_si128(step.prandex, newRandex);

    const __m128i add12 = _mm_xor_si128(step.randex, step.pairBuf);
    acc = _mm_xor_si128(add12, acc);
    const __m128i newRand = _mm_xor_si128(lanemulhrs(acc, step.randex), step.randex);
    _mm_store_si128(step.prand, newRand);

    step.acc = acc;
    step.rand = newRand;
    step.randex = newRandex;
}

static inline __attribute__((always_inline)) void minecase08(verus_lane_step &step)
{
    const __m128i add1 = _mm_xor_si128(step.randex, step.buf);
    __m128i acc = _mm_xor_si128(add1, step.acc);
    const __m128i newRand = _mm_xor_si128(lanemulhrs(acc, step.randex), step.randex);
    _mm_store_si128(step.prand, newRand);

    const __m128i add12 = _mm_xor_si128(step.rand, step.pairBuf);
    const __m128i clprod12 = _mm_clmulepi64_si128(add12, add12, 0x10);
    acc = _mm_xor_si128(clprod12, acc);
    const __m128i clprod22 = _mm_clmulepi64_si128(step.pairBuf, step.pairBuf, 0x10);
    acc = _mm_xor_si128(clprod22, acc);
    const __m128i newRandex = _mm_xor_si128(lanemulhrs(acc, step.rand), step.rand);
    _mm_store_si128(step.prandex, newRandex);

    step.acc = acc;
    step.rand = newRand;
    step.randex = newRandex;
}

static inline __attribute__((always_inline)) void minecase0c(verus_lane_step &step)
{
    const __m128i add1 = _mm_xor_si128(step.rand, step.pairBuf);
    const int32_t divisor = static_cast<uint32_t>(step.selector);
    __m128i acc = _mm_xor_si128(add1, step.acc);
    const int64_t dividend = _mm_cvtsi128_si64(acc);
    const __m128i modulo = _mm_cvtsi32_si128(dividend % divisor);
    acc = _mm_xor_si128(modulo, acc);
    const __m128i newRandex = _mm_xor_si128(lanemulhrs(acc, step.rand), step.rand);
    _mm_store_si128(step.prandex, newRandex);

    const __m128i add12 = _mm_xor_si128(step.randex, step.buf);
    const __m128i clprod12 = _mm_clmulepi64_si128(add12, add12, 0x10);
    const __m128i clprod22 = _mm_clmulepi64_si128(step.buf, step.buf, 0x10);
    const __m128i oddAcc = _mm_xor_si128(clprod22, _mm_xor_si128(clprod12, acc));
    const __m128i oddRand = _mm_xor_si128(lanemulhrs(oddAcc, step.randex), step.randex);
    const __m128i evenAcc = _mm_xor_si128(step.buf, acc);
    const __m128i newRand = selectbits(step.randex, oddRand, dividend & 1);
    _mm_store_si128(step.prand, newRand);

    step.acc = selectbits(evenAcc, oddAcc, dividend & 1);
    step.rand = newRand;
    step.randex = newRandex;
}

static inline __attribute__((always_inline)) void minecase10(verus_lane_step &step)
{
    const __m128i *rc = step.prand;
    __m128i tmp;
    __m128i temp1 = step.pairBuf;
    __m128i temp2 = step.buf;

    AES2(temp1, temp2, 0);
    MIX2(temp1, temp2);

    AES2(temp1, temp2, 4);
    MIX2(temp1, temp2);

    AES2(temp1, temp2, 8);
    MIX2(temp1, temp2);

    const __m128i acc = _mm_xor_si128(temp2, _mm_xor_si128(temp1, step.acc));
    const __m128i newRandex = _mm_xor_si128(step.rand, lanemulhrs(acc, step.rand));
    _mm_store_si128(step.prandex, newRandex);
    _mm_store_si128(step.prand, step.randex);

    step.acc = acc;
    step.rand = step.randex;
    step.randex = newRandex;
}

static inline __attribute__((always_inline)) __m128i selectorbit(__m128i selector, int bit)
{
    return _mm_cmpgt_epi64(_mm_setzero_si128(), _mm_slli_epi64(selector, 63 - bit));
}

static inline __attribute__((always_inline)) __m128i roundsatleast(__m128i selector, int round)
{
    return _mm_cmpgt_epi64(_mm_srli_epi64(selector, 61), _mm_set1_epi64x(round - 1));
}

static inline __attribute__((always_inline)) __m128i choose(__m128i whenClear, __m128i whenSet, __m128i mask)
{
    return _mm_xor_si128(whenClear, _mm_and_si128(_mm_xor_si128(whenClear, whenSet), mask));
}

#if !defined(__clang__) && !defined(__arm__) && !defined(__aarch64__)
static inline __attribute__((always_inline)) __m128i choosesign(__m128i whenClear, __m128i whenSet, __m128i sign)
{
    return _mm_castpd_si128(_mm_blendv_pd(_mm_castsi128_pd(whenClear), _mm_castsi128_pd(whenSet), _mm_castsi128_pd(sign)));
}

static inline __attribute__((always_inline)) __m128i choosebit(__m128i whenClear, __m128i whenSet, __m128i selector, int bit)
{
    return choosesign(whenClear, whenSet, _mm_slli_epi64(selector, 63 - bit));
}

static inline __attribute__((always_inline)) __m128i chooseifround(__m128i whenClear, __m128i whenSet, __m128i selector, int round)
{
    return choosesign(whenClear, whenSet, _mm_sub_epi64(_mm_set1_epi64x(round - 1), _mm_srli_epi64(selector, 61)));
}
#else
static inline __attribute__((always_inline)) __m128i choosebit(__m128i whenClear, __m128i whenSet, __m128i selector, int bit)
{
    return choose(whenClear, whenSet, selectorbit(selector, bit));
}

static inline __attribute__((always_inline)) __m128i chooseifround(__m128i whenClear, __m128i whenSet, __m128i selector, int round)
{
    return choose(whenClear, whenSet, roundsatleast(selector, round));
}
#endif

static inline __attribute__((always_inline)) void aesclmulround(verus_lane_step &step, const __m128i *&roundKey, uint64_t &aesRoundOffset, uint64_t round, uint64_t active)
{
    const uint64_t clmul = (step.selector >> (28 + round)) & 1;
    const __m128i onekey = _mm_load_si128(roundKey);
    roundKey += active;

    const __m128i add1 = _mm_xor_si128(onekey, round & 1 ? step.buf : step.pairBuf);
    const __m128i clprod1 = _mm_clmulepi64_si128(add1, add1, 0x10);

    __m128i temp1 = _mm_aesenc_si128(onekey, roundKey[aesRoundOffset]);
    __m128i temp2 = _mm_aesenc_si128(round & 1 ? step.pairBuf : step.buf, roundKey[aesRoundOffset + 1]);
    temp1 = _mm_aesenc_si128(temp1, roundKey[aesRoundOffset + 2]);
    temp2 = _mm_aesenc_si128(temp2, roundKey[aesRoundOffset + 3]);
    const __m128i mixed = _mm_xor_si128(_mm_unpacklo_epi32(temp1, temp2), _mm_unpackhi_epi32(temp1, temp2));

    const __m128i selector = _mm_set1_epi64x(static_cast<int64_t>(step.selector));
    __m128i chosen = choosebit(mixed, clprod1, selector, 28 + static_cast<int>(round));
    if (!(__builtin_constant_p(active) && active))
        chosen = chooseifround(_mm_setzero_si128(), chosen, selector, static_cast<int>(round));
    step.acc = _mm_xor_si128(step.acc, chosen);
    aesRoundOffset += ((clmul ^ 1) & active) << 2;
}

static inline __attribute__((always_inline)) void minecase14(verus_lane_step &step, bool manyRounds)
{
    const uint64_t rounds = step.selector >> 61;
    const __m128i *roundKey = step.prand;
    uint64_t aesRoundOffset = 0;

    if (manyRounds)
    {
        aesclmulround(step, roundKey, aesRoundOffset, 7, rounds >= 7);
        aesclmulround(step, roundKey, aesRoundOffset, 6, rounds >= 6);
        aesclmulround(step, roundKey, aesRoundOffset, 5, rounds >= 5);
        aesclmulround(step, roundKey, aesRoundOffset, 4, 1);
        aesclmulround(step, roundKey, aesRoundOffset, 3, 1);
        aesclmulround(step, roundKey, aesRoundOffset, 2, 1);
        aesclmulround(step, roundKey, aesRoundOffset, 1, 1);
    }
    else
    {
        aesclmulround(step, roundKey, aesRoundOffset, 3, rounds >= 3);
        aesclmulround(step, roundKey, aesRoundOffset, 2, rounds >= 2);
        aesclmulround(step, roundKey, aesRoundOffset, 1, rounds >= 1);
    }
    aesclmulround(step, roundKey, aesRoundOffset, 0, 1);

    const __m128i newRandex = _mm_xor_si128(step.rand, lanemulhrs(step.acc, step.rand));
    _mm_store_si128(step.prandex, newRandex);
    _mm_store_si128(step.prand, step.randex);

    step.rand = step.randex;
    step.randex = newRandex;
}

static inline __attribute__((always_inline)) void minecase14few(verus_lane_step &step)
{
    minecase14(step, false);
}

static inline __attribute__((always_inline)) void minecase14many(verus_lane_step &step)
{
    minecase14(step, true);
}

static inline __attribute__((always_inline)) void moduloclmulround(verus_lane_step &step, const __m128i *&roundKey, __m128i &onekey, uint64_t divisorSize, uint64_t reciprocal, uint64_t round, uint64_t active)
{
    const uint64_t modulo = (step.selector >> (28 + round)) & 1;
    const __m128i key = _mm_load_si128(roundKey);
    roundKey += active;

    const __m128i dividendKey = _mm_xor_si128(key, round & 1 ? step.buf : step.pairBuf);
    const __m128i remainder = _mm_cvtsi32_si128(signedremainder(_mm_cvtsi128_si64(dividendKey), divisorSize, reciprocal));

    const __m128i add1 = _mm_xor_si128(key, round & 1 ? step.pairBuf : step.buf);
    const __m128i clmulKey = _mm_clmulepi64_si128(add1, add1, 0x10);
    const __m128i clprod2 = lanemulhrs(step.acc, clmulKey);

    const __m128i selector = _mm_set1_epi64x(static_cast<int64_t>(step.selector));
    __m128i picked = choosebit(clprod2, remainder, selector, 28 + static_cast<int>(round));
    const __m128i pickedKey = choosebit(clmulKey, dividendKey, selector, 28 + static_cast<int>(round));
    if (__builtin_constant_p(active) && active)
    {
        onekey = pickedKey;
    }
    else
    {
        picked = chooseifround(_mm_setzero_si128(), picked, selector, static_cast<int>(round));
        onekey = chooseifround(onekey, pickedKey, selector, static_cast<int>(round));
    }
    step.acc = _mm_xor_si128(step.acc, picked);
}

static inline __attribute__((always_inline)) void minecase18(verus_lane_step &step, bool manyRounds)
{
    const uint64_t rounds = step.selector >> 61;
    const int64_t divisor = static_cast<int32_t>(static_cast<uint32_t>(step.selector));
    const uint64_t divisorSign = static_cast<uint64_t>(divisor >> 63);
    const uint64_t divisorSize = (static_cast<uint64_t>(divisor) ^ divisorSign) - divisorSign;
    const uint64_t reciprocal = ~static_cast<uint64_t>(0) / divisorSize;
    const __m128i *roundKey = step.prand;
    __m128i onekey = _mm_setzero_si128();

    if (manyRounds)
    {
        moduloclmulround(step, roundKey, onekey, divisorSize, reciprocal, 7, rounds >= 7);
        moduloclmulround(step, roundKey, onekey, divisorSize, reciprocal, 6, rounds >= 6);
        moduloclmulround(step, roundKey, onekey, divisorSize, reciprocal, 5, rounds >= 5);
        moduloclmulround(step, roundKey, onekey, divisorSize, reciprocal, 4, 1);
        moduloclmulround(step, roundKey, onekey, divisorSize, reciprocal, 3, 1);
        moduloclmulround(step, roundKey, onekey, divisorSize, reciprocal, 2, 1);
        moduloclmulround(step, roundKey, onekey, divisorSize, reciprocal, 1, 1);
    }
    else
    {
        moduloclmulround(step, roundKey, onekey, divisorSize, reciprocal, 3, rounds >= 3);
        moduloclmulround(step, roundKey, onekey, divisorSize, reciprocal, 2, rounds >= 2);
        moduloclmulround(step, roundKey, onekey, divisorSize, reciprocal, 1, rounds >= 1);
    }
    moduloclmulround(step, roundKey, onekey, divisorSize, reciprocal, 0, 1);

    const __m128i newRand = _mm_xor_si128(step.randex, step.acc);
    _mm_store_si128(step.prandex, onekey);
    _mm_store_si128(step.prand, newRand);

    step.rand = newRand;
    step.randex = onekey;
}

static inline __attribute__((always_inline)) void minecase18few(verus_lane_step &step)
{
    minecase18(step, false);
}

static inline __attribute__((always_inline)) void minecase18many(verus_lane_step &step)
{
    minecase18(step, true);
}

static inline __attribute__((always_inline)) void minecase1c(verus_lane_step &step)
{
    const __m128i add1 = _mm_xor_si128(step.buf, step.randex);
    const __m128i clprod1 = _mm_clmulepi64_si128(add1, add1, 0x10);
    __m128i acc = _mm_xor_si128(clprod1, step.acc);
    const __m128i newRand = _mm_xor_si128(lanemulhrs(acc, step.randex), step.randex);
    _mm_store_si128(step.prand, newRand);

    acc = _mm_xor_si128(step.rand, acc);
    acc = _mm_xor_si128(step.pairBuf, acc);
    const __m128i newRandex = _mm_xor_si128(lanemulhrs(acc, step.rand), step.rand);
    _mm_store_si128(step.prandex, newRandex);

    step.acc = acc;
    step.rand = newRand;
    step.randex = newRandex;
}

template <void (*MineCase)(verus_lane_step &)>
static inline __attribute__((always_inline)) void minelaneclass(verus_mine_lanes *lanes, uint64_t pending, uint32_t round, uint64_t keyMask, bool v2_3)
{
    for (; pending; pending &= pending - 1)
    {
        const uint32_t lane = static_cast<uint32_t>(__builtin_ctzll(pending));
        verus_lane_step step = beginlanestep(lanes, reinterpret_cast<__m128i *>(lanes->laneKey[lane]), lane, round, keyMask);
        MineCase(step);
        finishlanestep(lanes, lane, round, step, v2_3);
    }
}


} // namespace

/* VerusHash key: 8832 bytes; CLHash mutates the first 8192 (512 vectors). */
static const uint64_t kLaneKeySize = 8832;
static const uint64_t kLaneKeyMask = 511;
static const int kLaneNonceBytes = 15;

extern "C" uint32_t verus_lanes_max(void)
{
    return VERUS_MINE_LANES;
}

/*
 * Hash nonces counter, counter+1, ... counter+count-1 (count <= 64) of one
 * job. blockhash_half is scanhash_verus's 64-byte job buffer, nonce_tmpl its
 * 15-byte nonce_space (the counter goes in bytes 11..14, little-endian, as in
 * scanhash_verus), key the pristine CLHash key of this job. word7[i] gets word
 * 7 of nonce counter+i's hash, as haraka512_keyed_native computes it. Returns
 * false only if the per-thread lane buffer could not be allocated.
 */
extern "C" bool verus_lanes_hash_word7(const uint8_t *blockhash_half, const uint8_t *nonce_tmpl,
    uint32_t counter, uint32_t count, const void *key, bool v2_3, uint32_t *word7)
{
    verus_mine_lanes *lanes = minelanes(kLaneKeySize);
    if (!lanes)
        return false;
    if (count > VERUS_MINE_LANES)
        count = VERUS_MINE_LANES;

    const __m128i *hashKey = static_cast<const __m128i *>(key);
    const uint64_t keyMask = kLaneKeyMask;
    const uint64_t laneKeyBytes = lanekeybytes(kLaneKeySize);
    unsigned char *laneKeys = reinterpret_cast<unsigned char *>(lanes) + sizeof(verus_mine_lanes);

    /* The key is a function of the first 32 bytes of the job buffer. The lane
     * copies are restored after every hash, so they stay valid until it
     * changes. */
    if (!lanes->keyedLanes || memcmp(lanes->seed, blockhash_half, sizeof(lanes->seed)) != 0)
    {
        memcpy(lanes->seed, blockhash_half, sizeof(lanes->seed));
        lanes->keyedLanes = 0;
    }
    for (; lanes->keyedLanes < count; lanes->keyedLanes++)
        memcpy(laneKeys + lanes->keyedLanes * laneKeyBytes, hashKey, kLaneKeySize);

    const __m128i firstAcc = _mm_load_si128(hashKey + (keyMask + 2));
    const unsigned char firstClass = mineclass(_mm_cvtsi128_si64(firstAcc));

    for (uint32_t lane = 0; lane < VERUS_MINE_LANES; lane++)
    {
        lanes->nextClass[lane] = lane < count ? firstClass : static_cast<unsigned char>(VERUS_MINE_IDLE);
        lanes->laneKey[lane] = laneKeys + lane * laneKeyBytes;
    }

    for (uint32_t lane = 0; lane < count; lane++)
    {
        /* scanhash_verus's prepare_hash_buf: bytes 0..31 job, 32..46 nonce,
         * 47..62 bytes 0..15, 63 byte 0. */
        unsigned char *buf = lanes->buf[lane];
        const uint32_t n = counter + lane;
        memcpy(buf, blockhash_half, 32);
        memcpy(buf + 32, nonce_tmpl, kLaneNonceBytes);
        memcpy(buf + 32 + 11, &n, sizeof(n));
        memcpy(buf + 47, blockhash_half, 16);
        buf[63] = blockhash_half[0];

        const __m128i *block = reinterpret_cast<const __m128i *>(buf);
        const __m128i pbuf[4] = {_mm_xor_si128(block[0], block[2]), _mm_xor_si128(block[1], block[3]), block[2], block[3]};
        for (int i = 0; i < 4; i++)
        {
            verus_lane_operands &operands = lanes->operands[lane][i];
            operands.buf = pbuf[i];
            operands.pairBuf = pbuf[i ^ 1];
            operands.mixFirst = _mm_xor_si128(pbuf[i], pbuf[i ^ 3]);
            operands.mixSecond = _mm_xor_si128(_mm_xor_si128(pbuf[i ^ 1], pbuf[i ^ 2]), pbuf[i]);
        }
        _mm_store_si128(lanes->acc + lane, firstAcc);
    }

    for (uint32_t round = 0; round < VERUS_MINE_ROUNDS; round++)
    {
        uint64_t pending[VERUS_MINE_CLASSES];
        laneclasses(lanes->nextClass, pending);
        if (v2_3)
        {
            minelaneclass<minecase00>(lanes, pending[0], round, keyMask, true);
            minelaneclass<minecase04>(lanes, pending[1], round, keyMask, true);
            minelaneclass<minecase08>(lanes, pending[2], round, keyMask, true);
            minelaneclass<minecase0c>(lanes, pending[3], round, keyMask, true);
            minelaneclass<minecase10>(lanes, pending[4], round, keyMask, true);
            minelaneclass<minecase14few>(lanes, pending[5], round, keyMask, true);
            minelaneclass<minecase18few>(lanes, pending[6], round, keyMask, true);
            minelaneclass<minecase1c>(lanes, pending[7], round, keyMask, true);
            minelaneclass<minecase14many>(lanes, pending[8], round, keyMask, true);
            minelaneclass<minecase18many>(lanes, pending[9], round, keyMask, true);
        }
        else
        {
            minelaneclass<minecase00>(lanes, pending[0], round, keyMask, false);
            minelaneclass<minecase04>(lanes, pending[1], round, keyMask, false);
            minelaneclass<minecase08>(lanes, pending[2], round, keyMask, false);
            minelaneclass<minecase0c>(lanes, pending[3], round, keyMask, false);
            minelaneclass<minecase10>(lanes, pending[4], round, keyMask, false);
            minelaneclass<minecase14few>(lanes, pending[5], round, keyMask, false);
            minelaneclass<minecase18few>(lanes, pending[6], round, keyMask, false);
            minelaneclass<minecase1c>(lanes, pending[7], round, keyMask, false);
            minelaneclass<minecase14many>(lanes, pending[8], round, keyMask, false);
            minelaneclass<minecase18many>(lanes, pending[9], round, keyMask, false);
        }
    }

    for (uint32_t lane = 0; lane < count; lane++)
    {
        unsigned char *buf = lanes->buf[lane];
        __m128i *laneKey = reinterpret_cast<__m128i *>(laneKeys + lane * laneKeyBytes);

        const __m128i acc = _mm_xor_si128(_mm_load_si128(lanes->acc + lane), lazyLengthHash(1024, 64));
        const uint64_t intermediate = precompReduction64(acc);

        /* scanhash_verus's finalize_verus_hash. */
        memcpy(buf + 47, &intermediate, 8);
        memcpy(buf + 55, &intermediate, 8);
        buf[63] = static_cast<unsigned char>(intermediate);

        alignas(16) uint32_t hash[8] = {0};
        haraka512_keyed_native(reinterpret_cast<unsigned char *>(hash), buf,
            reinterpret_cast<const uint8x16_t *>(laneKey + (intermediate & keyMask)));
        word7[lane] = hash[7];

        for (int i = 0; i < 2 * VERUS_MINE_ROUNDS; i++)
        {
            const uint32_t offset = lanes->touched[lane][i];
            _mm_store_si128(reinterpret_cast<__m128i *>(reinterpret_cast<unsigned char *>(laneKey) + offset),
                _mm_load_si128(reinterpret_cast<const __m128i *>(reinterpret_cast<const unsigned char *>(hashKey) + offset)));
        }
    }
    return true;
}
#endif /* __aarch64__ */
