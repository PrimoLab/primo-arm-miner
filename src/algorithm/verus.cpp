/*
 * SPDX-License-Identifier: GPL-3.0-or-later AND MIT
 * Copyright (C) 2026 PrimoLab (primolab.dev)
 * Part of Primo ARM Miner. Additional terms under section 7 of the GNU GPL
 * version 3 apply to this file: see the NOTICE file.
 */
/*
 * VerusHash mining and verification path for Primo ARM Miner.
 *
 * This translation unit contains the native ARM integration used by the
 * coordinator while preserving the existing high-performance scan flow.
 * Substantially rewritten on 2026-03-16 from earlier GPL-licensed mining
 * software ancestry. See LICENSE and PROVENANCE.md.
 *
 * The key generation, half-hash and finalization flow follow the VerusHash
 * construction: Copyright (c) 2018 Michael Toutonghi and Copyright (c)
 * 2018, 2023 The Verus Developers, distributed under the MIT license
 * (http://www.opensource.org/licenses/mit-license.php).
 */

#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#if defined(__APPLE__)
#include <atomic>
#endif

#define VERUS_KEY_SIZE 8832
#define VERUS_KEY_SIZE128 552
#define VERUS_CLHASH_MUT_SLOTS 32

#ifndef VERUS_KEY_VECTORS
#define VERUS_KEY_VECTORS VERUS_KEY_SIZE128
#endif

#ifndef VERUS_GPRAND_SLOTS
// Sized to the logical mutation count. The historical 512-vector padding
// ("stable A76 stack layout") was re-measured 2026-07-10 (RK3588, interleaved
// 90s brackets): 32 slots is +0.3% on 4T A55 (2263->2270 kH/s, smaller frame
// helps the in-order core) and a wash on 4T A76 x2f (5577 vs 5576 kH/s
// medians) — and it cuts ~30 KB of stack per mining thread.
#define VERUS_GPRAND_SLOTS VERUS_CLHASH_MUT_SLOTS
#endif

#include "miner.h"
#include "sched_compat.h"

extern "C" {
#include "cpu_features.h"
#include "haraka_native.h"
#include "clhash_native.h"
}

#if defined(__GNUC__) || defined(__clang__)
#define VERUS_ALWAYS_INLINE __attribute__((always_inline)) inline
#else
#define VERUS_ALWAYS_INLINE inline
#endif

static bool native_available = false;
static pthread_once_t native_init_once = PTHREAD_ONCE_INIT;

using verus_vec128_t = uint8x16_t;

namespace {
constexpr size_t kHashStateBytes = 64;
constexpr size_t kHarakaChunkBytes = 32;
constexpr uint32_t kChainKeyBlocks = VERUS_KEY_SIZE / kHarakaChunkBytes;
constexpr uint32_t kClHashKeyMask = 511;
constexpr uint32_t kNonceWordIndex = 30;
constexpr size_t kHeaderBytes = 140;
constexpr size_t kMergedMiningPrefixBytes = 3;
constexpr size_t kSolutionBytes = 1344;
constexpr size_t kSerializedJobBytes = kHeaderBytes + kMergedMiningPrefixBytes + kSolutionBytes;
constexpr size_t kStoredSolutionBytes = kMergedMiningPrefixBytes + kSolutionBytes;
constexpr size_t kSolutionNonceOffset = VERUS_SOLUTION_NONCE_OFFSET;
constexpr size_t kNonceBytes = VERUS_NONCE_TAIL_BYTES;
const unsigned char kMergedMiningPrefix[kMergedMiningPrefixBytes] = { 0xfd, 0x40, 0x05 };
/* Solution version (first solution byte) from which the chain hashes with
 * VerusHash 2.3 (VerusCoin SOLUTION_VERUSHHASH_V2_3 = CActivationHeight::
 * SOLUTION_VERUSV9), and the newest version this miner knows how to hash. A
 * job with a newer one is not hashed at all (see scanhash_verus): every share
 * from it would be wrong. */
constexpr uint8_t kSolutionVersionV23 = 9;
constexpr uint8_t kSolutionVersionMax = 9;
}  // namespace

static void init_native_functions()
{
    init_cpu_features();

    if (!has_armv8_crypto_support()) {
        applog(LOG_ERR, "Verus native path requires ARMv8 crypto extensions (AES + PMULL)");
        native_available = false;
        return;
    }

    applog(LOG_INFO, "Using pure ARM NEON Verus path");
    load_constants_native();
    native_available = true;
}

extern "C" bool verus_init_runtime(void)
{
    pthread_once(&native_init_once, init_native_functions);
    return native_available;
}

/* Decide whether this thread should run the two-nonce interleaved CLHash.
 * The win comes from out-of-order execution overlapping the two serial
 * dependency chains; in-order little cores can't do that (measured ±1%,
 * SoC-dependent: +1.4% RK3588 A55, −0.9% Exynos 9820 A55 — x1 stays the
 * LITTLE default). Unknown/homogeneous topologies default to x2 because the
 * payoff is asymmetric (+24% on OoO vs ~±1% on in-order) -- except a board
 * whose cores are ALL Cortex-A53, measured: x2 -6.8% on 4x A53 (Exynos 8895
 * LITTLE cluster, five interleaved legs each, disjoint) and -3.4% median on
 * one core of an Allwinner H618, both against x1 with the A55-tuned entry.
 * Gated on the part, not on "no big core": an unrecognised big core is also
 * classified LITTLE, and x1 there would cost it ~24%. For the same reason a
 * core inside a big/LITTLE topology that neither its MIDR nor a usable clock
 * placed reads big_or_unknown, and takes x2 like an unknown topology. */
static bool verus_use_x2_for_current_cpu(void)
{
	const char *e = getenv("VERUS_X2");
	if (e && e[0])
		return e[0] != '0';
	/* Before the big/LITTLE split: an octa-A53 SoC with two clusters at
	 * different clocks (MT6750, Kirin 659) has its faster cluster marked big
	 * by the frequency fallback, and those A53s would take x2 otherwise. */
	if (g_all_cores_cortex_a53 || g_all_cores_known_little)
		return false;

	if (g_num_big_cores > 0 && g_num_little_cores > 0) {
		int cpu = sched_getcpu();
		if (cpu >= 0) {
			for (int i = 0; i < g_num_cpus; i++) {
				if (g_cpu_cores[i].cpu_id == cpu)
					return g_cpu_cores[i].big_or_unknown;
			}
		}
	}
	return true;
}

/* Decide whether this thread's x2 pair should run the two keyed Haraka
 * finalizers INTERLEAVED (haraka512_keyed_x2_native) or one after the other.
 * Interleaving overlaps eight AES states instead of four: it pays on wide
 * out-of-order cores and costs on the A75 generation.
 *
 * MEASURED (2026-09-05, A/B/B/A, --cpu-affinity, repin-verified per leg):
 *     Cortex-A76    RK3588       4T  +1.91%  (fused x2)
 *     Mongoose M4   Exynos 9820  2T  +1.87%  (plain x2)
 *     Mongoose M3   Exynos 9810  4T  +1.9%   (plain x2; 2026-10-19, at 1261 MHz)
 *     Cortex-A75    Exynos 9820  2T  -0.62 / -0.72%  (two runs)
 *     Kryo 385 Gold SDM845       4T  -1.08%
 * The LITTLE path runs x1, so A55-class cores never reach this decision.
 *
 * This is NOT a fused-vs-plain split: the A76 gains on fused and the A75 loses
 * on fused. It tracks the core generation, and the sign flips at A75 -> A76.
 *
 * ALLOWLIST, structured exactly like verus_use_fused_for_current_cpu(): family
 * inclusion for ARM-designed parts of the A76 generation and later, and
 * measured-only entries for custom / Qualcomm-numbered cores. An unknown part,
 * or a failed CPU detection, keeps the ORIGINAL finalizer — the conservative
 * side, matching the fused policy. It was briefly written as a blocklist
 * (default on, A75 excluded); that was wrong twice over: half the big-core
 * families measured so far REGRESS, and the "downside is only ~1%" bound it
 * assumed is not established on unmeasured silicon.
 * VERUS_PAIRED_HARAKA=0/1 forces. */
static bool verus_use_paired_haraka_for_current_cpu(void)
{
	const char *e = getenv("VERUS_PAIRED_HARAKA");
	if (e && e[0])
		return e[0] != '0';

	int cpu = sched_getcpu();
	if (cpu < 0)
		return false;
	for (int i = 0; i < g_num_cpus; i++) {
		if (g_cpu_cores[i].cpu_id != cpu)
			continue;
		/* Samsung Mongoose M4 (0x53/0x003): measured +1.87% on an Exynos 9820.
		 * Mongoose M3 (0x53/0x002): measured +1.9% on an Exynos 9810 (Galaxy
		 * S9, 4 cores held at 1261 MHz, 2463 -> 2511 kH/s, three interleaved
		 * legs each, disjoint; VERUS_X2_SELFTEST clean). Implementer-gated, and
		 * per-part rather than family-wide — the older Mongoose (M1/M2 both
		 * report 0x001) is a narrower core and is NOT enabled until someone
		 * brackets an S8. Note this is the one family excluded from fused
		 * dispatch (M4 -24%, M3 -3..-7%), so it reaches here on plain x2. */
		if (g_cpu_cores[i].implementer == 0x53 &&
		    (g_cpu_cores[i].part_number == 0x003 ||
		     g_cpu_cores[i].part_number == 0x002))
			return true;
		/* Qualcomm: measured-only, because 0x8xx is Qualcomm's own numbering
		 * space. Kryo 385 Gold (0x802, SDM845) is a licensed Cortex-A75 and
		 * measured -1.08%, regressing HARDER than the stock part — so it is
		 * excluded by omission, like every other unmeasured Qualcomm part
		 * (0x804 Kryo 4XX/5XX, 0x001 Oryon). */
		if (g_cpu_cores[i].implementer != 0x41)
			return false;
		switch (g_cpu_cores[i].part_number) {
		/* Cortex-A75 (0xD0A) is deliberately ABSENT: measured -0.62/-0.72%.
		 * It is the generation immediately below the cutoff, so do not add it
		 * back by pattern-matching the fused list, which does include it. */
		case 0xD0B: /* Cortex-A76 — measured +1.91% */
		case 0xD0D: /* Cortex-A77  */
		case 0xD41: /* Cortex-A78  */
		case 0xD4B: /* Cortex-A78C */
		case 0xD44: /* Cortex-X1   */
		case 0xD4C: /* Cortex-X1C  */
		case 0xD47: /* Cortex-A710 */
		case 0xD48: /* Cortex-X2   */
		case 0xD4D: /* Cortex-A715 */
		case 0xD4E: /* Cortex-X3   */
		case 0xD81: /* Cortex-A720 */
		case 0xD82: /* Cortex-X4   */
		case 0xD87: /* Cortex-A725 */
		case 0xD85: /* Cortex-X925 */
		case 0xD8B: /* C1-Pro      */
		case 0xD8C: /* C1-Ultra    */
		case 0xD90: /* C1-Premium  */
			/* A76 and later ARM designs are all strictly wider/deeper than
			 * the A76 that measured +1.91%, so the family is included on the
			 * same reasoning the fused allowlist uses. Only the A76 itself is
			 * measured; if a tester ever reports a regression on one of these,
			 * remove that single case rather than the whole family. */
			return true;
		default:
			return false;
		}
	}
	return false;
}

/* Decide whether this thread's x2 loop should use the fused 64-way dispatch.
 * The win (one mispredict bubble per pair-iteration instead of two serialized
 * ones) depends on the front-end swallowing a ~37KB jump-table body: measured
 * +5.9% on Cortex-A76 and +9% on Cortex-A75, but -24% on Samsung Mongoose M4
 * (and -3..-7% on the M3, Exynos 9810).
 * Default fused only on ARM-designed big cores of the A75+ generation, plus
 * MEASURED custom cores (Oryon, Kryo 385 Gold, Mongoose M2); other custom cores
 * (Samsung M1/M3/M4) and older ARM parts (A73 and earlier) stay on the
 * per-chain dispatch. VERUS_FUSE=0/1 forces.
 * NOTE: when ARM ships a new big-core part, add it BOTH here and to
 * is_big_core() in cpu_features.c — the lists overlap but serve different
 * policies (big-core classification spans Samsung/Qualcomm parts too). */
static bool verus_use_fused_for_current_cpu(void)
{
	const char *e = getenv("VERUS_FUSE");
	if (e && e[0])
		return e[0] != '0';

#if defined(__APPLE__)
	/* macOS has no sched_getcpu() equivalent (Apple's scheduler doesn't
	 * expose which core a thread lands on), so the per-core MIDR lookup
	 * below never runs here — default from direct measurement instead.
	 * Fused wins uniformly on Apple Silicon's OoO cores: +19% on M1 Max
	 * P-cores (13.82 -> 16.44 MH/s) and +14% spanning all 10 P+E cores
	 * (15.33 -> 17.47 MH/s), 2026-07-07. Unlike the narrow in-order/
	 * mid-OoO cores that lose to the jump table (Samsung Mongoose M4:
	 * -24%), both Firestorm/Icestorm-class cores swallow it fine. */
	return true;
#else

	int cpu = sched_getcpu();
	if (cpu < 0)
		return false;
	for (int i = 0; i < g_num_cpus; i++) {
		if (g_cpu_cores[i].cpu_id != cpu)
			continue;
		/* Qualcomm Oryon (Snapdragon X Elite / 8 Elite, MIDR 0x51/0x001):
		 * measured +3.3% with fused on a 12-core X Elite (24.12 vs 23.36 MH/s,
		 * a tester, 2026-06-15) — a custom core that, unlike the Samsung Mongoose
		 * M4 (-24%), has a wide enough front-end to swallow the jump table.
		 * Checked implementer-first because part 0x001 collides with the Samsung
		 * Exynos M1/M2 (0x53/0x001): the M1 stays on per-chain dispatch, the M2
		 * is allowlisted by its variant below. */
		if (g_cpu_cores[i].implementer == 0x51 &&
		    g_cpu_cores[i].part_number == 0x001)
			return true;
		/* Qualcomm Kryo "Gold" cores are LICENSED ARM designs, so they track
		 * their stock equivalent rather than behaving like a custom core:
		 * Kryo 385 Gold (0x802, SDM845) IS a Cortex-A75 and measured +9.4% on
		 * a Galaxy S9 (SM-G960U1, single-thread interleaved A/B, 2026-07-29)
		 * against +9% for stock A75 above. Bit-exactness was confirmed on that
		 * silicon first (VERUS_X2_SELFTEST=1, 75 s under load, zero
		 * mismatches). Implementer-gated for the same reason as Oryon: 0x8xx
		 * part numbers are Qualcomm's own numbering space.
		 * NOT added: 0x804 (Kryo 4XX/5XX Gold/Prime, A76/A77-class, SD855/865)
		 * — the same rationale predicts a win and the installed base is far
		 * larger, but no test device can measure it, and this list
		 * stays measured-only because Mongoose M4 was -24%. */
		if (g_cpu_cores[i].implementer == 0x51 &&
		    g_cpu_cores[i].part_number == 0x802)
			return true;
		/* Samsung Mongoose M2 (Exynos 8895, Galaxy S8 — MIDR 0x53/0x001,
		 * VARIANT 4): measured +7.85% with fused on 4x M2 at 1703 MHz
		 * (2026-10-20: five interleaved legs each, 2774.9-2787.8 vs
		 * 3003.1-3004.8 kH/s, disjoint; VERUS_X2_SELFTEST clean over 150 s).
		 * A Samsung custom core that, unlike the M3 (-3..-7%) and the M4
		 * (-24%), takes the fused body. Variant-gated because the Exynos M1
		 * (8890) shares part 0x001 and is unmeasured; an unknown variant (-1)
		 * stays per-chain too. */
		if (g_cpu_cores[i].implementer == 0x53 &&
		    g_cpu_cores[i].part_number == 0x001 &&
		    g_cpu_cores[i].variant == 0x4)
			return true;
		/* The part list below is ARM's numbering space only — another
		 * vendor reusing a 0xDxx id must not inherit fused dispatch
		 * (same gate as verus_use_paired_haraka_for_current_cpu). */
		if (g_cpu_cores[i].implementer != 0x41)
			return false;
		switch (g_cpu_cores[i].part_number) {
		case 0xD0A: /* Cortex-A75 — measured +9% */
		case 0xD0B: /* Cortex-A76 — measured +5.9% */
		case 0xD0D: /* Cortex-A77  */
		case 0xD41: /* Cortex-A78  */
		case 0xD4B: /* Cortex-A78C */
		case 0xD44: /* Cortex-X1   */
		case 0xD4C: /* Cortex-X1C  */
		case 0xD47: /* Cortex-A710 */
		case 0xD48: /* Cortex-X2   */
		case 0xD4D: /* Cortex-A715 */
		case 0xD4E: /* Cortex-X3   */
		case 0xD81: /* Cortex-A720 */
		case 0xD82: /* Cortex-X4 (0xD84 was a mislabel — that is Neoverse-V3) */
		case 0xD87: /* Cortex-A725 */
		case 0xD85: /* Cortex-X925 */
		case 0xD8B: /* C1-Pro     */
		case 0xD8C: /* C1-Ultra   */
		case 0xD90: /* C1-Premium */
		/* NOTE: newest ARM A75-descendants (A725/X925/C1) are added on the
		 * design-lineage rationale, not yet per-core measured. Verus fused
		 * self-test (VERUS_X2_SELFTEST=1) still guards correctness; if a tester
		 * device shows a regression, drop its part here (cf. Mongoose M4). */
			return true;
		default:
			return false;
		}
	}
	return false;
#endif
}

/* Function-pointer types for the runtime-selected CLHash variants. Top-level
 * __restrict on the underlying functions' params is not part of the function
 * type, so these unqualified signatures bind to the _asm/_noasm symbols. */
typedef uint64_t (*verus_clhash_x1_fn)(void *, const unsigned char *, uint64_t,
	uint16_t *, uint16_t *, uint64x2_t *, uint64x2_t *);
typedef void (*verus_clhash_x2_fn)(void *, void *, const unsigned char *, const unsigned char *,
	uint64_t, uint16_t *, uint16_t *, uint64x2_t *, uint64x2_t *,
	uint16_t *, uint16_t *, uint64x2_t *, uint64x2_t *, uint64_t *, uint64_t *);

/* Select the hand-asm CLHash variant. It is bit-exact with the portable C path
 * (verified by VERUS_X2_SELFTEST, which references _noasm) and measured
 * net-positive on every core tested — Cortex-A76 (+4%), Samsung Mongoose M4
 * (+3-4%), AND the in-order Cortex-A55 (asm-all 7.46 > asm-big-only 7.38 >
 * C-all 7.19 MH/s, 8T RK3588). So enable it on ALL cores by default; this
 * reproduces the old rk3588-profile behaviour in a single binary (no separate
 * generic build) while keeping a runtime escape. If a future core regresses on
 * the asm (cf. the fused-dispatch Mongoose case), add a MIDR check here to fall
 * back to _noasm for that part. VERUS_ASM=0/1 forces. */
static bool verus_use_asm_for_current_cpu(void)
{
	const char *e = getenv("VERUS_ASM");
	if (e && e[0])
		return e[0] != '0';

	/* No core has shown an asm regression yet, so the blocklist is empty.
	 * Example future fallback:
	 *   int cpu = sched_getcpu();
	 *   if (cpu >= 0) for (int i = 0; i < g_num_cpus; i++)
	 *       if (g_cpu_cores[i].cpu_id == cpu && is_asm_regressing_part(...))
	 *           return false;
	 */
	return true;
}

#if defined(__APPLE__) && defined(__aarch64__)
/* 64-lane CLHash scheduler from VerusCoin v1.3.0-3 (verus_lanes.cpp). */
extern "C" uint32_t verus_lanes_max(void);
extern "C" bool verus_lanes_hash_word7(const uint8_t *blockhash_half, const uint8_t *nonce_tmpl,
	uint32_t counter, uint32_t count, const void *key, bool v2_3, uint32_t *word7);

/* Apple Silicon only, and on by default there: its large caches hold the
 * ~570 KB of per-thread lane keys. Measured on an M1 (8 threads, VerusHash
 * 2.3): 13.3 MH/s against the fused x2's 9.6 MH/s. Cortex cores lose (a
 * Raspberry Pi 5's A76 runs it at 4.2 against 5.3 MH/s), so it is not built
 * for them. VERUS_LANES=0/1 forces. */
static bool verus_use_lanes(void)
{
	const char *e = getenv("VERUS_LANES");
	if (e && e[0])
		return e[0] != '0';
	return true;
}
#endif

static void generate_cl_key(unsigned char *seed_bytes_32, verus_vec128_t *key_buffer)
{
	// Expand the 64-byte half-hash into the CLHash key schedule used by Verus.
	unsigned char *key_ptr = (unsigned char *)key_buffer;
	unsigned char *source_ptr = seed_bytes_32;
	
#pragma clang loop unroll(full) vectorize(enable)
	for (uint32_t block_index = 0; block_index < kChainKeyBlocks; block_index++)
	{
		haraka256_native(key_ptr, source_ptr);

		source_ptr = key_ptr;
		key_ptr += kHarakaChunkBytes;
	}
}

/* Decide whether this thread's x1 loop should use the separately compiled
 * cortex-a55-tuned CLHash entry. Measured +1.27% on an RK3588 A55 cluster
 * (2026-09-05, x1-only tuning; tuning the whole CLHash TU instead cost the
 * A76 -0.41%, which is why this is a per-entry runtime pick and not a
 * project-wide -mtune change).
 *
 * MEASURED ALLOWLIST, exactly like verus_use_fused_for_current_cpu():
 *  - Cortex-A55 (0x41/0xd05): the core it was tuned for, above.
 *  - Cortex-A53 (0x41/0xd03): +0.63% on 4x A53 (Exynos 8895, 2026-10-24,
 *    same binary toggled, five interleaved legs each, disjoint; an earlier
 *    build measured +1.04%, also disjoint).
 *  - Kryo 385 Silver (0x51/0x803, SDM845): +0.41%, +0.27%, +0.49% in three
 *    separate runs, each disjoint. A licensed Cortex-A55, so it tracks the
 *    stock part; implementer-gated because 0x8xx is Qualcomm's numbering.
 * Other LITTLE cores (A510 0xd46, Kryo 2XX/4XX Silver) stay on the default
 * entry until someone brackets them. Force with VERUS_A55_TUNE=0/1. */
static bool verus_use_a55_tune_for_current_cpu(void)
{
	const char *e = getenv("VERUS_A55_TUNE");
	if (e && e[0])
		return e[0] != '0';

	const int cpu = sched_getcpu();
	if (cpu < 0)
		return false;
	for (int i = 0; i < g_num_cpus; ++i) {
		if (g_cpu_cores[i].cpu_id != cpu)
			continue;
		const int impl = g_cpu_cores[i].implementer;
		const int part = g_cpu_cores[i].part_number;
		return (impl == 0x41 && (part == 0xd05 || part == 0xd03)) ||
		       (impl == 0x51 && part == 0x803);
	}
	return false;
}

static VERUS_ALWAYS_INLINE void restore_cl_key_slots(uint16_t * __restrict mutated_slots,
	uint16_t * __restrict mirrored_slots, verus_vec128_t * __restrict key_buffer,
	verus_vec128_t * __restrict preserved_values, verus_vec128_t * __restrict preserved_values_mirror,
	const verus_vec128_t * __restrict pristine)
{
	(void)preserved_values;
	(void)preserved_values_mirror;
#pragma clang loop unroll(full)
	for (unsigned int round = 0; round < VERUS_CLHASH_MUT_SLOTS; ++round) {
		const uint32_t first = uint32_t(mutated_slots[round]) * 16;
		const uint16_t second = mirrored_slots[round];
		memcpy(reinterpret_cast<unsigned char *>(key_buffer) + first,
		       reinterpret_cast<const unsigned char *>(pristine) + first, 16);
		key_buffer[second] = pristine[second];
	}
}


#if PRIMO_CLHASH_X2_JOURNAL_PAIRS
/* Paired-journal twin of restore_cl_key_slots for the two-chain path: the
 * CLHash prologue wrote each round's two saved vectors adjacently (see
 * VERUS_X2_JSLOT_A/B in clhash_native.h), so the pair loads as one LDP.
 * Reverse order is still mandatory -- a slot can be selected more than once
 * across the 32 rounds, and only the last-written value is the pristine one. */
#ifndef PRIMO_VERUS_PAIRED_RESTORE_NOINLINE
#define PRIMO_VERUS_PAIRED_RESTORE_NOINLINE 0
#endif
#if PRIMO_VERUS_PAIRED_RESTORE_NOINLINE
/* Out-of-line: the journal then arrives as a register base, so the two loads
 * sit at offsets 0..1008 and are LDP-eligible. Inlined into the scanner they
 * land at sp+4288.. , far outside LDP's +-1024 scaled immediate range, and no
 * pairing happens at all. */
__attribute__((noinline)) static void restore_cl_key_slots_paired(uint16_t * __restrict mutated_slots,
#else
static VERUS_ALWAYS_INLINE void restore_cl_key_slots_paired(uint16_t * __restrict mutated_slots,
#endif
	uint16_t * __restrict mirrored_slots, verus_vec128_t * __restrict key_buffer,
	verus_vec128_t * __restrict preserved_pairs,
	const verus_vec128_t * __restrict pristine)
{
	(void)pristine;
#pragma clang loop unroll(full)
	for (int round = VERUS_CLHASH_MUT_SLOTS - 1; round >= 0; --round) {
		key_buffer[mutated_slots[round]] = preserved_pairs[2 * round];
		key_buffer[mirrored_slots[round]] = preserved_pairs[2 * round + 1];
	}
}
#endif

static void build_blockhash_half(void *output_hash, unsigned char *input_data, size_t input_len)
{
	unsigned char state[kHashStateBytes] = { 0 };
	while (input_len >= kHarakaChunkBytes) {
		memcpy(state + kHarakaChunkBytes, input_data, kHarakaChunkBytes);
		haraka512_native(state, state);
		input_data += kHarakaChunkBytes;
		input_len -= kHarakaChunkBytes;
	}
	memcpy(state + 32, input_data, kNonceBytes);
	memcpy(state + 47, state, 16);
	memcpy(state + 63, state, 1);
	memcpy(output_hash, state, kHashStateBytes);
}

/* Rebuild the volatile tail of the 64-byte CLHash input: bytes 47..63 are
 * clobbered by the previous hash's intermediate writes, and 32..46 carry the
 * per-hash nonce. Bytes 0..31 stay fixed for the whole job. */
static VERUS_ALWAYS_INLINE void prepare_hash_buf(unsigned char *cur_buf,
	const unsigned char *nonce_bytes)
{
	memcpy(cur_buf + 47, cur_buf, 16);
	memcpy(cur_buf + 63, cur_buf, 1);
	memcpy(cur_buf + 32, nonce_bytes, kNonceBytes);
}

/* Post-CLHash half: fold the intermediate back into the buffer, run the keyed
 * Haraka finalizer, then restore the key slots CLHash mutated. */
static VERUS_ALWAYS_INLINE void finalize_verus_hash(unsigned char *hash, unsigned char *cur_buf,
	uint64_t intermediate, verus_vec128_t * __restrict key_buffer,
	uint16_t * __restrict mutated_slots, uint16_t * __restrict mirrored_slots,
	verus_vec128_t * __restrict preserved_values,
	verus_vec128_t * __restrict preserved_values_mirror,
	const verus_vec128_t * __restrict pristine)
{
	memcpy(cur_buf + 47, &intermediate, 8);
	memcpy(cur_buf + 55, &intermediate, 8);
	cur_buf[63] = static_cast<unsigned char>(intermediate);
	haraka512_keyed_native(hash, cur_buf, key_buffer + (intermediate & kClHashKeyMask));

	restore_cl_key_slots(mutated_slots, mirrored_slots, key_buffer, preserved_values,
	                     preserved_values_mirror, pristine);
}

#if PRIMO_CLHASH_X2_JOURNAL_PAIRS
/* Same finalizer, paired journal. Kept as a separate always_inline function
 * rather than a flag on finalize_verus_hash so the x1 sites keep byte-identical
 * codegen. Used by the non-interleaved (A75) path only. */
static VERUS_ALWAYS_INLINE void finalize_verus_hash_paired(unsigned char *hash,
	unsigned char *cur_buf, uint64_t intermediate, verus_vec128_t * __restrict key_buffer,
	uint16_t * __restrict mutated_slots, uint16_t * __restrict mirrored_slots,
	verus_vec128_t * __restrict preserved_pairs,
	const verus_vec128_t * __restrict pristine)
{
	memcpy(cur_buf + 47, &intermediate, 8);
	memcpy(cur_buf + 55, &intermediate, 8);
	cur_buf[63] = static_cast<unsigned char>(intermediate);
	haraka512_keyed_native(hash, cur_buf, key_buffer + (intermediate & kClHashKeyMask));

	restore_cl_key_slots_paired(mutated_slots, mirrored_slots, key_buffer, preserved_pairs,
	                            pristine);
}
#endif

static VERUS_ALWAYS_INLINE void compute_verus_hash(verus_clhash_x1_fn clhash_x1,
	unsigned char *hash, unsigned char *cur_buf,
	unsigned char *nonce_bytes, verus_vec128_t * __restrict key_buffer,
	uint16_t * __restrict mutated_slots, uint16_t * __restrict mirrored_slots,
	verus_vec128_t * __restrict preserved_values,
	verus_vec128_t * __restrict preserved_values_mirror,
	const verus_vec128_t * __restrict pristine)
{
	prepare_hash_buf(cur_buf, nonce_bytes);

	const uint64_t intermediate = clhash_x1(key_buffer, cur_buf, kClHashKeyMask,
	                                          mutated_slots, mirrored_slots,
	                                          reinterpret_cast<uint64x2_t *>(preserved_values),
	                                          reinterpret_cast<uint64x2_t *>(preserved_values_mirror));

	finalize_verus_hash(hash, cur_buf, intermediate, key_buffer, mutated_slots, mirrored_slots,
	                    preserved_values, preserved_values_mirror, pristine);
}

/* Cold-path twin of compute_verus_hash: identical CLHash, but the keyed Haraka
 * finalizer keeps all 32 output bytes instead of only word 7.
 *
 * Deliberately NOT always_inline and deliberately not folded into
 * finalize_verus_hash: this runs once per candidate share (roughly once per
 * 2^32/target[7] hashes), so it must stay out of the hot path entirely. It
 * cannot simply re-finalize the buffer the scan loop already has, because
 * CLHash mutates key slots for the duration of one hash and
 * restore_cl_key_slots puts them back immediately after the finalizer — the
 * round constants the keyed Haraka saw are gone by the time a candidate is
 * examined. Replaying the whole hash reproduces them exactly (the same
 * property VERUS_X2_SELFTEST already relies on). */
/* always_inline, and called with LITERAL entry symbols only, through the two
 * out-of-line wrappers below: one caller that reaches a CLHash entry through
 * a real function pointer costs that entry the link-time constant
 * propagation of keyMask in EVERY caller, the scan loops included (seen: as
 * a shared out-of-line function called with two different entries, this
 * made scanhash_verus grow a `mov w2, #0x1ff` at each portable-entry
 * call). */
static VERUS_ALWAYS_INLINE void compute_verus_hash_full_with(verus_clhash_x1_fn clhash_x1,
	unsigned char *hash, unsigned char *cur_buf,
	const unsigned char *nonce_bytes, verus_vec128_t * __restrict key_buffer,
	uint16_t * __restrict mutated_slots, uint16_t * __restrict mirrored_slots,
	verus_vec128_t * __restrict preserved_values,
	verus_vec128_t * __restrict preserved_values_mirror,
	const verus_vec128_t * __restrict pristine)
{
	prepare_hash_buf(cur_buf, nonce_bytes);

	const uint64_t intermediate = clhash_x1(key_buffer, cur_buf, kClHashKeyMask,
	                                        mutated_slots, mirrored_slots,
	                                        reinterpret_cast<uint64x2_t *>(preserved_values),
	                                        reinterpret_cast<uint64x2_t *>(preserved_values_mirror));

	memcpy(cur_buf + 47, &intermediate, 8);
	memcpy(cur_buf + 55, &intermediate, 8);
	cur_buf[63] = static_cast<unsigned char>(intermediate);
	haraka512_keyed_full_native(hash, cur_buf, key_buffer + (intermediate & kClHashKeyMask));

	restore_cl_key_slots(mutated_slots, mirrored_slots, key_buffer, preserved_values,
	                     preserved_values_mirror, pristine);
}

/* The full 256-bit VerusHash of one nonce as the CHAIN computes it: the exact
 * CLHash entry (portable code, mulhrs exact -- CLHASH_MULHRS in
 * clhash_native.h). The reference for every share before it is submitted
 * and for verus_verify_submitted_payload. Out of line: its callers are cold,
 * and one of them (try_record_share) sits inside the pinned hot block. */
__attribute__((noinline))
static void compute_verus_hash_exact(bool v23, unsigned char *hash, unsigned char *cur_buf,
	const unsigned char *nonce_bytes, verus_vec128_t * __restrict key_buffer,
	uint16_t * __restrict mutated_slots, uint16_t * __restrict mirrored_slots,
	verus_vec128_t * __restrict preserved_values,
	verus_vec128_t * __restrict preserved_values_mirror,
	const verus_vec128_t * __restrict pristine)
{
	if (v23)
		compute_verus_hash_full_with(CLHASH_X1_SYM(verusclhash_port2_2_native_v23exact),
			hash, cur_buf, nonce_bytes, key_buffer, mutated_slots, mirrored_slots,
			preserved_values, preserved_values_mirror, pristine);
	else
		compute_verus_hash_full_with(CLHASH_X1_SYM(verusclhash_port2_2_native_exact),
			hash, cur_buf, nonce_bytes, key_buffer, mutated_slots, mirrored_slots,
			preserved_values, preserved_values_mirror, pristine);
}

/* Word 7 of a nonce's hash as the SCAN computes it: the portable CLHash with
 * the saturating mulhrs. try_record_share calls it for a candidate whose
 * exact re-hash does not reproduce the scanned word, to tell a saturating
 * hash (expected a few times in 10^8 hashes, harmless) from a real
 * disagreement. Out of line and cold on purpose: inlined into
 * try_record_share it tripled that function, which sits inside the pinned
 * hot block (src/hot-symbols.txt). */
__attribute__((noinline, cold))
static uint32_t verus_scan_hash_word7(bool v23, const uint8_t *blockhash_half, const uint8_t *nonce_bytes,
	verus_vec128_t * __restrict key_buffer,
	uint16_t * __restrict mutated_slots, uint16_t * __restrict mirrored_slots,
	verus_vec128_t * __restrict preserved_values,
	verus_vec128_t * __restrict preserved_values_mirror,
	const verus_vec128_t * __restrict pristine)
{
	alignas(16) uint8_t scratch[kHashStateBytes];
	alignas(16) uint32_t hash[8] = { 0 };
	memcpy(scratch, blockhash_half, kHashStateBytes);
	if (v23)
		compute_verus_hash_full_with(CLHASH_X1_SYM(verusclhash_port2_2_native_v23),
			(unsigned char *)hash, scratch, nonce_bytes, key_buffer,
			mutated_slots, mirrored_slots, preserved_values,
			preserved_values_mirror, pristine);
	else
		compute_verus_hash_full_with(CLHASH_X1_SYM(verusclhash_port2_2_native_noasm),
			(unsigned char *)hash, scratch, nonce_bytes, key_buffer,
			mutated_slots, mirrored_slots, preserved_values,
			preserved_values_mirror, pristine);
	return hash[7];
}

/* Diagnostic (PRIMO_VERUS_SUBMIT_VERIFY): recompute the hash from EXACTLY the
 * bytes about to go on the wire — the 140-byte header in work->data and the
 * 1347-byte solution payload in work->extra — and compare against the hash
 * try_record_share validated.
 *
 * This deliberately does NOT model the pool's reconstruction (that would be
 * guesswork). It reuses our own canonicalization, which is by definition the
 * one that produces the 99.7% of shares the pool accepts. So it answers one
 * clean question: is the submitted payload still self-consistent with the hash
 * we validated? A failure means our state changed between hashing and
 * submitting, or the wire mapping drops something. A pass means neither, and
 * the fault lies in the pool's view of the job instead.
 *
 * Note nonce_space is taken from the payload's own tail, not rebuilt from the
 * header — that is what the submitted solution actually carries. */
/* Merged-mining canonicalization, VerusCoin's rule (CBlockHeader::GetVerusV2Hash):
 * a solution that can carry PBaaS headers (version >= SOLUTION_VERUSV5_1 = 5,
 * ACTIVATE_PBAAS_HEADER) and does (numPBaaSHeaders, descriptor byte 5) is
 * hashed with its non-canonical header and descriptor fields cleared. Like
 * the pool that built the job, this takes CheckNonCanonicalData (the
 * pre-header hash matching one of those headers) as given. It used to start
 * at version 7, as ccminer does: same result for today's v7/v8 work, but a
 * v5/v6 solution with PBaaS headers hashed differently from the chain.
 * Takes the solution WITHOUT its fd4005 size prefix. */
static inline bool verus_solution_is_canonicalized(const uint8_t *sol)
{
	return sol[0] >= 5 && sol[5] != 0;
}

/* The fields that rule clears: hashPrevBlock, hashMerkleRoot,
 * hashFinalSaplingRoot, nBits and nNonce of the 140-byte header, and the two
 * MMR roots of the solution descriptor (sol = after the size prefix). */
static inline void verus_clear_noncanonical(uint8_t *header, uint8_t *sol)
{
	memset(header + 4, 0, 96);
	memset(header + 104, 0, 36);
	memset(sol + 8, 0, 64);
}

extern "C" bool verus_verify_submitted_payload(const uint32_t *header_words,
	const uint8_t *extra, const uint8_t *expected_hash, uint32_t *out_hash)
{
	if (!native_available || !header_words || !extra || !out_hash)
		return true;  /* nothing to say */

	/* NOT static: several miner threads can be inside verus_stratum_submit
	 * at once. */
	uint8_t rebuilt[kSerializedJobBytes];
	uint8_t nonce_space[kNonceBytes];
	memcpy(rebuilt, header_words, kHeaderBytes);
	memcpy(rebuilt + kHeaderBytes, extra, kStoredSolutionBytes);

	const uint8_t *sol = extra + kMergedMiningPrefixBytes;
	if (verus_solution_is_canonicalized(sol))
		verus_clear_noncanonical(rebuilt, rebuilt + kHeaderBytes + kMergedMiningPrefixBytes);
	memcpy(nonce_space, extra + kSolutionNonceOffset, kNonceBytes);

	alignas(64) verus_vec128_t key_buffer[VERUS_KEY_VECTORS];
	alignas(64) verus_vec128_t key_pristine_buf[VERUS_KEY_VECTORS];
	const verus_vec128_t *key_pristine = key_pristine_buf;
	alignas(64) verus_vec128_t preserved[VERUS_GPRAND_SLOTS];
	alignas(64) verus_vec128_t preserved_mirror[VERUS_GPRAND_SLOTS];
	alignas(64) uint16_t mutated[VERUS_CLHASH_MUT_SLOTS];
	alignas(64) uint16_t mirrored[VERUS_CLHASH_MUT_SLOTS];
	alignas(16) uint8_t half[kHashStateBytes] = { 0 };

	build_blockhash_half(half, rebuilt, kSerializedJobBytes);
	generate_cl_key((unsigned char *)half, key_buffer);
	memcpy(key_pristine_buf, key_buffer, sizeof(key_pristine_buf));
	/* The exact-mulhrs entry, like try_record_share: this is the hash the
	 * chain computes for these bytes. */
	uint32_t sol_version;
	memcpy(&sol_version, sol, sizeof(sol_version));
	compute_verus_hash_exact(sol_version >= kSolutionVersionV23, (unsigned char *)out_hash, half,
		nonce_space, key_buffer, mutated, mirrored, preserved, preserved_mirror, key_pristine);

	return expected_hash ? memcmp(out_hash, expected_hash, 32) == 0 : true;
}

/* Once per process, when VERUS_X2_SELFTEST=1 reaches the x2 loop: the test
 * harness requires this line, because the comparison logs nothing when it
 * passes and is skipped silently on a thread the policy keeps on x1 (a
 * LITTLE core, VERUS_X2=0). Out of line and cold, off the scan's layout. */
__attribute__((noinline, cold))
static void verus_x2_selftest_announce(bool fused, bool paired_haraka)
{
	static int announced;
	if (!__atomic_exchange_n(&announced, 1, __ATOMIC_RELAXED))
		applog(LOG_INFO, "VERUS_X2 selftest: comparing the x2 loop (%s, %s Haraka) with x1",
		       fused ? "fused" : "plain", paired_haraka ? "paired" : "single");
}

/* Once per unknown solution version per process: a Verus job asks for a hash
 * this miner does not implement. Cold and out of line. */
__attribute__((noinline, cold))
static void verus_unknown_solution_version(uint32_t version)
{
	static uint32_t seen[8];   /* one bit per version 0..255; larger: logged once in all */
	const uint32_t v = version < 256 ? version : 255;
	const uint32_t bit = 1u << (v & 31);
	if (__atomic_fetch_or(&seen[v >> 5], bit, __ATOMIC_RELAXED) & bit)
		return;
	applog(LOG_ERR, "Verus job uses solution version %u; this miner hashes up to version %u. "
	       "Not mining it -- update the miner.", (unsigned)version, (unsigned)kSolutionVersionMax);
}

// noinline: kept out of line so the hot-code order (src/hot-symbols.txt)
// can place it. LTO otherwise inlines it into scanhash_dispatch in some
// builds (RandomX on with a CLHash layout knob flipped), which moves the
// Verus scan loop out of the pinned block. Called once per scan chunk.
extern "C" __attribute__((noinline))
int scanhash_verus(int thr_id, struct work *work, uint32_t max_hashes, unsigned long *hashes_done)
{
	// miner_init_algorithm_runtime() initializes the Verus runtime before worker
	// threads start; keep a cold fallback here in case a future caller bypasses it.
	// pthread_once is called unconditionally: gating it on a plain `bool`
	// would itself be a data race, and pthread_once's own fast
	// path is a single atomic load once initialization has happened. This is
	// per scanhash call, not per hash.
	pthread_once(&native_init_once, init_native_functions);
	if (!native_available) {
		*hashes_done = 0;
		return 0;
	}

	uint32_t *pdata = work->data;
	uint32_t *ptarget = work->target;

	uint8_t blockhash_half[kHashStateBytes] = { 0 };

	// Defaults are right-sized, but macros allow controlled A/B on stack layout.
	verus_vec128_t key_buffer[VERUS_KEY_VECTORS] __attribute__ ((aligned(64)));
	/* Never mutated: the x1 restore source. Both chains restore from it
	 * independently, so there is no A-before-B ordering and no store-to-load
	 * hazard between them. */
	verus_vec128_t key_pristine_buf[VERUS_KEY_VECTORS] __attribute__ ((aligned(64)));
	const verus_vec128_t *key_pristine = key_pristine_buf;
	verus_vec128_t preserved_values[VERUS_GPRAND_SLOTS] __attribute__ ((aligned(64)));
	verus_vec128_t preserved_values_mirror[VERUS_GPRAND_SLOTS] __attribute__ ((aligned(64)));

	uint32_t nonce_buf = pdata[kNonceWordIndex];
	unsigned long scanned_hashes = 0;
	uint16_t mutated_slots[VERUS_CLHASH_MUT_SLOTS] __attribute__ ((aligned(64)));
	uint16_t mirrored_slots[VERUS_CLHASH_MUT_SLOTS] __attribute__ ((aligned(64)));

	// Chain-B state for the two-nonce interleaved CLHash path (VERUS_X2).
	// Both chains hash against byte-identical pristine keys; each mutates and
	// restores its own copy, so the buffers stay interchangeable.
	verus_vec128_t key_buffer2[VERUS_KEY_VECTORS] __attribute__ ((aligned(64)));
#if !PRIMO_CLHASH_X2_JOURNAL_PAIRS
	verus_vec128_t preserved_values2[VERUS_GPRAND_SLOTS] __attribute__ ((aligned(64)));
	verus_vec128_t preserved_values_mirror2[VERUS_GPRAND_SLOTS] __attribute__ ((aligned(64)));
#endif
	uint16_t mutated_slots2[VERUS_CLHASH_MUT_SLOTS] __attribute__ ((aligned(64)));
	uint16_t mirrored_slots2[VERUS_CLHASH_MUT_SLOTS] __attribute__ ((aligned(64)));
#if PRIMO_CLHASH_X2_JOURNAL_PAIRS
	/* Separate storage from preserved_values*: the x1 selftest reference below
	 * still journals in the split layout, and x1 must keep it (interleaving it
	 * universally measured -0.70% on an A55). */
	verus_vec128_t preserved_pairs[VERUS_GPRAND_SLOTS * 2] __attribute__ ((aligned(64)));
	verus_vec128_t preserved_pairs2[VERUS_GPRAND_SLOTS * 2] __attribute__ ((aligned(64)));
#endif

	uint8_t serialized_job[kSerializedJobBytes] = { 0 };
	uint8_t *solution_bytes = &serialized_job[kHeaderBytes];
	uint8_t *work_solution = miner_work_solution(work);
	uint8_t *work_extra = miner_work_extra(work);

	if (!work_solution || !work_extra)
		return 0;

	memcpy(serialized_job, pdata, kHeaderBytes);
	memcpy(solution_bytes, kMergedMiningPrefix, kMergedMiningPrefixBytes);
	memcpy(solution_bytes + kMergedMiningPrefixBytes, work_solution, kSolutionBytes);
	uint8_t version = work_solution[0];
	uint8_t nonce_space[kNonceBytes] = { 0 };

	/* A solution version newer than this miner knows: the chain hashes it
	 * with rules we do not have, so every share would be rejected. Hash
	 * nothing (0 H/s, the job is not worked) and say so. The version is the
	 * whole little-endian uint32 VerusCoin compares (CPBaaSSolutionDescriptor
	 * ::version), not byte 0 alone: 0x109 must not pass as 9. Past this
	 * check the upper bytes are zero, so byte 0 IS the version below. */
	uint32_t version32;
	memcpy(&version32, work_solution, sizeof(version32));
	if (version32 > kSolutionVersionMax) {
		verus_unknown_solution_version(version32);
		/* The displayed rate is only refreshed by hashes, and this returns
		 * none: store 0 H/s, or the last job's rate stays on show. */
		if (thr_info && thr_id >= 0)
			miner_thread_hashrate_store(&thr_info[thr_id], 0.0);
		for (int i = 0; i < 10 && !miner_work_restart_requested(work->restart_generation) &&
		                !miner_should_abort(); i++)
			usleep(100000);
		*hashes_done = 0;
		return 0;
	}
	const bool v23 = version >= kSolutionVersionV23;

	/* verus_solution_is_canonicalized() / verus_clear_noncanonical(), spelled
	 * out: this function holds the pinned x2 loop, and the helper calls
	 * changed its register allocation and size (+16 B) where this exact
	 * shape compiles to the same code with only the version constant moved.
	 * Keep the two in step. */
	const bool canonical = version >= 5 && work_solution[5] != 0;
	if (canonical) {
		memset(serialized_job + 4, 0, 96);
		memset(serialized_job + 104, 0, 36);
		memset(solution_bytes + kMergedMiningPrefixBytes + 8, 0, 64);
		memcpy(nonce_space + 7, reinterpret_cast<const uint8_t *>(pdata) + 128, 4);
	}
	for (size_t i = 0; i < 7; ++i)
		nonce_space[i] = canonical ? reinterpret_cast<const uint8_t *>(pdata)[108 + i] : 0;

	uint32_t candidate_hash[8] = { 0 };

	build_blockhash_half(blockhash_half, (unsigned char *)serialized_job, kSerializedJobBytes);
	generate_cl_key((unsigned char *)blockhash_half, key_buffer);
	memcpy(key_pristine_buf, key_buffer, sizeof(key_pristine_buf));


	const uint32_t target_word_high = ptarget[7];

	/* Validate a candidate hash and record it as a share. Returns true when
	 * the comparison passed — i.e. the scan should stop (mirrors the
	 * original goto-out semantics, including the slots-full case).
	 *
	 * Only chash[7] is real on entry: haraka512_keyed_native computes just
	 * the 4 bytes the difficulty prefilter needs (the oink70 truncation), so
	 * words 0-6 hold the candidate buffer's zero-init. That is enough to
	 * reject all but ~1 in 2^32/target[7] hashes, but NOT enough to decide
	 * the real 256-bit comparison or to report a share difficulty — so every
	 * candidate that clears the prefilter is re-hashed here with the full
	 * keyed-Haraka output, and everything downstream uses that. */
	auto try_record_share = [&](uint32_t *chash, const uint8_t *nspace) -> bool {
		/* Cheap word-7 prefilter (hoisted target) rejects almost every
		 * hash before the full compare; only near-solutions reach it. */
		if (chash[7] > target_word_high)
			return false;

		/* Cold path: resolve the candidate into a real 256-bit hash, with
		 * the EXACT CLHash (portable code, mulhrs as the chain computes it
		 * -- see CLHASH_MULHRS in clhash_native.h). Two things in one:
		 * what goes to the pool is the chain's hash, also for the few
		 * hashes in 10^8 where a scan entry's saturating SQRDMULH gives
		 * another one; and every share is a free asm-vs-portable
		 * cross-check. */
		alignas(16) uint8_t full_scratch[kHashStateBytes];
		alignas(16) uint32_t full_hash[8] = { 0 };
		memcpy(full_scratch, blockhash_half, kHashStateBytes);
		compute_verus_hash_exact(v23, (unsigned char *)full_hash, full_scratch, nspace,
			key_buffer, mutated_slots, mirrored_slots, preserved_values,
			preserved_values_mirror, key_pristine);

		/* The full finalizer's word 7 IS the truncated one, unless this
		 * hash is a saturating one: then the scan saw a hash the chain
		 * does not have, and the candidate is not a share (dropped
		 * quietly -- the portable saturating entry reproduces what the
		 * scan saw). Any other mismatch means the truncated path, the
		 * full path or the asm/portable CLHash pair disagree: drop the
		 * share rather than submit something we cannot reproduce. */
		if (full_hash[7] != chash[7]) {
			if (verus_scan_hash_word7(v23, (const uint8_t *)blockhash_half, nspace, key_buffer,
			        mutated_slots, mirrored_slots, preserved_values,
			        preserved_values_mirror, key_pristine) == chash[7])
				applog(LOG_DEBUG, "Verus candidate dropped: saturating mulhrs, "
				       "the chain's hash is %08x, not %08x", full_hash[7], chash[7]);
			else
				applog(LOG_ERR,
				       "Verus full-hash mismatch (word7 %08x vs %08x) - share dropped",
				       full_hash[7], chash[7]);
			return false;
		}

		/* The authoritative comparison, now over all 256 bits. Before this
		 * the scan accepted on word 7 alone, so a hash with
		 * word7 == target[7] but larger low words was submitted and came
		 * back rejected by the pool's own full-hash check. */
		if (!hash_le_target(full_hash, ptarget))
			return false;
		if (work->valid_nonces < MAX_NONCES) {
			work->valid_nonces++;
			memcpy(work->data, serialized_job, kHeaderBytes);
			if (version >= 5 && work_solution[5] > 0) {
				/* Merged-mining jobs hash a CLEARED header (the memcpy
				 * above copied those zeros back into work->data), with the
				 * live nonce bytes riding in nonce_space instead. Mirror
				 * nonce_space[7..10] (pdata word 32 — the exhaustion epoch,
				 * see miner.cpp) back into the submitted header word so the
				 * pool-side reconstruction of nonce_space from the header
				 * reproduces exactly what was hashed. */
				memcpy(&work->data[kNonceWordIndex + 2], nspace + 7, 4);
			}
			int nonce = work->valid_nonces - 1;
			memcpy(work_extra, solution_bytes, kStoredSolutionBytes);
			memcpy(work_extra + kSolutionNonceOffset, nspace, kNonceBytes);
			/* work_extra carries ONE solution, but an x2 pair can produce
			 * two winners — the second would overwrite the first's tail
			 * here, and since the header nonce word is constant within a
			 * scanhash call the two submits would then serialize an
			 * identical payload (accept + duplicate reject). Keep each
			 * winner's tail so verus_stratum_submit can restore it. */
			uint8_t *nonce_tail = miner_work_verus_nonce_tail(work, nonce);
			if (nonce_tail)
				memcpy(nonce_tail, nspace, kNonceBytes);
			uint8_t *fh = miner_work_verus_full_hash(work, nonce);
			if (fh)
				memcpy(fh, full_hash, 32);
			bn_store_share_difficulty(full_hash, work->target, work, nonce);
			/* The header nonce field (word 30) is constant within a
			 * scanhash call by design: blockhash_half is Haraka'd once
			 * before the loop, and the per-hash search counter rides in
			 * nonce_space[11..14] -> work_extra (the submitted solution),
			 * not the header word. So work->nonces[] correctly captures
			 * the header field, not the search counter. Do not "fix"
			 * this to nonce_buf — both are independent fields of the
			 * validated preimage. */
			memcpy(&work->nonces[work->valid_nonces - 1],
			       &serialized_job[kNonceWordIndex * sizeof(uint32_t)],
			       sizeof(uint32_t));
		}
		return true;
	};

	/* Two-nonce interleaved path: hash nonce pairs through the x2 CLHash so
	 * the core overlaps the two serial latency chains (+24% on A76, ~±1% on
	 * in-order A55) — default x2 on big cores, x1 on LITTLE, re-checked each
	 * scan chunk in case the thread migrated. ARM A75+ big cores additionally
	 * route the pair through the fused-dispatch variant (use_fused below).
	 * VERUS_X2=0/1 forces; VERUS_X2_SELFTEST=1 cross-checks every pair
	 * against the x1 path (covers the fused variant too). */
	const bool use_x2 = verus_use_x2_for_current_cpu();
	const char *x2_st_env = getenv("VERUS_X2_SELFTEST");
	const bool x2_selftest = x2_st_env && x2_st_env[0] == '1';
	const bool use_fused = verus_use_fused_for_current_cpu();
	const bool use_asm = verus_use_asm_for_current_cpu();
	const bool use_paired_haraka = verus_use_paired_haraka_for_current_cpu();

	/* Per-thread CLHash variant. The hand-asm build is the default on every
	 * core (verus_use_asm_for_current_cpu has an empty regression blocklist);
	 * the portable _noasm build stays compiled in as the forced VERUS_ASM=0
	 * path and as the cross-check reference. The selftest below, and the
	 * full-hash resolution in try_record_share, both reference the _noasm x1,
	 * so they validate _asm == _noasm at runtime. */
	/* VerusHash 2.3 jobs (solution version 9+) take the _v23 entries: the _asm
	 * bodies plus the v2.3 step. VERUS_ASM=0 has no portable v2.3 twin yet. */
	const verus_clhash_x2_fn clhash_x2 = v23
		? (use_fused ? CLHASH_X2_SYM(verusclhash_port2_2_x2f_native_v23)
		             : CLHASH_X2_SYM(verusclhash_port2_2_x2_native_v23))
		: use_asm
		? (use_fused ? CLHASH_X2_SYM(verusclhash_port2_2_x2f_native_asm)
		             : CLHASH_X2_SYM(verusclhash_port2_2_x2_native_asm))
		: (use_fused ? CLHASH_X2_SYM(verusclhash_port2_2_x2f_native_noasm)
		             : CLHASH_X2_SYM(verusclhash_port2_2_x2_native_noasm));

#if defined(__APPLE__) && defined(__aarch64__)
	/* 64-lane path (Apple Silicon): hash nonce_buf .. nonce_buf+63 of the job
	 * in one go, then hand each lane's word 7 to try_record_share, which
	 * re-hashes any candidate with the exact CLHash before it becomes a
	 * share. A remainder under 64 falls through to the x2/x1 loops below.
	 * VERUS_LANES_SELFTEST=1 (or VERUS_X2_SELFTEST=1) checks every lane
	 * against that exact hash. */
	if (verus_use_lanes()) {
		const uint32_t lanes_max = verus_lanes_max();
		const char *lanes_st_env = getenv("VERUS_LANES_SELFTEST");
		/* VERUS_X2_SELFTEST covers this path too: it is meant to check
		 * whichever path hashes, and here that is this one. */
		const bool lanes_selftest = (lanes_st_env && lanes_st_env[0] == '1') || x2_selftest;
		static std::atomic<bool> lanes_selftest_announced{false};
		if (lanes_selftest && !lanes_selftest_announced.exchange(true))
			applog(LOG_WARNING, "VERUS_LANES_SELFTEST: checking every lane against the exact hash (slow)");
		uint32_t word7[64];
		while (scanned_hashes + lanes_max <= max_hashes &&
		       !miner_work_restart_requested(work->restart_generation) &&
		       !miner_should_abort()) {
			if (!verus_lanes_hash_word7(blockhash_half, nonce_space, nonce_buf, lanes_max,
			                            key_pristine, v23, word7))
				break;
			scanned_hashes += lanes_max;

			bool found = false;
			for (uint32_t lane = 0; lane < lanes_max; lane++) {
				const uint32_t n = nonce_buf + lane;
				if (lanes_selftest) {
					alignas(16) uint8_t scratch[kHashStateBytes];
					alignas(16) uint32_t ref_hash[8] = { 0 };
					memcpy(&nonce_space[11], &n, 4);
					memcpy(scratch, blockhash_half, kHashStateBytes);
					compute_verus_hash_exact(v23, (unsigned char *)ref_hash, scratch, nonce_space,
						key_buffer, mutated_slots, mirrored_slots, preserved_values,
						preserved_values_mirror, key_pristine);
					if (ref_hash[7] != word7[lane]) {
						applog(LOG_ERR, "VERUS_LANES selftest FAILED (nonce 0x%08x: %08x vs %08x)",
						       n, word7[lane], ref_hash[7]);
						abort();
					}
				}
				if (word7[lane] > target_word_high)
					continue;
				memcpy(&nonce_space[11], &n, 4);  /* unaligned: see the x2 note */
				candidate_hash[7] = word7[lane];
				if (try_record_share(candidate_hash, nonce_space))
					found = true;
			}
			nonce_buf += lanes_max;
			if (found)
				goto out;
		}
	}
#endif

	if (use_x2) {
		if (x2_selftest)
			verus_x2_selftest_announce(use_fused, use_paired_haraka);
		alignas(16) uint8_t cur_a[kHashStateBytes];
		alignas(16) uint8_t cur_b[kHashStateBytes];
		uint8_t nonce_space_b[kNonceBytes];
		uint32_t candidate_b[8] = { 0 };

		memcpy(key_buffer2, key_buffer, sizeof(key_buffer2));
		memcpy(cur_a, blockhash_half, kHashStateBytes);
		memcpy(cur_b, blockhash_half, kHashStateBytes);
		memcpy(nonce_space_b, nonce_space, kNonceBytes);

		while (scanned_hashes + 2 <= max_hashes &&
		       !miner_work_restart_requested(work->restart_generation) &&
		       !miner_should_abort()) {
			/* memcpy, not a uint32_t* store: &nonce_space[11] is not
			 * 4-byte aligned, so the cast form is UB even though AArch64
			 * tolerates it. Identical codegen (one STR). */
			const uint32_t nonce_b = nonce_buf + 1;
			memcpy(&nonce_space[11], &nonce_buf, 4);
			memcpy(&nonce_space_b[11], &nonce_b, 4);

			prepare_hash_buf(cur_a, nonce_space);
			prepare_hash_buf(cur_b, nonce_space_b);

			uint64_t inter_a, inter_b;
#if PRIMO_CLHASH_X2_JOURNAL_PAIRS
			/* One array per chain, passed as BOTH journal pointers: the
			 * entry indexes it as 2i / 2i+1 (VERUS_X2_JSLOT_A/B). */
			clhash_x2(
				key_buffer, key_buffer2, cur_a, cur_b,
				kClHashKeyMask,
				mutated_slots, mirrored_slots,
				reinterpret_cast<uint64x2_t *>(preserved_pairs),
				reinterpret_cast<uint64x2_t *>(preserved_pairs),
				mutated_slots2, mirrored_slots2,
				reinterpret_cast<uint64x2_t *>(preserved_pairs2),
				reinterpret_cast<uint64x2_t *>(preserved_pairs2),
				&inter_a, &inter_b);

			if (use_paired_haraka) {
				memcpy(cur_a + 47, &inter_a, 8);
				memcpy(cur_a + 55, &inter_a, 8);
				cur_a[63] = static_cast<unsigned char>(inter_a);
				memcpy(cur_b + 47, &inter_b, 8);
				memcpy(cur_b + 55, &inter_b, 8);
				cur_b[63] = static_cast<unsigned char>(inter_b);
				haraka512_keyed_x2_native((unsigned char *)candidate_hash,
					(unsigned char *)candidate_b, cur_a, cur_b,
					key_buffer + (inter_a & kClHashKeyMask),
					key_buffer2 + (inter_b & kClHashKeyMask));
				restore_cl_key_slots_paired(mutated_slots, mirrored_slots, key_buffer,
					preserved_pairs, key_pristine);
				restore_cl_key_slots_paired(mutated_slots2, mirrored_slots2, key_buffer2,
					preserved_pairs2, key_pristine);
			} else {
				finalize_verus_hash_paired((unsigned char *)candidate_hash, cur_a,
					inter_a, key_buffer, mutated_slots, mirrored_slots,
					preserved_pairs, key_pristine);
				finalize_verus_hash_paired((unsigned char *)candidate_b, cur_b,
					inter_b, key_buffer2, mutated_slots2, mirrored_slots2,
					preserved_pairs2, key_pristine);
			}

#else
			clhash_x2(
				key_buffer, key_buffer2, cur_a, cur_b,
				kClHashKeyMask,
				mutated_slots, mirrored_slots,
				reinterpret_cast<uint64x2_t *>(preserved_values),
				reinterpret_cast<uint64x2_t *>(preserved_values_mirror),
				mutated_slots2, mirrored_slots2,
				reinterpret_cast<uint64x2_t *>(preserved_values2),
				reinterpret_cast<uint64x2_t *>(preserved_values_mirror2),
				&inter_a, &inter_b);

			/* Loop-invariant pick (see verus_use_paired_haraka_for_current_cpu):
			 * the A75 generation is faster finalizing one chain at a time, so
			 * it takes the ORIGINAL hash-then-restore pair, unchanged. */
			if (use_paired_haraka) {
				memcpy(cur_a + 47, &inter_a, 8);
				memcpy(cur_a + 55, &inter_a, 8);
				cur_a[63] = static_cast<unsigned char>(inter_a);
				memcpy(cur_b + 47, &inter_b, 8);
				memcpy(cur_b + 55, &inter_b, 8);
				cur_b[63] = static_cast<unsigned char>(inter_b);
				haraka512_keyed_x2_native((unsigned char *)candidate_hash,
					(unsigned char *)candidate_b, cur_a, cur_b,
					key_buffer + (inter_a & kClHashKeyMask),
					key_buffer2 + (inter_b & kClHashKeyMask));
				restore_cl_key_slots(mutated_slots, mirrored_slots, key_buffer,
					preserved_values, preserved_values_mirror, key_pristine);
				restore_cl_key_slots(mutated_slots2, mirrored_slots2, key_buffer2,
					preserved_values2, preserved_values_mirror2, key_pristine);
			} else {
				finalize_verus_hash((unsigned char *)candidate_hash, cur_a, inter_a,
					key_buffer, mutated_slots, mirrored_slots,
					preserved_values, preserved_values_mirror, key_pristine);
				finalize_verus_hash((unsigned char *)candidate_b, cur_b, inter_b,
					key_buffer2, mutated_slots2, mirrored_slots2,
					preserved_values2, preserved_values_mirror2, key_pristine);
			}

#endif
			scanned_hashes += 2;

			if (x2_selftest) {
				/* Compare ONLY word 7: haraka512_keyed_native computes just
				 * the 4 bytes needed for the difficulty check (the oink70
				 * truncated-output optimization), so words 0-6 of any hash
				 * buffer are never written. The old full-32-byte memcmp
				 * passed only because this stack slot happened to hold
				 * zeros, matching candidate_hash's zero-init — a compiler
				 * stack-layout change would have made it abort() spuriously.
				 * Word 7 still discriminates fully: the CLHash intermediate
				 * feeds the keyed-Haraka input AND the key selection, so any
				 * divergence upstream changes word 7 with 1-2^-32 per hash. */
				alignas(16) uint8_t scratch[kHashStateBytes];
				uint32_t ref_hash[8];
				memcpy(scratch, blockhash_half, kHashStateBytes);
				if (v23)
					compute_verus_hash(CLHASH_X1_SYM(verusclhash_port2_2_native_v23),
						(unsigned char *)ref_hash, scratch, nonce_space,
						key_buffer, mutated_slots, mirrored_slots,
						preserved_values, preserved_values_mirror, key_pristine);
				else
					compute_verus_hash(CLHASH_X1_SYM(verusclhash_port2_2_native_noasm),
						(unsigned char *)ref_hash, scratch, nonce_space,
						key_buffer, mutated_slots, mirrored_slots,
						preserved_values, preserved_values_mirror, key_pristine);
				if (ref_hash[7] != candidate_hash[7]) {
					applog(LOG_ERR, "VERUS_X2 selftest FAILED chain A (nonce 0x%08x)", nonce_buf);
					abort();
				}
				memcpy(scratch, blockhash_half, kHashStateBytes);
				if (v23)
					compute_verus_hash(CLHASH_X1_SYM(verusclhash_port2_2_native_v23),
						(unsigned char *)ref_hash, scratch, nonce_space_b,
						key_buffer, mutated_slots, mirrored_slots,
						preserved_values, preserved_values_mirror, key_pristine);
				else
					compute_verus_hash(CLHASH_X1_SYM(verusclhash_port2_2_native_noasm),
						(unsigned char *)ref_hash, scratch, nonce_space_b,
						key_buffer, mutated_slots, mirrored_slots,
						preserved_values, preserved_values_mirror, key_pristine);
				if (ref_hash[7] != candidate_b[7]) {
					applog(LOG_ERR, "VERUS_X2 selftest FAILED chain B (nonce 0x%08x)", nonce_buf + 1);
					abort();
				}
			}

			/* Check BOTH chains before deciding to stop - MAX_NONCES is 2,
			 * so a pair can legitimately have two winners. Short-circuiting
			 * on chain A alone (the old `if (...) goto out;` shape) would
			 * silently drop chain B's already-computed hash whenever both
			 * won in the same pair. */
			bool found_a = try_record_share(candidate_hash, nonce_space);
			bool found_b = try_record_share(candidate_b, nonce_space_b);
			if (found_a || found_b) {
				/* Keep nonce_buf = next-to-hash on this exit too: one past
				 * chain B when B won; at chain B when only A won (re-scans
				 * the non-winning B — the pre-existing, deliberate
				 * behavior: both chains of a pair are always hashed). */
				nonce_buf += found_b ? 2 : 1;
				goto out;
			}
			nonce_buf += 2;
		}
	}

	/* Single-nonce path: handles VERUS_X2=0 and the odd remainder hash.
	 * Two A55-oriented micro-optimizations (this is the LITTLE-core path —
	 * big cores take the x2 loop above, which is unchanged):
	 * - The restart/abort flags are checked once per 8 hashes instead of
	 *   every hash: both are acquire loads (LDAR), which on in-order A55
	 *   issue only from slot 0. Worst-case extra restart latency is 8
	 *   hashes (~15 us on A55) — irrelevant.
	 * - The loop body lives in an always_inline lambda invoked with LITERAL
	 *   function symbols, so clang constant-folds the CLHash call into a
	 *   direct BL. The loop-invariant `clhash_x1` pointer still compiled to
	 *   a per-hash BLR, which A55 issues only from slot 1 (BL dual-issues).
	 *   The CLHash entries keep their own noinline (see clhash_native.c —
	 *   LTO inlining them miscompiles under strict aliasing); only the call
	 *   SITE becomes static. */
	{
		auto run_x1_loop = [&](verus_clhash_x1_fn fn) __attribute__((always_inline)) {
			uint32_t flag_check_ctr = 0;
			while (scanned_hashes < max_hashes) {
				if ((flag_check_ctr++ & 7u) == 0 &&
				    (miner_work_restart_requested(work->restart_generation) ||
				     miner_should_abort()))
					break;
				memcpy(&nonce_space[11], &nonce_buf, 4);  /* see x2 note: unaligned */

				compute_verus_hash(fn, (unsigned char *)candidate_hash,
					(unsigned char *)blockhash_half, nonce_space, key_buffer,
					mutated_slots, mirrored_slots, preserved_values,
					preserved_values_mirror, key_pristine);
				scanned_hashes++;
				nonce_buf++;

				if (try_record_share(candidate_hash, nonce_space))
					break;   /* == goto out: the label directly follows */
			}
		};
		if (v23 && verus_use_a55_tune_for_current_cpu())
			run_x1_loop(CLHASH_X1_SYM(verusclhash_port2_2_native_v23a55));
		else if (v23)
			run_x1_loop(CLHASH_X1_SYM(verusclhash_port2_2_native_v23));
		else if (use_asm && verus_use_a55_tune_for_current_cpu())
			run_x1_loop(CLHASH_X1_SYM(verusclhash_port2_2_native_a55));
		else if (use_asm)
			run_x1_loop(CLHASH_X1_SYM(verusclhash_port2_2_native_asm));
		else
			run_x1_loop(CLHASH_X1_SYM(verusclhash_port2_2_native_noasm));
	}

out:

	// Report per-call work delta (not absolute nonce space position).
	// miner.cpp accumulates this value to compute hashrate.
	*hashes_done = scanned_hashes;
	// nonce_buf is maintained as "next nonce to hash" on EVERY exit path
	// (share found, chunk complete, restart/abort), so it is the exact
	// resume point. Only the benchmark loop consumes this readback — live
	// mining tracks next_nonce_index in miner_thread — but the previous
	// `nonce_buf + 1` skipped one nonce whenever the x2 loop (or a
	// restart) exited with nonce_buf already advanced past the last hash.
	pdata[kNonceWordIndex] = nonce_buf;

	return work->valid_nonces;
}
