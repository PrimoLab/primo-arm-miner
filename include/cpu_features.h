/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 PrimoLab (primolab.dev)
 * Part of Primo ARM Miner. Additional terms under section 7 of the GNU GPL
 * version 3 apply to this file: see the NOTICE file.
 */
#ifndef CPU_FEATURES_H_
#define CPU_FEATURES_H_

#ifdef __cplusplus
extern "C" {
#endif

#include <stdbool.h>
#include <stdint.h>

// CPU capability flags
typedef struct {
    bool has_aes;           // ARMv8 AES encryption support
    bool has_pmull;         // ARMv8 polynomial multiplication support
    bool has_asimd;         // Advanced SIMD (NEON) support
    bool has_armv8_crypto;  // Both AES and PMULL available
} cpu_capabilities_t;

// Check if ARMv8 crypto extensions are available
bool has_armv8_crypto_support(void);

// Global CPU capabilities (initialized once at startup)
extern cpu_capabilities_t g_cpu_caps;

// Initialize CPU feature detection (call once at program startup)
void init_cpu_features(void);

// --- Core topology detection ---

/* Server parts reach 128-192 cores per socket (Ampere Altra/AmpereOne,
 * Graviton); 512 also covers two sockets. MAX_THREADS (miner.h) caps the
 * thread count separately. */
#define MAX_CPUS 512
/* A kernel cpulist ("0-3,6-7") of up to MAX_CPUS CPUs, worst case every
 * other CPU: "0,2,...,510" is at most 4 characters per CPU. */
#define CPULIST_BUF_SIZE (MAX_CPUS * 4 + 16)

typedef struct {
    int cpu_id;
    int implementer;    // MIDR implementer (0x41=ARM, 0x51=Qualcomm, 0x53=Samsung)
    int part_number;    // ARM part number (0xD05=A55, 0xD0B=A76)
    int variant;        // MIDR variant (bits 23:20), -1 = unknown. Tells parts
                        // that share a part number apart: Samsung M1 / M2 = 0x001
    bool is_big;        // true for performance cores
    bool big_or_unknown;// is_big, or a core neither its MIDR nor a usable
                        // clock placed (unreadable or unrecognised part,
                        // no clock to compare): Verus takes x2 on those,
                        // scrypt keeps dual (cpu_classify_by_frequency)
    int max_freq_khz;
} cpu_core_info_t;

extern cpu_core_info_t g_cpu_cores[MAX_CPUS];
extern int g_num_cpus;
extern int g_num_big_cores;
extern int g_num_little_cores;
// Every online core is a Cortex-A53 (0x41/0xd03): an all-A53 board (Pi 3,
// Allwinner H6xx, Amlogic S905). Recomputed with the rest of the topology.
extern bool g_all_cores_cortex_a53;
extern bool g_all_cores_known_little;

// Sorted list: big cores first (highest freq), then little cores
extern int g_core_order[MAX_CPUS];
extern int g_core_order_count;

void detect_cpu_topology(void);
// The frequency fallbacks of detect_cpu_topology(), exposed for tests/cpu_classify:
// re-marks cores[].is_big and adjusts the two counts in place.
void cpu_classify_by_frequency(cpu_core_info_t *cores, int n, int *num_big, int *num_little);
/* The MIDR table's big/LITTLE answer for one part (tests/cpu_classify). */
bool cpu_part_is_big(int implementer, int part_number);
int get_cpu_for_thread(int thr_id);

// Current operating frequency of a logical CPU in kHz (-1 if unreadable).
int get_cpu_cur_freq_khz(int cpu_id);
// Human-readable core name for a MIDR implementer + part number (e.g. "Cortex-X1").
const char *cpu_part_name(int implementer, int part_number);

// Hotplug support: Android parks/wakes cores at runtime, so startup topology
// is a snapshot. online_changed() compares the kernel's online-CPU mask
// against the last detection; refresh() re-scans. Callers must serialize
// refresh() against concurrent topology readers themselves (miner.cpp's
// g_topology_lock). One documented exception: the per-chunk algorithm policy
// reads (verus.cpp x2/fused/asm, scrypt SoA) stay unlocked -- the lock is
// static to miner.cpp, and the worst case is one chunk on another, bit-
// identical code variant.
bool cpu_topology_online_changed(void);
void cpu_topology_refresh(void);

// --- CPU temperature ---
// Returns highest CPU thermal zone temp in degrees C, or -1 if unavailable
int get_cpu_temp(void);

#ifdef __cplusplus
}
#endif

#endif // CPU_FEATURES_H_