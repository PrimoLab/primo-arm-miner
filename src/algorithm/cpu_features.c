/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 PrimoLab (primolab.dev)
 * Part of Primo ARM Miner. Additional terms under section 7 of the GNU GPL
 * version 3 apply to this file: see the NOTICE file.
 */
#include "cpu_features.h"

#ifdef __linux__
#include <sys/auxv.h>
#include <asm/hwcap.h>
#elif defined(__APPLE__)
#include <sys/sysctl.h>
#endif

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* The topology scan's file reads go through these, so tests/cpu_classify
 * (built with -DCPU_FEATURES_FS_HOOK) can present a synthetic sysfs, CPUs
 * going offline mid-scan included, and the test-hook miner binary can read a
 * fake tree from PRIMO_TEST_SYSFS_ROOT (T90). Release builds read the real
 * paths and have no such variable. */
#ifdef CPU_FEATURES_FS_HOOK
FILE *cpu_features_test_fopen(const char *path, const char *mode);
int cpu_features_test_access(const char *path, int amode);
#define CPUF_FOPEN cpu_features_test_fopen
#define CPUF_ACCESS cpu_features_test_access
#elif defined(PRIMO_TEST_HOOKS)
static const char *cpuf_test_path(const char *path, char *buf, size_t len)
{
    const char *root = getenv("PRIMO_TEST_SYSFS_ROOT");
    if (!root || !root[0])
        return path;
    snprintf(buf, len, "%s%s", root, path);
    return buf;
}
static FILE *cpuf_test_fopen(const char *path, const char *mode)
{
    char buf[512];
    return fopen(cpuf_test_path(path, buf, sizeof(buf)), mode);
}
static int cpuf_test_access(const char *path, int amode)
{
    char buf[512];
    return access(cpuf_test_path(path, buf, sizeof(buf)), amode);
}
#define CPUF_FOPEN cpuf_test_fopen
#define CPUF_ACCESS cpuf_test_access
#else
#define CPUF_FOPEN fopen
#define CPUF_ACCESS access
#endif

// Global CPU capabilities
cpu_capabilities_t g_cpu_caps = {0};

#if defined(__APPLE__)
static bool apple_sysctl_bool(const char *name) {
    int32_t value = 0;
    size_t size = sizeof(value);
    if (sysctlbyname(name, &value, &size, NULL, 0) != 0)
        return false;
    return value != 0;
}
#endif

static cpu_capabilities_t detect_cpu_features(void) {
    cpu_capabilities_t caps = {0};
    
#ifdef __linux__
    // Get hardware capabilities from auxiliary vector
    unsigned long hwcap = getauxval(AT_HWCAP);
    
    // Check for ARMv8 crypto extensions
    caps.has_aes = !!(hwcap & HWCAP_AES);
    caps.has_pmull = !!(hwcap & HWCAP_PMULL);
    caps.has_asimd = !!(hwcap & HWCAP_ASIMD);
    
    // Both AES and PMULL required for full crypto support
    caps.has_armv8_crypto = caps.has_aes && caps.has_pmull && caps.has_asimd;
    
#elif defined(__APPLE__)
    // macOS has no getauxval/HWCAP; query the equivalent sysctl feature
    // flags instead (present on every Apple Silicon Mac — all ship with
    // mandatory ARMv8 crypto extensions, but query rather than assume so a
    // future/exotic target that lacks them is still handled correctly).
    caps.has_aes = apple_sysctl_bool("hw.optional.arm.FEAT_AES");
    caps.has_pmull = apple_sysctl_bool("hw.optional.arm.FEAT_PMULL");
    caps.has_asimd = apple_sysctl_bool("hw.optional.neon");

    caps.has_armv8_crypto = caps.has_aes && caps.has_pmull && caps.has_asimd;

#else
    // For other non-Linux systems, assume no crypto support for safety
    caps.has_aes = false;
    caps.has_pmull = false;
    caps.has_asimd = false;
    caps.has_armv8_crypto = false;
#endif

    return caps;
}

bool has_armv8_crypto_support(void) {
    return g_cpu_caps.has_armv8_crypto;
}

void init_cpu_features(void) {
    g_cpu_caps = detect_cpu_features();
}

/*============================================================================
 * Core Topology Detection
 *============================================================================*/

cpu_core_info_t g_cpu_cores[MAX_CPUS];
int g_num_cpus = 0;
int g_num_big_cores = 0;
int g_num_little_cores = 0;
bool g_all_cores_cortex_a53 = false;
bool g_all_cores_known_little = false;
int g_core_order[MAX_CPUS];
int g_core_order_count = 0;

/* NOTE: when adding a new ARM (0x41) big-core part here, also consider
 * verus_use_fused_for_current_cpu() in verus.cpp — its fused-dispatch
 * allowlist tracks the ARM A75+ subset of this list. */
static bool is_big_core(int implementer, int part_number);

/* For tests/cpu_classify (T46): the MIDR table's answer for one part. */
bool cpu_part_is_big(int implementer, int part_number) {
    return is_big_core(implementer, part_number);
}

static bool is_big_core(int implementer, int part_number) {
    switch (implementer) {
    case 0x41: /* ARM Limited */
        switch (part_number) {
        case 0xD07: /* Cortex-A57  (Exynos 7420, SD810, Tegra X1) */
        case 0xD08: /* Cortex-A72  (RK3399, Helio X20/X25, SD650/652) */
        case 0xD09: /* Cortex-A73  (Helio P60/P70/X30, Kirin 960/970)
                     * Out-of-order big cores next to in-order A53s. Without
                     * them only the frequency fallback below classified these
                     * SoCs, and it cannot run when cpufreq is unreadable.
                     * Big here means the x2 CLHash path and big-first thread
                     * order; they stay OFF the fused allowlist (A73 and
                     * older keep per-chain dispatch). */
        case 0xD0A: /* Cortex-A75  */
        case 0xD0B: /* Cortex-A76  */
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
        case 0xD87: /* Cortex-A725 */
        case 0xD85: /* Cortex-X925 (a.k.a. Cortex-X5) */
        case 0xD8B: /* C1-Pro     (ARM 2025 "Lumex"/C1 rebrand) */
        case 0xD8C: /* C1-Ultra   */
        case 0xD90: /* C1-Premium */
        case 0xD82: /* Cortex-X4 — was previously (wrongly) listed as 0xD84.
                     * 0xD84 is Neoverse-V3 (server, never in phones); the real
                     * Cortex-X4 prime in SD8Gen3 / Dimensity 9300 / Exynos 2400
                     * / Tensor G4 is 0xD82, so it was being misdetected as
                     * LITTLE and ran the x1 CLHash path. Per util-linux
                     * lscpu-arm + Linux cputype.h. */
            return true;
        default:
            return false;
        }
    case 0x51: /* Qualcomm — Kryo part numbers (per util-linux lscpu-arm).
                * Only the Gold/Prime (big) tiers belong here. The Silver tiers
                * 0x803 (Kryo 3XX) and 0x805 (Kryo 4XX/5XX) are A55-class LITTLE
                * cores — listing them as big inverted cluster detection on
                * SDM845 (Gold=0x802 was missing → A75 ran the x1 CLHash path). */
        switch (part_number) {
        case 0x001: /* Oryon (Snapdragon X Elite / 8 Elite, 2024+) — custom
                     * perf core. Marked big so it gets the x2 CLHash path; it
                     * is ON the Verus fused-dispatch allowlist since an X
                     * Elite measured +3.3% (verus.cpp; unlike the Mongoose
                     * M4, which lost 24% there). */
        case 0x800: /* Kryo 2XX Gold   (SD632/636/660/835, Cortex-A73 class).
                     * On the SD632 Gold and Silver run at the same clock, so
                     * no frequency fallback could tell them apart and every
                     * core read LITTLE (Silver A53s on the x2 path, -6.8%,
                     * Gold without SoA-4). Like the A73 (0xD09): big for x2
                     * and thread order, NOT on the fused allowlist.
                     * UNMEASURED on these SoCs (no test device has one). */
        case 0x802: /* Kryo 3XX Gold   (SDM845, Cortex-A75 class) */
        case 0x804: /* Kryo 4XX/5XX Gold/Prime (SD855/865, A76/A77 class) */
            return true;
        default: /* 0x801/0x803/0x805 Silver, 0xC00 Falkor (server) → not big */
            return false;
        }
    case 0x53: /* Samsung — Exynos M-series ("Mongoose"). Part ids per
                * util-linux lscpu-arm; the comments below were previously
                * off by one, which mattered because the M4's -24% fused-
                * dispatch regression is this file's most important measured
                * exclusion and a future rule keyed on the wrong id would have
                * guarded the wrong core. VERIFIED on real silicon: Galaxy S8
                * (Exynos 8895, M2) reports 0x001 and Galaxy S10+ (Exynos
                * 9820, M4) reports 0x003.
                * There is NO distinct part id for the M2 — it shares the M1's
                * 0x001, so both S7 and S8 land on the first case below. */
        switch (part_number) {
        case 0x001: /* Exynos M1 (8890) AND M2 (8895) — measured: M2 gets x2
                     * and WANTS it, +21.1% at 4T / +22.4% at 1T on an S8 */
        case 0x002: /* Exynos M3 (9810) */
        case 0x003: /* Exynos M4 (9820) — the -24% fused-dispatch core */
        case 0x004: /* Exynos M5 (990)  */
        case 0x005: /* unassigned as of util-linux master; kept as headroom */
            return true;
        default:
            return false;
        }
    default:
        return false;
    }
}

/* Parts that are LITTLE whatever they are clocked at. The frequency
 * heuristics never promote these: a LITTLE cluster CAN clock at or above the
 * big one (Amlogic S922X: A53 1.9 GHz next to A73 1.8 GHz; Helio P60: both at
 * 2.0 GHz), and a promoted A53 takes the x2 CLHash path and scrypt SoA-4, both
 * measured losses on in-order cores. */
static bool is_known_little_core(int implementer, int part_number) {
    switch (implementer) {
    case 0x41: /* ARM Limited */
        switch (part_number) {
        case 0xD03: /* Cortex-A53 */
        case 0xD04: /* Cortex-A35 */
        case 0xD05: /* Cortex-A55 */
        case 0xD46: /* Cortex-A510 */
        case 0xD80: /* Cortex-A520 */
        case 0xD8A: /* C1-Nano     */
        case 0xD8F: /* Cortex-A320 */
            return true;
        default:
            return false;
        }
    case 0x51: /* Qualcomm */
        switch (part_number) {
        case 0x801: /* Kryo 2XX Silver (A53 class) */
        case 0x803: /* Kryo 3XX Silver (A55 class) */
        case 0x805: /* Kryo 4XX/5XX Silver (A55 class) */
            return true;
        default:
            return false;
        }
    default:
        return false;
    }
}

/* Fallback MIDR source for Android/Termux, where the sysfs
 * regs/identification/midr_el1 node is frequently absent or unreadable while
 * /proc/cpuinfo is not. Extracts the implementer and part for one logical CPU
 * by walking the per-processor blocks. Only called when the sysfs read fails,
 * so it does not need to be fast. */
static bool read_cpuinfo_midr(int cpu, int *implementer_out, int *part_out,
                              int *variant_out) {
#ifdef __linux__
    FILE *f = CPUF_FOPEN("/proc/cpuinfo", "r");
    if (!f)
        return false;

    char line[256];
    int cur = -1;
    int implementer = -1;
    int part = -1;
    int variant = -1;
    bool found = false;

    while (fgets(line, sizeof(line), f)) {
        int proc_id;
        unsigned int hex;

        if (sscanf(line, "processor : %d", &proc_id) == 1) {
            /* New block. If we just finished our target block, we're done. */
            if (cur == cpu && implementer >= 0 && part >= 0) {
                found = true;
                break;
            }
            cur = proc_id;
            if (cur != cpu) {
                implementer = -1;
                part = -1;
                variant = -1;
            }
        } else if (cur == cpu) {
            if (sscanf(line, "CPU implementer : %x", &hex) == 1)
                implementer = (int)hex;
            else if (sscanf(line, "CPU part : %x", &hex) == 1)
                part = (int)hex;
            else if (sscanf(line, "CPU variant : %x", &hex) == 1)
                variant = (int)hex;
        }
    }
    fclose(f);

    if (!found && cur == cpu && implementer >= 0 && part >= 0)
        found = true;

    if (found) {
        if (implementer_out) *implementer_out = implementer;
        if (part_out) *part_out = part;
        if (variant_out) *variant_out = variant;
        return true;
    }
#endif
    (void)cpu;
    (void)implementer_out;
    (void)part_out;
    (void)variant_out;
    return false;
}

/* Kernel's online-CPU mask as a string (e.g. "0-3,6-7"), captured at every
 * (re)detection. Android hotplugs/parks cores, so the online set at miner
 * startup is just a snapshot — comparing against the current mask tells the
 * caller when a re-detect is worthwhile. */
static char g_online_mask_snapshot[CPULIST_BUF_SIZE];

static void read_online_cpu_mask(char *buf, size_t buf_len) {
    buf[0] = '\0';
#ifdef __linux__
    FILE *f = CPUF_FOPEN("/sys/devices/system/cpu/online", "r");
    if (!f)
        return;
    if (fgets(buf, (int)buf_len, f)) {
        size_t len = strlen(buf);
        while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r'))
            buf[--len] = '\0';
    } else {
        buf[0] = '\0';
    }
    fclose(f);
#else
    (void)buf_len;
#endif
}

bool cpu_topology_online_changed(void) {
    char current[sizeof(g_online_mask_snapshot)];
    read_online_cpu_mask(current, sizeof(current));
    /* Unreadable mask (both empty) compares equal — never forces refreshes. */
    return strcmp(current, g_online_mask_snapshot) != 0;
}

/* Frequency heuristics run after the MIDR classification (detect_cpu_topology_now);
 * a pure function over the core table so tests/cpu_classify can drive it with
 * synthetic topologies. */
void cpu_classify_by_frequency(cpu_core_info_t *cores, int n, int *num_big, int *num_little) {
    /* Cores whose clock was compared against a usable threshold below: their
     * class is decided even when they stay LITTLE. */
    bool decided[MAX_CPUS] = { false };
    // Frequency-based fallback: if MIDR was unreadable or all part numbers were
    // unrecognised, classify by frequency. Cores above the median max-frequency
    // are big; at-or-below are LITTLE. Works for standard big.LITTLE layouts
    // (tested: SD855, Exynos 9820, RK3588). When the big cluster is the
    // majority (6 big + 2 LITTLE: the median IS the big clock) nothing is
    // above it: then everything above the SLOWEST clock is big. Known-LITTLE
    // parts are never promoted (as in the secondary heuristic below): an
    // all-A55 or all-A53 SoC at two clocks used to get its fast cluster
    // marked big -- scrypt SoA-4 (-7% on A55) and Verus x2 instead of x1 with
    // the A55 entry. UNMEASURED on such SoCs (no test device has one).
    if (*num_big == 0 && n > 1) {
        int freqs[MAX_CPUS];
        for (int i = 0; i < n; i++)
            freqs[i] = cores[i].max_freq_khz;
        // Sort descending (insertion sort over at most MAX_CPUS; topology
        // detection and hotplug refresh, never the hash loop)
        for (int i = 1; i < n; i++) {
            int key = freqs[i];
            int j = i - 1;
            while (j >= 0 && freqs[j] < key) { freqs[j+1] = freqs[j]; j--; }
            freqs[j+1] = key;
        }
        int median_freq = freqs[n / 2];
        int threshold = median_freq;
        if (median_freq > 0 && freqs[0] == median_freq && freqs[n - 1] > 0 && freqs[n - 1] < median_freq)
            threshold = freqs[n - 1];
        if (threshold > 0) {
            for (int i = 0; i < n; i++) {
                if (cores[i].max_freq_khz > 0)
                    decided[i] = true;
                if (is_known_little_core(cores[i].implementer, cores[i].part_number))
                    continue;
                if (cores[i].max_freq_khz > threshold) {
                    cores[i].is_big = true;
                    (*num_big)++;
                    (*num_little)--;
                }
            }
        }
    }

    // Secondary heuristic: catch an UNRECOGNISED big core that slipped past the
    // MIDR allowlist while OTHER cores in the same SoC WERE recognised as big.
    // In that partial-recognition case the primary fallback above never fires
    // (num_big != 0), so a prime core whose part number post-dates this
    // build would be left misclassified as LITTLE and lose the x2 path — exactly
    // how the Cortex-X4 (0xD82) and Kryo Gold (0x802) misses behaved. A core
    // clocked at or above the SLOWEST recognised big core is big-class, unless
    // its part is a known LITTLE one: LITTLE clusters usually clock below the
    // big one but not always (S922X, Helio P60 — see is_known_little_core).
    // Skipped if any big core has an unreadable max frequency (floor would be
    // meaningless).
    if (*num_big > 0 && *num_big < n) {
        int min_big_freq = 0;
        bool big_freqs_ok = true;
        for (int i = 0; i < n; i++) {
            if (!cores[i].is_big) continue;
            int khz = cores[i].max_freq_khz;
            if (khz <= 0) { big_freqs_ok = false; break; }
            if (min_big_freq == 0 || khz < min_big_freq) min_big_freq = khz;
        }
        if (big_freqs_ok && min_big_freq > 0) {
            for (int i = 0; i < n; i++) {
                if (cores[i].max_freq_khz > 0)
                    decided[i] = true;
                if (cores[i].is_big) continue;
                if (is_known_little_core(cores[i].implementer, cores[i].part_number))
                    continue;
                if (cores[i].max_freq_khz >= min_big_freq) {
                    cores[i].is_big = true;
                    (*num_big)++;
                    (*num_little)--;
                }
            }
        }
    }

    // A core that is not big, not a known-LITTLE part, and whose clock was
    // never compared (unreadable, or no usable big-core floor) has an
    // UNKNOWN class, not a LITTLE one. It still counts as LITTLE above
    // (thread order, scrypt dual -- the safe side there), but Verus takes
    // x2 on it: the payoff is asymmetric (+24% on an out-of-order core vs
    // about +-1% on an in-order one), the rule it already applies to a
    // topology it cannot split.
    for (int i = 0; i < n; i++)
        cores[i].big_or_unknown = cores[i].is_big ||
            (!decided[i] && !is_known_little_core(cores[i].implementer, cores[i].part_number));
}

static void detect_cpu_topology_scan(void);

/* True when the CPUs the scan found are exactly the online-mask list `mask`
 * ("0-3,5"); an unparseable or empty mask counts as a match (no hotplug
 * info to check against). */
static bool topology_matches_online_mask(const char *mask) {
    bool online[MAX_CPUS] = { false };
    const char *p = mask;

    if (!mask[0])
        return true;
    while (*p) {
        char *end;
        long a = strtol(p, &end, 10), b;
        if (end == p)
            return true;
        b = a;
        if (*end == '-') {
            p = end + 1;
            b = strtol(p, &end, 10);
            if (end == p)
                return true;
        }
        for (long c = a; c <= b && c < MAX_CPUS; c++)
            if (c >= 0)
                online[c] = true;
        p = (*end == ',') ? end + 1 : end;
        if (*end && *end != ',')
            break;
    }
    int found = 0;
    for (int i = 0; i < g_num_cpus; i++) {
        int c = g_cpu_cores[i].cpu_id;
        if (c < 0 || c >= MAX_CPUS || !online[c])
            return false;
        found++;
    }
    int want = 0;
    for (int c = 0; c < MAX_CPUS; c++)
        want += online[c];
    return found == want;
}

/* True unless the scan identified some cores but not others (MIDR), or read
 * some clocks but not others: the shape a core leaves when it goes offline
 * between its online check and its identity reads and is back before the
 * mask is read again -- the mask then matches and nothing would ever ask
 * for a re-scan. */
static bool topology_identity_consistent(void) {
    int with_midr = 0, with_freq = 0;
    for (int i = 0; i < g_num_cpus; i++) {
        with_midr += g_cpu_cores[i].implementer > 0;
        with_freq += g_cpu_cores[i].max_freq_khz > 0;
    }
    return (with_midr == 0 || with_midr == g_num_cpus) &&
           (with_freq == 0 || with_freq == g_num_cpus);
}

/* A core that went offline and back during the scan would otherwise stay
 * missing until the NEXT mask change. Scan again while the table disagrees
 * with the online mask read after it (a flapping core settles in
 * milliseconds); if it still disagrees, leave the snapshot dirty so the
 * next cpu_topology_online_changed() asks for another refresh. A table that
 * matches the mask but lost one core's identity is scanned again too; if
 * that persists it is how this system reports (a kernel whose cpuinfo lists
 * one CPU, a node unreadable for one cluster) and is kept: re-scanning on
 * every tick would not change it. */
static void detect_cpu_topology_now(void) {
    char after[sizeof(g_online_mask_snapshot)];

    for (int attempt = 0; attempt < 3; attempt++) {
        detect_cpu_topology_scan();
        read_online_cpu_mask(after, sizeof(after));
        if (strcmp(after, g_online_mask_snapshot) == 0 &&
            topology_matches_online_mask(after) &&
            (topology_identity_consistent() || attempt == 2))
            return;
    }
    snprintf(g_online_mask_snapshot, sizeof(g_online_mask_snapshot), "?");
}

static void detect_cpu_topology_scan(void) {
#ifdef __linux__
    read_online_cpu_mask(g_online_mask_snapshot, sizeof(g_online_mask_snapshot));

    g_num_cpus = 0;
    g_num_big_cores = 0;
    g_num_little_cores = 0;

    for (int cpu = 0; cpu < MAX_CPUS; cpu++) {
        char path[256];
        FILE *f;

        // Check if CPU exists
        snprintf(path, sizeof(path),
                 "/sys/devices/system/cpu/cpu%d/online", cpu);
        f = CPUF_FOPEN(path, "r");
        if (!f) {
            // No 'online' file: cpu0 usually, and every CPU on a kernel
            // without CPU hotplug. The CPU exists if its directory does (the
            // midr_el1 node used to be the test, and kernels without it
            // then stopped the scan at cpu0).
            if (cpu > 0) {
                snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%d", cpu);
                if (CPUF_ACCESS(path, F_OK) != 0)
                    continue;   /* not a CPU here; numbering may have gaps */
            }
        } else {
            int online = 0;
            if (fscanf(f, "%d", &online) == 1 && !online) {
                fclose(f);
                continue; // CPU offline
            }
            fclose(f);
        }

        cpu_core_info_t *core = &g_cpu_cores[g_num_cpus];
        core->cpu_id = cpu;
        core->implementer = 0;
        core->part_number = 0;
        core->variant = -1;
        core->is_big = false;
        core->big_or_unknown = false;
        core->max_freq_khz = 0;

        // Read MIDR_EL1 for implementer and part number. Prefer the sysfs
        // register node; fall back to /proc/cpuinfo, which is far more reliably
        // readable on stock Android / Termux where the sysfs node is absent.
        int implementer = -1;
        int part = -1;
        int variant = -1;
        snprintf(path, sizeof(path),
                 "/sys/devices/system/cpu/cpu%d/regs/identification/midr_el1", cpu);
        f = CPUF_FOPEN(path, "r");
        if (f) {
            unsigned long long midr = 0;
            if (fscanf(f, "%llx", &midr) == 1 && midr != 0) {
                implementer = (int)((midr >> 24) & 0xFF);
                variant     = (int)((midr >> 20) & 0xF);
                part        = (int)((midr >>  4) & 0xFFF);
            }
            fclose(f);
        }
        if (implementer < 0)
            read_cpuinfo_midr(cpu, &implementer, &part, &variant);
        if (implementer >= 0) {
            core->implementer = implementer;
            core->part_number = part;
            core->variant     = variant;
            core->is_big      = is_big_core(implementer, part);
        }

        // Read max frequency
        snprintf(path, sizeof(path),
                 "/sys/devices/system/cpu/cpu%d/cpufreq/cpuinfo_max_freq", cpu);
        f = CPUF_FOPEN(path, "r");
        if (f) {
            fscanf(f, "%d", &core->max_freq_khz);
            fclose(f);
        }

        if (core->is_big)
            g_num_big_cores++;
        else
            g_num_little_cores++;

        g_num_cpus++;
    }

    cpu_classify_by_frequency(g_cpu_cores, g_num_cpus, &g_num_big_cores, &g_num_little_cores);

    g_all_cores_cortex_a53 = g_num_cpus > 0;
    for (int i = 0; i < g_num_cpus; i++)
        if (g_cpu_cores[i].implementer != 0x41 || g_cpu_cores[i].part_number != 0xd03)
            g_all_cores_cortex_a53 = false;
    /* Every core a known-LITTLE part (all-A55 at two clocks, ...): no core is
     * big, and the Verus x1 rule must not fall to the homogeneous x2 default. */
    g_all_cores_known_little = g_num_cpus > 0;
    for (int i = 0; i < g_num_cpus; i++)
        if (!is_known_little_core(g_cpu_cores[i].implementer, g_cpu_cores[i].part_number))
            g_all_cores_known_little = false;

    // Build sorted order: big cores first (highest freq first), then little cores
    g_core_order_count = 0;

    // First pass: big cores sorted by frequency descending
    for (int pass = 0; pass < g_num_cpus; pass++) {
        int best = -1;
        int best_freq = -1;
        for (int i = 0; i < g_num_cpus; i++) {
            if (!g_cpu_cores[i].is_big) continue;
            // Check if already in order list
            bool already = false;
            for (int j = 0; j < g_core_order_count; j++) {
                if (g_core_order[j] == g_cpu_cores[i].cpu_id) {
                    already = true;
                    break;
                }
            }
            if (already) continue;
            if (g_cpu_cores[i].max_freq_khz > best_freq) {
                best_freq = g_cpu_cores[i].max_freq_khz;
                best = i;
            }
        }
        if (best < 0) break;
        g_core_order[g_core_order_count++] = g_cpu_cores[best].cpu_id;
    }

    // Second pass: little cores sorted by frequency descending
    for (int pass = 0; pass < g_num_cpus; pass++) {
        int best = -1;
        int best_freq = -1;
        for (int i = 0; i < g_num_cpus; i++) {
            if (g_cpu_cores[i].is_big) continue;
            bool already = false;
            for (int j = 0; j < g_core_order_count; j++) {
                if (g_core_order[j] == g_cpu_cores[i].cpu_id) {
                    already = true;
                    break;
                }
            }
            if (already) continue;
            if (g_cpu_cores[i].max_freq_khz > best_freq) {
                best_freq = g_cpu_cores[i].max_freq_khz;
                best = i;
            }
        }
        if (best < 0) break;
        g_core_order[g_core_order_count++] = g_cpu_cores[best].cpu_id;
    }
#endif
}

void detect_cpu_topology(void) {
    /* Idempotent one-shot for the startup paths (benchmark and mining entry
     * points both call it). Main-thread-only at startup, so a plain static
     * flag is sufficient. Later hotplug changes are handled by explicit
     * cpu_topology_refresh() calls, which the caller must serialize. */
    static bool g_topology_detected = false;
    if (g_topology_detected)
        return;
    g_topology_detected = true;
    detect_cpu_topology_now();
}

void cpu_topology_refresh(void) {
    detect_cpu_topology_now();
}

int get_cpu_for_thread(int thr_id) {
    if (g_core_order_count == 0)
        return thr_id; // No topology info, use thread ID as CPU ID
    return g_core_order[thr_id % g_core_order_count];
}

/* Current operating frequency of a logical CPU, in kHz, or -1 if unreadable.
 * Used by the big-core frequency-cap diagnostic to tell a correctly-pinned but
 * Android-throttled (uclamp/cpuset) core from a genuinely fast one. */
int get_cpu_cur_freq_khz(int cpu_id) {
#ifdef __linux__
    char path[128];
    snprintf(path, sizeof(path),
             "/sys/devices/system/cpu/cpu%d/cpufreq/scaling_cur_freq", cpu_id);
    FILE *f = fopen(path, "r");
    if (!f)
        return -1;
    int khz = -1;
    if (fscanf(f, "%d", &khz) != 1)
        khz = -1;
    fclose(f);
    return khz;
#else
    (void)cpu_id;
    return -1;
#endif
}

/* Human-readable core name for log hints. Implementer-aware: part numbers DO
 * collide across implementers (e.g. 0x001 is Qualcomm Oryon but also Samsung
 * Exynos-M1), so both fields are needed. Names per util-linux lscpu-arm. Unknown
 * parts fall back to a generic per-vendor label rather than a raw number. */
const char *cpu_part_name(int implementer, int part_number) {
    switch (implementer) {
    case 0x41: /* ARM */
        switch (part_number) {
        /* LITTLE / efficiency */
        case 0xD03: return "Cortex-A53";
        case 0xD04: return "Cortex-A35";
        case 0xD05: return "Cortex-A55";
        case 0xD46: return "Cortex-A510";
        case 0xD80: return "Cortex-A520";
        case 0xD8A: return "C1-Nano";
        case 0xD8F: return "Cortex-A320";
        /* performance */
        case 0xD07: return "Cortex-A57";
        case 0xD08: return "Cortex-A72";
        case 0xD09: return "Cortex-A73";
        case 0xD0A: return "Cortex-A75";
        case 0xD0B: return "Cortex-A76";
        case 0xD0D: return "Cortex-A77";
        case 0xD41: return "Cortex-A78";
        case 0xD4B: return "Cortex-A78C";
        case 0xD44: return "Cortex-X1";
        case 0xD4C: return "Cortex-X1C";
        case 0xD47: return "Cortex-A710";
        case 0xD48: return "Cortex-X2";
        case 0xD4D: return "Cortex-A715";
        case 0xD4E: return "Cortex-X3";
        case 0xD81: return "Cortex-A720";
        case 0xD82: return "Cortex-X4";
        case 0xD87: return "Cortex-A725";
        case 0xD85: return "Cortex-X925";
        case 0xD8B: return "C1-Pro";
        case 0xD8C: return "C1-Ultra";
        case 0xD90: return "C1-Premium";
        default:    return "ARM core";
        }
    case 0x51: /* Qualcomm */
        switch (part_number) {
        case 0x001: return "Oryon";
        case 0x800: return "Kryo 2XX Gold (A73-class)";
        case 0x801: return "Kryo 2XX Silver";
        case 0xC00: return "Falkor";
        case 0x802: return "Kryo Gold (A75-class)";
        case 0x804: return "Kryo Gold/Prime";
        case 0x803: case 0x805: return "Kryo Silver";
        default:    return "Kryo core";
        }
    case 0x53: /* Samsung */
        return "Exynos Mongoose";
    default:
        return "CPU core";
    }
}

/*============================================================================
 * CPU Temperature
 *============================================================================*/

#define MAX_THERMAL_ZONES 64   /* MediaTek BSPs expose dozens */

static int g_cpu_thermal_zones[MAX_THERMAL_ZONES];
static int g_num_cpu_zones = 0;
/* Every other existing zone, read when no CPU-named one is readable. */
static int g_other_thermal_zones[MAX_THERMAL_ZONES];
static int g_num_other_zones = 0;
/* One-time zone discovery: get_cpu_temp() is called concurrently by the
 * display and API threads; a plain "init flag set before the arrays fill"
 * pattern let a second caller read a half-populated zone list. */
static pthread_once_t g_thermal_once = PTHREAD_ONCE_INIT;

static void detect_thermal_zones(void) {
#ifdef __linux__
    int *fallback_zones = g_other_thermal_zones;
    int num_fallback = 0;

    g_num_cpu_zones = 0;

    /* MediaTek BSPs commonly expose dozens of zones; scan a wide range. */
    for (int z = 0; z < 128 && g_num_cpu_zones < MAX_THERMAL_ZONES; z++) {
        char path[128];
        char type[64] = {0};
        FILE *f;

        snprintf(path, sizeof(path), "/sys/class/thermal/thermal_zone%d/type", z);
        f = fopen(path, "r");
        if (!f) continue;
        if (fgets(type, sizeof(type), f)) {
            // Strip newline
            char *nl = strchr(type, '\n');
            if (nl) *nl = '\0';
        }
        fclose(f);

        // Match CPU-related thermal zones
        // Common names: cpu-thermal, soc-thermal, bigcore0-thermal,
        // littlecore-thermal, cpu_thermal, tsens_tz_sensor (Qualcomm),
        // mtkts* (MediaTek), BIG/MID/LITTLE (Exynos)
        if (strstr(type, "cpu") || strstr(type, "CPU") ||
            strstr(type, "soc") || strstr(type, "SOC") ||
            strstr(type, "bigcore") || strstr(type, "littlecore") ||
            strstr(type, "tsens") || strstr(type, "mtkts") ||
            strstr(type, "BIG") || strstr(type, "MID") ||
            strstr(type, "LITTLE") || strstr(type, "cluster")) {
            g_cpu_thermal_zones[g_num_cpu_zones++] = z;
        } else if (num_fallback < MAX_THERMAL_ZONES) {
            /* Zone exists but the OEM name didn't match — remember it so
             * unmatched platforms still report the hottest readable zone
             * instead of nothing. */
            fallback_zones[num_fallback++] = z;
        }
    }

    /* No CPU-named zone anywhere: fall back to every existing zone. Under
     * mining load the CPU/SoC zone is the hottest, so max() over all of
     * them is a good proxy. Cached once — individual zones that fail to
     * read (sepolicy, disabled sensors) are skipped per read, and must NOT
     * abort the others (MediaTek zone 0 is often one of the broken ones). */
    if (g_num_cpu_zones == 0) {
        for (int i = 0; i < num_fallback; i++)
            g_cpu_thermal_zones[g_num_cpu_zones++] = fallback_zones[i];
        num_fallback = 0;
    }
    g_num_other_zones = num_fallback;
#endif
}

static int read_thermal_zone_temp(int z)
{
    char path[128];
    snprintf(path, sizeof(path), "/sys/class/thermal/thermal_zone%d/temp", z);
    FILE *f = fopen(path, "r");
    if (!f)
        return -1;
    int temp = 0;
    int ok = fscanf(f, "%d", &temp);
    fclose(f);
    if (ok != 1)
        return -1;
    /* Most zones report millidegrees; some (older kernels) report degrees */
    if (temp > 1000) temp /= 1000;
    /* Sanity-check: ignore obviously bogus readings */
    if (temp < 1 || temp > 150)
        return -1;
    return temp;
}

int get_cpu_temp(void) {
#ifdef __linux__
    pthread_once(&g_thermal_once, detect_thermal_zones);

    int max_temp = -1;

    /* Detection cached the zone list (CPU-named zones, or every existing
     * zone when no name matched). Unreadable zones return -1 and are simply
     * skipped — never abort the scan on one bad zone. */
    for (int i = 0; i < g_num_cpu_zones; i++) {
        int t = read_thermal_zone_temp(g_cpu_thermal_zones[i]);
        if (t > max_temp) max_temp = t;
    }
    /* CPU-named zones that all fail to read (sepolicy, disabled sensors)
     * used to mean no temperature at all though other zones were readable. */
    if (max_temp < 0) {
        for (int i = 0; i < g_num_other_zones; i++) {
            int t = read_thermal_zone_temp(g_other_thermal_zones[i]);
            if (t > max_temp) max_temp = t;
        }
    }

    return max_temp;
#else
    return -1;
#endif
}
