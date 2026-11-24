/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 PrimoLab (primolab.dev)
 * Part of Primo ARM Miner. Additional terms under section 7 of the GNU GPL
 * version 3 apply to this file: see the NOTICE file.
 */
package dev.primolab.miner

/**
 * The miner's `cpu-list` grammar (`--cpu-list`, taskset -c style): CPU numbers
 * and ascending ranges separated by commas, e.g. "1-7" or "0,2,4-6". Mirrors
 * parse_cpu_list_argument in src/config.cpp so the app refuses what the miner
 * would refuse at startup, where the dashboard could only show it as a crash.
 * Pure Kotlin (no Android types) so it can be checked with plain kotlinc.
 */
object CpuList {
    /** One above the highest CPU the miner tracks (MAX_CPUS in cpu_features.h). */
    const val MAX_CPUS = 512

    private val TOKEN = Regex("""^(\d+)(?:-(\d+))?$""")

    /** Whitespace removed: the miner takes no spaces inside a list. */
    fun normalize(text: String): String = text.filterNot { it.isWhitespace() }

    /** [cpus] as a list in this grammar ("0-3,6"). */
    fun format(cpus: Set<Int>): String {
        val out = StringBuilder()
        val sorted = cpus.sorted()
        var i = 0
        while (i < sorted.size) {
            var j = i
            while (j + 1 < sorted.size && sorted[j + 1] == sorted[j] + 1) j++
            if (out.isNotEmpty()) out.append(',')
            out.append(sorted[i])
            if (j > i) out.append('-').append(sorted[j])
            i = j + 1
        }
        return out.toString()
    }

    /** The selected CPUs, or null when [text] is not a valid list. A blank
     *  [text] is valid and selects nothing (= every CPU, no `cpu-list` key). */
    fun parse(text: String): Set<Int>? {
        val t = normalize(text)
        if (t.isEmpty()) return emptySet()
        val cpus = sortedSetOf<Int>()
        for (token in t.split(',')) {
            val m = TOKEN.matchEntire(token) ?: return null
            // Numbers by value, like the miner's strtoul ("004" is CPU 4); too
            // big for an Int is out of range anyway.
            val first = m.groupValues[1].toIntOrNull() ?: return null
            val last = m.groupValues[2].ifEmpty { m.groupValues[1] }.toIntOrNull() ?: return null
            if (last < first || last >= MAX_CPUS) return null
            for (cpu in first..last) cpus.add(cpu)
        }
        return cpus
    }
}
