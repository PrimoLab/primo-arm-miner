/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 PrimoLab (primolab.dev)
 * Part of Primo ARM Miner. Additional terms under section 7 of the GNU GPL
 * version 3 apply to this file: see the NOTICE file.
 */
package dev.primolab.miner

/**
 * Turns the native miner's log lines into a short, user-facing reason for why
 * it is NOT mining, so the dashboard can say "pool host not found" instead of
 * sitting on "connecting…" forever. (The 2026-06-26 IPv6 URL bug was invisible
 * exactly that way: the miner logged the libcurl error, the UI never showed it.)
 *
 * MinerService's drain thread feeds every line through onLine(); the UI only
 * reads. Each launch takes a new generation from reset() and its drain passes
 * it with every line, so a previous run's drain that is still emptying its
 * pipe after a restart cannot write into the new run's state. The patterns are the miner's own messages (src/stratum_transport.cpp,
 * stratum_session.cpp, stratum_handshake.cpp, miner.cpp, main.cpp). If one is
 * reworded, its reason simply stops appearing and the UI falls back to plain
 * "connecting" — it degrades, it does not break.
 */
object MinerLog {

    /** Why the user's pool session is down right now; null = connected or no
     *  failure seen since the last success. */
    @Volatile var problem: String? = null
        private set

    /** A startup error the miner exits on (bad config, failed self-test). */
    @Volatile var fatal: String? = null
        private set

    /** Last line the miner printed — the fallback explanation for an exit no
     *  pattern below recognises (config errors name the bad field themselves). */
    @Volatile var lastLine: String? = null
        private set

    /** When the current pool connect attempt started (ms); 0 = none pending. */
    @Volatile private var connectingSince = 0L

    /** A connect that has neither succeeded nor failed by now is reported as
     *  "pool not responding": the miner caps one connect attempt at 30 s, and
     *  a pool that drops packets logs nothing until that cap (or a DNS
     *  fallback retry) runs out. */
    private const val SILENT_CONNECT_MS = 30_000L

    private val ANSI_SGR = Regex("\u001B\\[[0-9;]*m")

    // Guarded by this object's lock (reset and onLine are @Synchronized).
    private var generation = 0
    private var inDevSlice = false
    /** A specific reason was logged since the last "Connecting to": the generic
     *  "… failed" line that follows it must not overwrite it. */
    private var specificSinceConnect = false

    /** Call before each launch so a previous run's state can't leak in.
     *  Returns the generation the new run's drain must pass to onLine(). */
    @Synchronized fun reset(): Int {
        problem = null
        fatal = null
        lastLine = null
        connectingSince = 0L
        inDevSlice = false
        specificSinceConnect = false
        return ++generation
    }

    /** The current run's generation (0 before the first launch). */
    @Synchronized fun currentGeneration(): Int = generation

    /** What the UI shows: a logged failure, or a connect that has hung. */
    fun currentProblem(): String? {
        problem?.let { return it }
        val since = connectingSince
        return if (since > 0 && System.currentTimeMillis() - since > SILENT_CONNECT_MS)
            "pool not responding" else null
    }

    @Synchronized fun onLine(gen: Int, raw: String) {
        if (gen != generation) return   // a previous run's drain
        // The miner colours some words unconditionally ("%sAccepted%s share"),
        // so strip ANSI colour codes before matching: "Accepted share" never
        // matched and a problem raised after authorize stayed on screen.
        // Only the miner's own timestamped log lines ("[hh:mm:ss] ...") explain
        // anything: an untimestamped one is the usage hint ("Try `primo-arm-
        // miner --help'...") or a library's output, and the exit epilogue
        // ("Miner exited with code N") says nothing the exit code does not.
        val stamped = raw.startsWith("[") && raw.contains("] ")
        val line = ANSI_SGR.replace(raw.substringAfter("] ", raw), "").trim()
        if (line.isEmpty()) return
        if (stamped && !line.startsWith("Miner exited with code")) lastLine = line

        // The dev-fee slice connects through the same stratum code. Its
        // failures fall back without costing the user time, so they are never
        // the user's problem — skip everything inside a slice. A slice ends on
        // "slice complete" OR on one of the two abort lines (dev pool
        // unreachable / lost mid-slice, src/stratum_session.cpp): missing those
        // left every later user-pool line ignored until the next good slice.
        if (line.startsWith("Dev fee: mining")) { inDevSlice = true; return }
        if (line.startsWith("Dev fee: slice complete") ||
            line.startsWith("Dev fee pool unreachable") ||
            line.startsWith("Dev fee pool connection lost mid-slice")) { inDevSlice = false; return }
        if (inDevSlice) return

        if (line.startsWith("Connected and authorized") || line.startsWith("Accepted share")) {
            problem = null
            connectingSince = 0L
            return
        }
        if (line.startsWith("Connecting to")) {
            connectingSince = System.currentTimeMillis()
            specificSinceConnect = false
            return
        }
        fatalReason(line)?.let { fatal = it; return }
        problemReason(line)?.let { problem = it; connectingSince = 0L; specificSinceConnect = true; return }
        // A generic failure line only explains the attempt when nothing more
        // specific did: "RandomX login failed" also follows a login TIMEOUT,
        // "Subscribe failed" a subscribe timeout.
        if (!specificSinceConnect) genericReason(line)?.let { problem = it; connectingSince = 0L }
    }

    private fun fatalReason(line: String): String? = when {
        "CLHash self-test FAILED" in line -> "CPU self-test failed"
        "self-test FAILED" in line -> "self-test failed: " + line.substringBefore(" self-test FAILED")
        line.startsWith("Cannot start the API") -> "status port 4068 in use"
        line.startsWith("No pool URL specified") ||
            line.startsWith("No stratum URL configured") -> "no pool configured"
        // Configuration errors the miner stops on: the line names the problem.
        line.startsWith("Unknown algorithm") || CONFIG_INVALID.any { line.startsWith(it) } ||
            POOL_URL_ERROR.containsMatchIn(line) ||
            line.startsWith("None of the selected CPUs") -> line
        else -> null
    }

    /** "Pool 2 URL "..." has a port outside 1-65535" (src/config.cpp); NOT
     *  its warnings (unknown scheme, no port), which still start the miner. */
    private val POOL_URL_ERROR =
        Regex("^Pool \\d+ URL \".*\" (has no scheme|is not a valid URL|has a port outside)")

    /** The startup option errors (src/config.cpp); not the stratum session's
     *  "Invalid extranonce1 ..." / "Invalid Verus nonce layout", which only
     *  end one session. */
    private val CONFIG_INVALID = listOf("Invalid value for", "Invalid api-bind", "Invalid API port",
        "Invalid userpass", "Invalid thread count", "Invalid cpu-", "Invalid --")

    // Order matters where lines follow each other: the generic "connection
    // failed" line comes first and the "Connect detail" line refines it.
    private fun problemReason(line: String): String? = when {
        line.startsWith("Connect detail: DNS resolution failed") -> "pool host not found"
        line.startsWith("Connect detail: host resolved but TCP connect") -> "pool refused connection"
        line.startsWith("Connect detail: the pool connect attempt timed out") -> "pool not responding"
        line.startsWith("Stratum connection failed") -> "can't reach pool"
        // Not the generic "Authorization failed" that follows: it also follows a
        // timeout or a dropped socket, and would turn "pool not responding"
        // into a wrong "rejected wallet". A real refusal always logs this line.
        line.startsWith("Pool denied authentication") -> "pool rejected wallet"
        line.startsWith("Pool subscription reply did not arrive") ||
            line.startsWith("stratum_authorize timed out") ||
            line.startsWith("RandomX login timed out") -> "pool not responding"
        line.startsWith("Stratum connection lost") -> "connection lost"
        else -> null
    }

    private fun genericReason(line: String): String? = when {
        line.startsWith("RandomX login failed") -> "pool rejected login"
        line.startsWith("Subscribe failed") -> "pool handshake failed"
        else -> null
    }

    /** Text for a miner that exited on its own: the best reason we have. A
     *  signal death (code > 128) comes before a retained pool problem (that
     *  problem did not kill it) and gets no last-line guess — that line would
     *  be whatever routine output preceded the crash, e.g. an accepted share. */
    fun exitReason(code: Int): String {
        fatal?.let { return clip(it) }
        if (code > 128) return "miner crashed (signal ${code - 128})"
        problem?.let { return it }
        val last = lastLine ?: return "miner exited (code $code)"
        return clip(last)
    }

    /** Long enough to keep the reason ("Pool 1 URL "…" has a port …"). */
    private fun clip(s: String): String = if (s.length > MAX_REASON) s.take(MAX_REASON - 1) + "…" else s
    private const val MAX_REASON = 90
}
