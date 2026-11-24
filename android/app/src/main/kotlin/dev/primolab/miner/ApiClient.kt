/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 PrimoLab (primolab.dev)
 * Part of Primo ARM Miner. Additional terms under section 7 of the GNU GPL
 * version 3 apply to this file: see the NOTICE file.
 */
package dev.primolab.miner

import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Minimal client for the miner's ccminer-compatible read-only API
 * (default 127.0.0.1:4068). Commands are newline-terminated; responses are
 * a single pipe-delimited line of KEY=VALUE pairs, e.g.
 *   NAME=...;ALGO=verus;KHS=5510.00;ACC=12;REJ=0;...|
 */
object ApiClient {
    const val HOST = "127.0.0.1"
    const val PORT = 4068

    /** Longest response read (the miner's largest, `threads` on many cores,
     *  is a few KiB) and the total time one exchange may take: the read
     *  timeout alone is per read, so a trickling peer could hold the poll
     *  thread indefinitely. */
    private const val MAX_RESPONSE_CHARS = 64 * 1024
    private const val EXCHANGE_DEADLINE_MS = 3000L

    /** One command, the first response line (or what arrived before EOF), or
     *  null if unreachable, too slow or too long. */
    private fun exchange(command: String): String? {
        return try {
            Socket().use { sock ->
                sock.connect(InetSocketAddress(HOST, PORT), 1500)
                sock.soTimeout = 500
                OutputStreamWriter(sock.getOutputStream()).apply {
                    write(command); write("\n"); flush()
                }
                val reader = InputStreamReader(sock.getInputStream())
                val out = StringBuilder()
                val buf = CharArray(4096)
                // Monotonic: a wall-clock step back must not stretch the 3 s.
                val deadline = System.nanoTime() + EXCHANGE_DEADLINE_MS * 1_000_000L
                while (true) {
                    if (System.nanoTime() - deadline > 0) return null
                    val n = try {
                        reader.read(buf)
                    } catch (_: java.net.SocketTimeoutException) {
                        continue
                    }
                    if (n < 0) break
                    out.append(buf, 0, n)
                    val nl = out.indexOf("\n")
                    if (nl >= 0) { out.setLength(nl); break }
                    if (out.length > MAX_RESPONSE_CHARS) return null
                }
                if (out.isEmpty()) null else out.toString()
            }
        } catch (_: Exception) {
            null
        }
    }

    /** Send one command, return KEY=VALUE map of the first record, or null if unreachable. */
    fun query(command: String): Map<String, String>? = exchange(command)?.let { parseRecord(it) }

    fun summary(): Map<String, String>? = query("summary")
    fun hwinfo(): Map<String, String>? = query("hwinfo")

    // API hashrates are in kH/s. RandomX runs at hundreds of H/s (kHS < 1),
    // so show raw H/s below 1 kH/s instead of "0.70 kH/s".
    fun formatRate(khs: Double): String = when {
        khs >= 1000 -> "%.2f MH/s".format(khs / 1000.0)
        khs >= 1.0  -> "%.2f kH/s".format(khs)
        else        -> "%.0f H/s".format(khs * 1000.0)
    }

    /** Multi-record commands (e.g. "threads") — one map per '|'-delimited record. */
    fun queryRecords(command: String): List<Map<String, String>>? =
        exchange(command)?.split('|')?.filter { it.isNotBlank() }?.map { parseFields(it) }

    fun threads(): List<Map<String, String>>? = queryRecords("threads")

    /** Parse the first '|'-delimited record into a KEY=VALUE map. */
    private fun parseRecord(line: String): Map<String, String> = parseFields(line.substringBefore('|'))

    private fun parseFields(record: String): Map<String, String> =
        record.split(';')
            .mapNotNull { field ->
                val i = field.indexOf('=')
                if (i <= 0) null else field.substring(0, i) to field.substring(i + 1)
            }
            .toMap()
}
