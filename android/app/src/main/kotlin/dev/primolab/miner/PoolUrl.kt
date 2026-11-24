/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 PrimoLab (primolab.dev)
 * Part of Primo ARM Miner. Additional terms under section 7 of the GNU GPL
 * version 3 apply to this file: see the NOTICE file.
 */
package dev.primolab.miner

/**
 * A stratum pool URL split into its parts: scheme://[user[:pass]@]host[:port][/rest].
 * One parser for the three places that read a pool URL -- the pool label
 * (ProfileStore), the Save check (ConfigActivity) and the DNS step of a launch
 * (MinerService) -- instead of three regexes that disagreed (the label kept
 * "user:pass@", an IPv6 literal without a port lost its last group).
 * Pure Kotlin (no Android types) so tests/apk can check it with plain kotlinc.
 */
data class PoolUrl(
    val scheme: String,
    val userinfo: String,   // without the '@'; "" when absent
    val host: String,       // an IPv6 literal WITHOUT its brackets
    val port: Int?,         // null = no port in the URL
    val rest: String,       // "/..." or ""
) {
    val isIpv6Literal: Boolean get() = ':' in host
    val isIpv4Literal: Boolean get() = IPV4.matches(host)
    val isTls: Boolean get() = scheme.lowercase() in TLS_SCHEMES

    companion object {
        private val IPV4 = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")
        private val HOST_CHARS = Regex("""^[A-Za-z0-9._-]+$""")
        private val SCHEME = Regex("""^[A-Za-z][A-Za-z0-9+.-]*$""")
        /** The schemes the miner takes as TLS (src/config.cpp kTlsSchemes). */
        val TLS_SCHEMES = setOf("stratum+ssl", "stratum+tcps", "ssl", "tls")

        /** The parts of [url], or null when it is not a URL the miner could
         *  connect to (it refuses those at startup: src/config.cpp
         *  pool_url_problem). An unknown scheme or a missing port only warns
         *  there, so they parse here too. */
        fun parse(url: String): PoolUrl? {
            if (url.any { it.isWhitespace() }) return null
            val sep = url.indexOf("://")
            if (sep <= 0) return null
            val scheme = url.substring(0, sep)
            if (!SCHEME.matches(scheme)) return null
            val afterScheme = url.substring(sep + 3)
            val slash = afterScheme.indexOf('/')
            val authority = if (slash >= 0) afterScheme.substring(0, slash) else afterScheme
            val rest = if (slash >= 0) afterScheme.substring(slash) else ""
            val at = authority.lastIndexOf('@')
            val userinfo = if (at >= 0) authority.substring(0, at) else ""
            val hostPort = if (at >= 0) authority.substring(at + 1) else authority
            val host: String
            val portText: String?
            if (hostPort.startsWith("[")) {
                val close = hostPort.indexOf(']')
                if (close < 0) return null
                host = hostPort.substring(1, close)
                if (host.isEmpty() || host.any { !(it.isLetterOrDigit() || it == ':' || it == '.') }) return null
                val after = hostPort.substring(close + 1)
                portText = when {
                    after.isEmpty() -> null
                    after.startsWith(":") -> after.substring(1)
                    else -> return null
                }
            } else {
                val colon = hostPort.lastIndexOf(':')
                host = if (colon >= 0) hostPort.substring(0, colon) else hostPort
                portText = if (colon >= 0) hostPort.substring(colon + 1) else null
                if (host.isEmpty() || !HOST_CHARS.matches(host)) return null
            }
            val port = portText?.let {
                if (it.isEmpty() || it.length > 5 || it.any { c -> !c.isDigit() }) return null
                it.toInt().takeIf { p -> p in 1..65535 } ?: return null
            }
            return PoolUrl(scheme, userinfo, host, port, rest)
        }

        /** Why [url] cannot be saved, or null. Blank is the caller's business. */
        fun problem(url: String): String? {
            if (!url.contains("://")) return "needs a scheme, like stratum+tcp://host:port"
            parse(url) ?: return "is not a valid pool URL (check the host and the port, 1-65535)"
            // No port is allowed: the miner connects to the web default (80,
            // 443 for TLS) with a warning, as it always has.
            return null
        }

        /** The pool's label: its host only (never the user:pass@ part). */
        fun hostLabel(url: String): String = parse(url)?.host?.ifBlank { null }
            ?: url.substringAfter("://").substringBefore('/').substringAfterLast('@')
                .substringBefore(':').ifBlank { url.substringAfterLast('@') }
    }
}
