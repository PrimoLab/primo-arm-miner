/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 PrimoLab (primolab.dev)
 * Part of Primo ARM Miner. Additional terms under section 7 of the GNU GPL
 * version 3 apply to this file: see the NOTICE file.
 */
package dev.primolab.miner

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream

/**
 * Temp-file + atomic-rename write, so a process kill or power loss mid-write
 * can never leave a truncated/corrupt file behind (the reader sees either the
 * old content or the new, nothing in between). fsync before the rename so the
 * data actually hits storage before the name flips. Throws IOException when
 * the write or the rename fails (storage full): the old file is then left as
 * it was -- it used to fall back to an in-place write, which a kill could
 * leave truncated. Callers on a UI action catch it and say "not saved".
 */
internal fun File.writeTextAtomic(text: String) {
    val tmp = File(parentFile, "$name.tmp")
    try {
        FileOutputStream(tmp).use { fos ->
            fos.write(text.toByteArray())
            fos.fd.sync()
        }
    } catch (e: java.io.IOException) {
        tmp.delete()
        throw e
    }
    if (!tmp.renameTo(this)) {
        tmp.delete()
        throw java.io.IOException("cannot replace $name")
    }
}

/**
 * Per-algorithm config profiles, stored app-side in profiles.json. Lets the user
 * keep separate pools/threads for verus / sha256d / scrypt and switch between
 * them without re-entering anything.
 *
 * Each profile holds an ORDERED LIST of pools: the first is the primary, the
 * rest are failovers in priority order — this maps 1:1 onto the native miner's
 * ccminer-compatible `pools[]` config array (startup picks the first usable
 * pool; failover walks down the list). The native miner is unchanged.
 *
 * On save we flatten the ACTIVE algo's profile into config.json (what
 * MinerService launches with); profiles.json is purely the app's memory of the
 * others.
 *
 * profiles.json shape (v2):
 *   { "active": "verus", "lanApi": false,
 *     "chargingOnly": false, "lowBatteryStop": false, "lowBatteryPct": 20,
 *     "algos": { "verus": { "threads": 4, "cpuList": "1-7",
 *                           "pools": [ {url,user,pass}, ... ] }, ... } }
 * cpuList is optional ("" / absent = every CPU).
 * v1 entries ({url,user,pass,threads} flat per algo) migrate on read.
 */
object ProfileStore {

    // Canonical coin order (site rule): Verus, Monero, LTC+DOGE, Bitcoin.
    // Positions are never persisted — profiles are keyed by algo name.
    val ALGOS = listOf("verus", "randomx", "scrypt", "sha256d")

    /** Dropdown label: the algo name (what config.json uses) + the coin it mines. */
    fun algoLabel(algo: String): String = when (algo) {
        "verus" -> "verus — Verus (VRSC)"
        "randomx" -> "randomx — Monero (XMR)"
        "scrypt" -> "scrypt — Litecoin + Dogecoin"
        "sha256d" -> "sha256d — Bitcoin (BTC)"
        else -> algo
    }

    /** UI cap on pools per algo. The miner itself allows MAX_USER_POOLS=8. */
    const val MAX_POOLS = 4

    data class Pool(
        var url: String = "",
        var user: String = "",
        var pass: String = "x",
    )

    data class Profile(
        var pools: MutableList<Pool> = mutableListOf(Pool()),
        var threads: Int = 4,
        /** CPUs to mine on, the miner's cpu-list syntax; blank = every CPU. */
        var cpuList: String = "",
    )

    /**
     * In-memory copy of profiles.json. This process is the only writer, so a
     * simple write-through cache is safe; it also keeps the 2s dashboard poll
     * from re-reading the file on the UI thread every tick.
     */
    @Volatile private var cache: JSONObject? = null

    private fun file(ctx: Context) = File(ctx.filesDir, "profiles.json")

    private fun load(ctx: Context): JSONObject {
        cache?.let { return it }
        val f = file(ctx)
        if (f.exists()) {
            runCatching { JSONObject(f.readText()) }.getOrNull()?.let {
                cache = it
                return it
            }
            // Unreadable (truncated write, manual edit): keep the user's data
            // rather than overwrite it with a migration on the next save.
            runCatching { f.copyTo(File(ctx.filesDir, "profiles.json.bad"), overwrite = true) }
            android.util.Log.w("ProfileStore", "profiles.json unreadable; kept as profiles.json.bad")
        }
        // Migrate config.json (the last config the miner ran) into its algo's
        // profile. The app writes it with a pools[] array (commitActive); the
        // top-level url/user/pass are the pre-profiles single-pool format.
        val root = JSONObject().put("active", ALGOS[0]).put("algos", JSONObject())
        val legacy = MinerService.configFile(ctx)
        if (legacy.exists()) {
            runCatching {
                val j = JSONObject(legacy.readText())
                // The miner's aliases ("xmr", "ltc", ...) name one of ours.
                val algo = canonicalAlgo(j.optString("algo", ALGOS[0])) ?: ALGOS[0]
                // A pools[] entry without user/pass inherits the top-level
                // ones (as the native parser does); a profile pool has no
                // such fallback, so copy them in.
                val pools = j.optJSONArray("pools")?.takeIf { it.length() > 0 }?.also { arr ->
                    for (i in 0 until arr.length()) {
                        val p = arr.optJSONObject(i) ?: continue
                        if (!p.has("user") && j.has("user")) p.put("user", j.optString("user"))
                        if (!p.has("pass") && j.has("pass")) p.put("pass", j.optString("pass"))
                    }
                } ?: JSONArray().put(JSONObject()
                        .put("url", j.optString("url"))
                        .put("user", j.optString("user"))
                        .put("pass", j.optString("pass", "x")))
                root.put("active", algo)
                val migrated = JSONObject()
                    .put("threads", j.optInt("threads", 4))
                    .put("pools", pools)
                // Its CPU selection too: the next Save would drop it otherwise.
                j.optString("cpu-list", "").takeIf { it.isNotBlank() && CpuList.parse(it) != null }
                    ?.let { migrated.put("cpuList", CpuList.normalize(it)) }
                root.getJSONObject("algos").put(algo, migrated)
            }
        }
        cache = root
        return root
    }

    /** Persist [root] and keep the cache coherent. All writes go through here. */
    private fun store(ctx: Context, root: JSONObject) {
        file(ctx).writeTextAtomic(root.toString())
        cache = root
    }

    /** The profile algo an algo name or miner alias means, or null. */
    fun canonicalAlgo(name: String): String? = when (name.trim().lowercase()) {
        "verus" -> "verus"
        "randomx", "rx", "rx/0", "xmr", "monero" -> "randomx"
        "scrypt", "ltc", "litecoin" -> "scrypt"
        "sha256d", "sha256", "btc", "bitcoin" -> "sha256d"
        else -> null
    }

    fun activeAlgo(ctx: Context): String =
        load(ctx).optString("active", ALGOS[0]).let { if (it in ALGOS) it else ALGOS[0] }

    /**
     * App-wide (not per-algo) flag: expose the status API to the LAN. Off = the
     * miner binds 127.0.0.1 (in-app dashboard only); on = 0.0.0.0 (other devices
     * on the network can reach the ccminer-compatible API on port 4068).
     */
    fun lanApi(ctx: Context): Boolean = load(ctx).optBoolean("lanApi", false)

    fun setLanApi(ctx: Context, on: Boolean) {
        store(ctx, load(ctx).put("lanApi", on))
    }

    /** App-wide power rules (see PowerRules). Absent = all off. */
    fun powerRules(ctx: Context): PowerRules = load(ctx).let {
        PowerRules(
            chargingOnly = it.optBoolean("chargingOnly", false),
            lowBatteryStop = it.optBoolean("lowBatteryStop", false),
            lowBatteryPct = it.optInt("lowBatteryPct", PowerRules.DEFAULT_PCT)
                .coerceIn(PowerRules.MIN_PCT, PowerRules.MAX_PCT),
        )
    }

    fun setPowerRules(ctx: Context, r: PowerRules) {
        store(ctx, load(ctx).put("chargingOnly", r.chargingOnly)
            .put("lowBatteryStop", r.lowBatteryStop).put("lowBatteryPct", r.lowBatteryPct))
    }

    /**
     * App-wide flag: user ticked "don't show again" on the first-launch
     * disclaimer (what the app does + dev fee + own-risk). Until then the
     * dialog reappears on every dashboard launch.
     */
    fun disclaimerAccepted(ctx: Context): Boolean =
        load(ctx).optBoolean("disclaimerOk", false)

    fun setDisclaimerAccepted(ctx: Context) {
        store(ctx, load(ctx).put("disclaimerOk", true))
    }

    /** The committed profile (what Save stored and a launch uses). */
    fun profile(ctx: Context, algo: String): Profile = profileFrom(load(ctx).optJSONObject("algos"), algo)

    /** What the Configure page shows for [algo]: its unsaved draft (edits left
     *  by switching algorithms without Save) if any, else the committed one. */
    fun profileForEdit(ctx: Context, algo: String): Profile {
        val drafts = load(ctx).optJSONObject("drafts")
        return if (drafts?.optJSONObject(algo) != null) profileFrom(drafts, algo) else profile(ctx, algo)
    }

    private fun profileFrom(algos: JSONObject?, algo: String): Profile {
        algos ?: return Profile()
        val j = algos.optJSONObject(algo) ?: return Profile()
        val pools = mutableListOf<Pool>()
        val arr = j.optJSONArray("pools")
        if (arr != null) {
            for (i in 0 until arr.length()) {
                val p = arr.optJSONObject(i) ?: continue
                pools.add(Pool(
                    url = p.optString("url"),
                    user = p.optString("user"),
                    pass = p.optString("pass", "x"),
                ))
            }
        } else if (j.has("url")) {
            // v1 flat profile — single pool
            pools.add(Pool(
                url = j.optString("url"),
                user = j.optString("user"),
                pass = j.optString("pass", "x"),
            ))
        }
        if (pools.isEmpty()) pools.add(Pool())
        return Profile(pools = pools, threads = j.optInt("threads", 4),
                       cpuList = j.optString("cpuList", ""))
    }

    private fun profileJson(p: Profile): JSONObject {
        val arr = JSONArray()
        for (pool in p.pools.take(MAX_POOLS)) {
            arr.put(JSONObject()
                .put("url", pool.url).put("user", pool.user).put("pass", pool.pass))
        }
        val o = JSONObject().put("threads", p.threads).put("pools", arr)
        if (p.cpuList.isNotBlank()) o.put("cpuList", p.cpuList)
        return o
    }

    /** Keep unsaved edits to one algo (switching algorithms on the Configure
     *  page). A draft is never launched: only Save commits it. */
    fun saveDraft(ctx: Context, algo: String, p: Profile) {
        val root = load(ctx)
        val drafts = root.optJSONObject("drafts") ?: JSONObject().also { root.put("drafts", it) }
        drafts.put(algo, profileJson(p))
        store(ctx, root)
    }

    /** "stratum+tcp://user:pw@host:port" -> "host", the pool's API/log label
     *  (the API publishes it, on the LAN too: never the credentials). */
    private fun hostOf(url: String): String = PoolUrl.hostLabel(url)

    /**
     * Mark [algo] active, save its profile, and flatten it into config.json so
     * the miner launches with it. Pools with a blank URL are kept in the profile
     * (the user may still be filling them in) but excluded from config.json.
     * Returns true if at least one pool has a usable URL.
     */
    fun commitActive(ctx: Context, algo: String, p: Profile): Boolean {
        // profiles.json first, in ONE write: it is the source of truth --
        // MinerService rewrites config.json from it before every launch
        // (writeActiveConfig), so a kill between the two writes cannot leave
        // the dashboard showing one configuration and the miner running another.
        val root = load(ctx)
        val algos = root.optJSONObject("algos") ?: JSONObject().also { root.put("algos", it) }
        algos.put(algo, profileJson(p))
        root.optJSONObject("drafts")?.remove(algo)
        store(ctx, root.put("active", algo))
        return writeConfig(ctx, algo, p)
    }

    /** config.json from the active profile (MinerService, before a launch).
     *  Without a profile store yet (first run on a legacy config.json) the
     *  migrated profile is the same content. */
    fun writeActiveConfig(ctx: Context) {
        val algo = activeAlgo(ctx)
        val p = profile(ctx, algo)
        // A profile with no pool URL (nothing saved for it yet) must not
        // replace a working config.json with an empty one.
        if (p.pools.none { it.url.isNotBlank() }) return
        writeConfig(ctx, algo, p)
    }

    private fun writeConfig(ctx: Context, algo: String, p: Profile): Boolean {
        val usable = p.pools.take(MAX_POOLS).filter { it.url.isNotBlank() }
        val primary = usable.firstOrNull() ?: Pool()
        val cfg = JSONObject()
            .put("algo", algo)
            .put("threads", p.threads)
            // Top-level user/pass are the miner's inheritance defaults for
            // pools[] entries that omit them (blank failover user = primary's).
            .put("user", primary.user)
            .put("pass", primary.pass.ifBlank { "x" })
        // Blank = no key: the miner then uses every CPU, as before this field.
        if (p.cpuList.isNotBlank()) cfg.put("cpu-list", CpuList.normalize(p.cpuList))
        val arr = JSONArray()
        for (pool in usable) {
            val o = JSONObject()
                // name = the hostname, for the API and logs.
                .put("name", hostOf(pool.url))
                .put("url", pool.url)
            if (pool.user.isNotBlank()) o.put("user", pool.user)
            if (pool.pass.isNotBlank()) o.put("pass", pool.pass)
            arr.put(o)
        }
        cfg.put("pools", arr)
        MinerService.configFile(ctx).writeTextAtomic(cfg.toString(2))
        return primary.url.isNotBlank()
    }
}
