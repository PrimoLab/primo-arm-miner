/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 PrimoLab (primolab.dev)
 * Part of Primo ARM Miner. Additional terms under section 7 of the GNU GPL
 * version 3 apply to this file: see the NOTICE file.
 */
package dev.primolab.miner

import android.app.Activity
import android.os.Bundle
import android.view.LayoutInflater
import android.view.MenuItem
import android.view.View
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast

/**
 * Page 2 — Config. Sectioned form: MINER (algorithm + threads), POOLS
 * (primary + up to MAX_POOLS-1 failovers as removable cards, in the miner's
 * failover priority order), MONITORING (LAN API toggle).
 *
 * Algorithm is a dropdown; each algo keeps its own pools/threads
 * (ProfileStore), so switching algos repopulates that algo's saved values.
 * SAVE flattens the active algo into config.json for the native miner —
 * which is unchanged and reads the ccminer-compatible pools[] format.
 */
class ConfigActivity : Activity() {

    private lateinit var algoSpinner: Spinner
    private lateinit var threads: EditText
    private lateinit var cpuList: EditText
    private lateinit var poolContainer: LinearLayout
    private lateinit var addPool: TextView
    private lateinit var lanApi: CheckBox
    private lateinit var chargingOnly: CheckBox
    private lateinit var lowBattery: CheckBox
    private lateinit var lowBatteryPct: EditText

    private var currentAlgo = ProfileStore.ALGOS[0]
    private var ready = false
    private var accent = Palette.TEAL

    /** Cores the device HAS, not the ones online right now: availableProcessors()
     *  is the online count, and phones that park cores thermally make it vary
     *  from one opening of this page to the next. Counts the cpuN directories
     *  under /sys/devices/system/cpu, which survive a hot-unplug — the same
     *  answer the native miner's default thread count uses (_SC_NPROCESSORS_CONF). */
    private fun presentCpuCount(): Int = maxOf(presentCpuIds().size, Runtime.getRuntime().availableProcessors())

    /** The CPU NUMBERS the device has (the cpuN directories): a selection
     *  names CPU ids, and numbering need not be 0..n-1. Empty when unreadable
     *  (then 0..availableProcessors-1 is assumed). */
    private fun presentCpuIds(): Set<Int> {
        val ids = try {
            java.io.File("/sys/devices/system/cpu").list()
                ?.mapNotNull { Regex("cpu([0-9]+)").matchEntire(it)?.groupValues?.get(1)?.toIntOrNull() }
                ?.toSortedSet() ?: sortedSetOf()
        } catch (e: SecurityException) { sortedSetOf<Int>() }
        return ids.ifEmpty { (0 until Runtime.getRuntime().availableProcessors()).toSortedSet() }
    }

    /** A config write that failed (storage full): say so instead of crashing. */
    private fun saveFailed(e: Exception) {
        Toast.makeText(this, "Could not save the settings (${e.message ?: "storage error"}) — " +
            "free some storage and try again", Toast.LENGTH_LONG).show()
    }

    /** Re-tint the accent-carrying views to the selected algorithm's coin
     *  color, so the page previews the scheme the dashboard will wear. */
    private fun applyAccent(algo: String) {
        accent = Palette.accentFor(algo)
        findViewById<TextView>(R.id.sectionMiner).setTextColor(accent)
        findViewById<TextView>(R.id.sectionPools).setTextColor(accent)
        findViewById<TextView>(R.id.sectionMonitoring).setTextColor(accent)
        findViewById<TextView>(R.id.sectionPower).setTextColor(accent)
        addPool.setTextColor(accent)
        findViewById<Button>(R.id.saveButton).backgroundTintList =
            android.content.res.ColorStateList.valueOf(accent)
        for (i in 0 until poolContainer.childCount)
            poolContainer.getChildAt(i)
                .findViewById<TextView>(R.id.poolTitle).setTextColor(accent)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_config)
        actionBar?.setDisplayHomeAsUpEnabled(true)
        algoSpinner = findViewById(R.id.algoSpinner)
        threads = findViewById(R.id.threadsField)
        cpuList = findViewById(R.id.cpuListField)
        poolContainer = findViewById(R.id.poolContainer)
        addPool = findViewById(R.id.addPoolButton)
        lanApi = findViewById(R.id.lanApiCheck)
        lanApi.isChecked = ProfileStore.lanApi(this)   // app-wide, not per-algo
        chargingOnly = findViewById(R.id.chargingOnlyCheck)
        lowBattery = findViewById(R.id.lowBatteryCheck)
        lowBatteryPct = findViewById(R.id.lowBatteryField)
        ProfileStore.powerRules(this).let {          // app-wide too
            chargingOnly.isChecked = it.chargingOnly
            lowBattery.isChecked = it.lowBatteryStop
            lowBatteryPct.setText(it.lowBatteryPct.toString())
        }

        val cores = presentCpuCount()
        findViewById<TextView>(R.id.threadsHint).text =
            "This device reports $cores CPU cores (numbered ${CpuList.format(presentCpuIds())})."

        val adapter = ArrayAdapter(this, android.R.layout.simple_spinner_item,
            ProfileStore.ALGOS.map { ProfileStore.algoLabel(it) })
        adapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item)
        algoSpinner.adapter = adapter

        // A recreated activity (rotation) gets back the cards the user was
        // editing, not the saved profile: see onSaveInstanceState.
        val restoredAlgo = savedInstanceState?.getString(STATE_ALGO)
            ?.takeIf { it in ProfileStore.ALGOS }
        val restoredPools = savedInstanceState?.getStringArray(STATE_POOLS)
        currentAlgo = restoredAlgo ?: ProfileStore.activeAlgo(this)
        algoSpinner.setSelection(ProfileStore.ALGOS.indexOf(currentAlgo), false)
        loadFields(currentAlgo)
        if (restoredAlgo != null && restoredPools != null && restoredPools.size >= 3) {
            poolContainer.removeAllViews()
            restoredPools.toList().chunked(3).take(ProfileStore.MAX_POOLS).forEach { (u, w, x) ->
                addPoolCard(ProfileStore.Pool(url = u, user = w, pass = x))
            }
            rebindPoolCards()
        }
        applyAccent(currentAlgo)
        ready = true  // ignore the programmatic selection above

        algoSpinner.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(p: AdapterView<*>?, v: View?, pos: Int, id: Long) {
                if (!ready) return
                val selected = ProfileStore.ALGOS[pos]
                if (selected == currentAlgo) return
                // keep edits to the algo we're leaving, then load the new one
                try {
                    ProfileStore.saveDraft(this@ConfigActivity, currentAlgo, readFields())
                } catch (e: java.io.IOException) {
                    saveFailed(e)
                }
                currentAlgo = selected
                loadFields(selected)
                applyAccent(selected)
            }
            override fun onNothingSelected(p: AdapterView<*>?) {}
        }

        addPool.setOnClickListener {
            if (poolContainer.childCount < ProfileStore.MAX_POOLS) {
                addPoolCard(ProfileStore.Pool(pass = ""))
                rebindPoolCards()
            }
        }
        findViewById<Button>(R.id.saveButton).setOnClickListener { save() }

        findViewById<View>(R.id.infoMiner).setOnClickListener {
            showHelp(R.string.help_miner_title, R.string.help_miner, Links.FAQ)
        }
        findViewById<View>(R.id.infoPools).setOnClickListener {
            // Link to the page for the coin being configured (pool + wallet setup).
            showHelp(R.string.help_pools_title, R.string.help_pools, Links.coinPage(currentAlgo))
        }
        findViewById<View>(R.id.infoMonitoring).setOnClickListener {
            showHelp(R.string.help_monitoring_title, R.string.help_monitoring, Links.DOCS)
        }
        findViewById<View>(R.id.infoPower).setOnClickListener {
            showHelp(R.string.help_power_title, R.string.help_power, Links.FAQ)
        }
    }

    /** Every pool card inflates pool_card.xml, so all cards share the same
     *  EditText ids, and the framework's own state restore (keyed by id)
     *  copied ONE card's text into every card after a rotation. The cards'
     *  fields opt out of it (addPoolCard) and their text is kept here. */
    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putString(STATE_ALGO, currentAlgo)
        outState.putStringArray(STATE_POOLS, readFields().pools
            .flatMap { listOf(it.url, it.user, it.pass) }.toTypedArray())
    }

    /** Section ⓘ popup: what each input means, with a linkback to the site. */
    private fun showHelp(titleRes: Int, bodyRes: Int, url: String) {
        android.app.AlertDialog.Builder(this)
            .setTitle(getString(titleRes))
            .setMessage(getString(bodyRes))
            .setPositiveButton(getString(R.string.help_close), null)
            .setNeutralButton(getString(R.string.help_learn_more)) { _, _ ->
                Links.open(this, url)
            }
            .show()
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        if (item.itemId == android.R.id.home) { finish(); return true }
        return super.onOptionsItemSelected(item)
    }

    private fun loadFields(algo: String) {
        val p = ProfileStore.profileForEdit(this, algo)
        threads.setText(p.threads.toString())
        cpuList.setText(p.cpuList)
        poolContainer.removeAllViews()
        p.pools.take(ProfileStore.MAX_POOLS).forEach { addPoolCard(it) }
        rebindPoolCards()
    }

    private fun addPoolCard(pool: ProfileStore.Pool) {
        val card = LayoutInflater.from(this).inflate(R.layout.pool_card, poolContainer, false)
        for ((id, text) in listOf(R.id.poolUrl to pool.url, R.id.poolUser to pool.user,
                                  R.id.poolPass to pool.pass)) {
            card.findViewById<EditText>(id).apply {
                isSaveEnabled = false   // shared ids: kept by onSaveInstanceState
                setText(text)
            }
        }
        card.findViewById<TextView>(R.id.poolRemove).setOnClickListener {
            poolContainer.removeView(card)
            rebindPoolCards()
        }
        card.findViewById<TextView>(R.id.poolTitle).setTextColor(accent)
        poolContainer.addView(card)
    }

    /** Re-title cards after add/remove so numbering stays consecutive; the
     *  primary card can't be removed. Failover fields hint at inheritance. */
    private fun rebindPoolCards() {
        for (i in 0 until poolContainer.childCount) {
            val card = poolContainer.getChildAt(i)
            card.findViewById<TextView>(R.id.poolTitle).text =
                if (i == 0) "PRIMARY POOL" else "FAILOVER $i"
            card.findViewById<TextView>(R.id.poolRemove).visibility =
                if (i == 0) View.GONE else View.VISIBLE
            val hint = if (i == 0) "wallet.worker" else "blank = same as primary"
            card.findViewById<EditText>(R.id.poolUser).hint = hint
            card.findViewById<EditText>(R.id.poolPass).hint =
                if (i == 0) "x" else "blank = same as primary"
        }
        addPool.visibility =
            if (poolContainer.childCount >= ProfileStore.MAX_POOLS) View.GONE else View.VISIBLE
    }

    private fun readFields(): ProfileStore.Profile {
        val pools = mutableListOf<ProfileStore.Pool>()
        for (i in 0 until poolContainer.childCount) {
            val card = poolContainer.getChildAt(i)
            pools.add(ProfileStore.Pool(
                url = card.findViewById<EditText>(R.id.poolUrl).text.toString().trim(),
                user = card.findViewById<EditText>(R.id.poolUser).text.toString().trim(),
                pass = card.findViewById<EditText>(R.id.poolPass).text.toString().trim(),
            ))
        }
        if (pools.isEmpty()) pools.add(ProfileStore.Pool())
        return ProfileStore.Profile(
            pools = pools,
            // A blank or overflowing field is NOT 4 threads: 0 fails the
            // 1..256 check below with its message.
            threads = threads.text.toString().trim().toIntOrNull() ?: 0,
            cpuList = CpuList.normalize(cpuList.text.toString()),
        )
    }

    private fun save() {
        val p = readFields()
        if (p.pools.first().url.isBlank()) {
            Toast.makeText(this, "Primary pool URL is required", Toast.LENGTH_LONG).show()
            return
        }
        // Every pool the miner gets, not only the primary: it refuses to start
        // at all when ANY configured pool URL is malformed.
        p.pools.forEachIndexed { i, pool ->
            if (pool.url.isBlank()) return@forEachIndexed
            PoolUrl.problem(pool.url)?.let {
                val which = if (i == 0) "Primary pool" else "Failover pool $i"
                Toast.makeText(this, "$which URL $it", Toast.LENGTH_LONG).show()
                return
            }
        }
        // Native miner allows 1..256 (MAX_THREADS); anything else makes it
        // exit on startup, which the dashboard would surface as a crash.
        if (p.threads < 1 || p.threads > 256) {
            Toast.makeText(this, "Threads must be between 1 and 256", Toast.LENGTH_LONG).show()
            return
        }
        cpuListError(p)?.let {
            Toast.makeText(this, it, Toast.LENGTH_LONG).show()
            return
        }
        val pct = lowBatteryPct.text.toString().trim().toIntOrNull()
        if (lowBattery.isChecked &&
            (pct == null || pct < PowerRules.MIN_PCT || pct > PowerRules.MAX_PCT)) {
            Toast.makeText(this, "Battery stop level must be between ${PowerRules.MIN_PCT} " +
                "and ${PowerRules.MAX_PCT} %", Toast.LENGTH_LONG).show()
            return
        }
        try {
            ProfileStore.setLanApi(this, lanApi.isChecked)
            ProfileStore.setPowerRules(this, PowerRules(
                chargingOnly = chargingOnly.isChecked,
                lowBatteryStop = lowBattery.isChecked,
                lowBatteryPct = (pct ?: PowerRules.DEFAULT_PCT)
                    .coerceIn(PowerRules.MIN_PCT, PowerRules.MAX_PCT),
            ))
            ProfileStore.commitActive(this, currentAlgo, p)
        } catch (e: java.io.IOException) {
            saveFailed(e)
            return
        }
        MinerService.recheckPower()   // a stricter rule applies to a running miner now
        val extra = p.pools.drop(1).count { it.url.isNotBlank() }
        val msg = if (extra > 0) "Saved ($currentAlgo, $extra failover pool${if (extra > 1) "s" else ""})"
                  else "Saved ($currentAlgo)"
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
        finish()
    }

    /** Why the CPUS field cannot be saved, or null. The miner refuses a list it
     *  cannot parse at startup, and pins nothing to a CPU the phone lacks;
     *  more threads than listed CPUs would share cores at half rate each. */
    private fun cpuListError(p: ProfileStore.Profile): String? {
        if (p.cpuList.isBlank()) return null
        val cpus = CpuList.parse(p.cpuList)
            ?: return "CPUs: use core numbers and ranges, like 1-7 or 0,2,4-6"
        val present = presentCpuIds()
        cpus.firstOrNull { it !in present }?.let {
            return "CPUs: this device has no core $it (its cores are ${CpuList.format(present)})"
        }
        if (p.threads > cpus.size)
            return "Threads (${p.threads}) is more than the ${cpus.size} CPUs listed: " +
                "set threads to ${cpus.size} or fewer"
        return null
    }

    private companion object {
        const val STATE_ALGO = "config.algo"
        const val STATE_POOLS = "config.pools"   // url, user, pass per card, flat
    }
}
