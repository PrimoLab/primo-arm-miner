/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 PrimoLab (primolab.dev)
 * Part of Primo ARM Miner. Additional terms under section 7 of the GNU GPL
 * version 3 apply to this file: see the NOTICE file.
 */
package dev.primolab.miner

import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.BatteryManager

/**
 * The user's power rules (config page, POWER): both off by default, both only
 * ever STOP mining -- there is no auto-resume. MinerService enforces them for
 * the whole run; MiningActivity asks before it starts the service.
 */
data class PowerRules(
    val chargingOnly: Boolean = false,
    val lowBatteryStop: Boolean = false,
    val lowBatteryPct: Int = DEFAULT_PCT,
) {
    /** Why mining must stop now, or null. [pct] < 0 = level unknown. */
    fun stopReason(plugged: Boolean, pct: Int): String? = when {
        chargingOnly && !plugged -> "not charging (only mine while charging)"
        lowBatteryStop && !plugged && pct in 0..lowBatteryPct -> "battery low ($pct %)"
        else -> null
    }

    /** Same, from a battery broadcast (or the sticky one). No intent = no stop. */
    fun stopReason(battery: Intent?): String? {
        battery ?: return null
        val plugged = battery.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0) != 0
        val level = battery.getIntExtra(BatteryManager.EXTRA_LEVEL, -1)
        val scale = battery.getIntExtra(BatteryManager.EXTRA_SCALE, -1)
        val pct = if (level >= 0 && scale > 0) level * 100 / scale else -1
        return stopReason(plugged, pct)
    }

    companion object {
        const val DEFAULT_PCT = 20
        const val MIN_PCT = 5
        const val MAX_PCT = 95

        /** The current battery state (sticky broadcast; needs no permission). */
        fun battery(ctx: Context): Intent? =
            ctx.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
    }
}
