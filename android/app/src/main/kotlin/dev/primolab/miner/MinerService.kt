/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 PrimoLab (primolab.dev)
 * Part of Primo ARM Miner. Additional terms under section 7 of the GNU GPL
 * version 3 apply to this file: see the NOTICE file.
 */
package dev.primolab.miner

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.PowerManager
import android.util.Log
import org.json.JSONObject
import java.io.File
import java.net.InetAddress

/**
 * Foreground service that runs the native miner as a subprocess.
 *
 * The miner ships inside the APK as lib/arm64-v8a/libprimo.so and is extracted
 * to nativeLibraryDir (the one app dir mounted executable), so we can exec it
 * directly. It reads a config.json we write to filesDir and serves the
 * read-only status API on 127.0.0.1:4068 for MiningActivity to poll.
 */
class MinerService : Service() {

    companion object {
        private const val TAG = "MinerService"
        /** miner.log size at which it rotates to miner.log.1 (see the drain). */
        private const val LOG_ROTATE_BYTES = 4L * 1024 * 1024
        private const val CHANNEL_ID = "mining"
        private const val NOTIF_ID = 1
        private const val NOTIF_STOP_ID = 2   // "stopped: battery low" -- outlives the service
        private const val NOTIF_REFRESH_MS = 10_000L
        const val CONFIG_FILENAME = "config.json"

        /** Path the miner is launched with; ConfigActivity writes here. */
        fun configFile(ctx: Context): File = File(ctx.filesDir, CONFIG_FILENAME)

        /**
         * Service liveness + last abnormal exit, read by MiningActivity (same
         * process) so the dashboard reflects the real service state instead of
         * inferring it from API reachability — a dead miner is reported as
         * "exited", not an eternal "connecting".
         */
        @Volatile var running = false
            private set
        @Volatile var exitNote: String? = null

        /** The live service, for recheckPower(); same process, main thread. */
        @Volatile private var current: MinerService? = null

        /** The config page saved new power rules: apply them to a running miner
         *  now instead of at the next battery broadcast. No-op when idle. */
        fun recheckPower() {
            current?.let { svc -> svc.handler.post { svc.checkPowerNow() } }
        }

        /** Run configs are per launch (config.runtime.<tag>-<n>.json): a
         *  stopped service's launch thread can still be resolving DNS when the
         *  next service starts, and its late write must not replace (or
         *  interleave with, through a shared .tmp) the new run's config. The
         *  tag tells this app process's files from an earlier process's. */
        private const val RUNTIME_PREFIX = "config.runtime"
        private val PROC_TAG = System.currentTimeMillis()
        private val RUNTIME_NAME = Regex("""^config\.runtime\.(\d+)-(\d+)\.json(\.tmp)?$""")
        private val launchSeq = java.util.concurrent.atomic.AtomicInteger()

        private fun runtimeConfigName(seq: Int) = "$RUNTIME_PREFIX.$PROC_TAG-$seq.json"

        /** Delete a run config unless it belongs to launch [seq] or a newer
         *  one of this process: a stalled older launch thread runs this too,
         *  and must not delete the config a newer miner has yet to read. */
        private fun isStaleRuntimeConfig(name: String, seq: Int): Boolean {
            if (!name.startsWith(RUNTIME_PREFIX)) return false
            val m = RUNTIME_NAME.matchEntire(name) ?: return true   // legacy config.runtime.json etc.
            return m.groupValues[1].toLongOrNull() != PROC_TAG ||
                (m.groupValues[2].toIntOrNull() ?: return true) < seq
        }

        /** The last stopped service's subprocess reaper (onDestroy's bounded
         *  wait + force-kill, off the main thread). The next launch joins it
         *  before pb.start(): a survivor still holds the API port. */
        @Volatile private var reaper: Thread? = null
        /** Covers the reaper's worst case: two ~1 s waits around a force-kill. */
        private const val REAPER_JOIN_MS = 3_000L
    }

    private var process: Process? = null

    /** Battery/charger watcher for the user's PowerRules, main thread only. */
    private var powerReceiver: BroadcastReceiver? = null
    private var wakeLock: PowerManager.WakeLock? = null
    /** Held with the wake lock: without it a screen-off phone drops WiFi into
     *  power save (measured on Android 10: 67-964 ms average RTT, up to 2 s,
     *  vs 8-10 ms awake), which turns into stale shares and late blocks. */
    private var wifiLock: WifiManager.WifiLock? = null

    /** Serializes process/wakeLock state between the async launch thread,
     *  repeated onStartCommand deliveries, and onDestroy. Never held across
     *  anything slow (DNS/config prep run outside it; pb.start() is ms). */
    private val stateLock = Any()

    /** Set before we kill the subprocess ourselves, so the exit watcher can
     *  tell a deliberate stop from a crash. */
    @Volatile private var stopping = false

    /** True while one startMiner() is between its entry guard and its launch
     *  (or failure). Repeated onStartCommand deliveries each spawn a launch
     *  thread; without this, two of them could run prepareLaunchConfig()
     *  concurrently before either reached the process != null re-check. */
    private var launching = false

    /** This run's MinerLog generation (set under stateLock at the launch claim). */
    private var logGen = 0

    /** This run's run-config sequence number (set with logGen). */
    private var runSeq = 0

    /** Main-thread handler for the notification refresh. Posting the notify
     *  itself on the main thread is what makes it safe against Stop: onDestroy
     *  also runs here and sets `stopping` first, so a refresh that finishes
     *  after it is dropped instead of re-posting an ongoing notification for a
     *  service that no longer exists. */
    private val handler = Handler(Looper.getMainLooper())

    /** Live status in the ongoing notification (rate + accepted, or the
     *  retry reason), so a backgrounded miner can be checked without opening
     *  the app. The API query blocks, so it runs off the main thread. */
    private val notifRefresh = object : Runnable {
        override fun run() {
            if (stopping) return
            Thread {
                val text = notificationText()
                handler.post {
                    if (stopping) return@post
                    val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
                    nm.notify(NOTIF_ID, buildNotification(text))
                }
            }.apply { isDaemon = true }.start()
            handler.postDelayed(this, NOTIF_REFRESH_MS)
        }
    }

    private fun notificationText(): String {
        MinerLog.currentProblem()?.let { return "Retrying: $it" }
        val s = ApiClient.summary() ?: return "Connecting…"
        val khs = s["KHS"]?.toDoubleOrNull() ?: 0.0
        if (khs <= 0.0) return "Connecting…"
        val algo = s["ALGO"]?.uppercase()?.let { "$it  " } ?: ""
        return "$algo${ApiClient.formatRate(khs)} · ${s["ACC"] ?: "0"} accepted"
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        startForeground(NOTIF_ID, buildNotification("Mining…"))
        acquireWakeLock()
        running = true
        exitNote = null
        (getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager).cancel(NOTIF_STOP_ID)
        // Power rules first: a start on battery under "only mine while charging"
        // (or below the low-battery level) never launches the miner. A sticky
        // restart by the system comes through here too.
        ProfileStore.powerRules(this).stopReason(PowerRules.battery(this))?.let {
            stopForPower(it)
            return START_NOT_STICKY
        }
        watchPower()
        current = this
        // Must run off the main thread: it resolves DNS (see prepareLaunchConfig).
        Thread { startMiner() }.apply { isDaemon = true }.start()
        // Repeated deliveries must not stack refresh loops.
        handler.removeCallbacks(notifRefresh)
        handler.postDelayed(notifRefresh, NOTIF_REFRESH_MS)
        return START_STICKY
    }

    /** Re-evaluates the rules on every battery broadcast (level, plug state),
     *  reading them fresh so a change on the config page applies mid-run. */
    private fun watchPower() {
        if (powerReceiver != null) return
        powerReceiver = object : BroadcastReceiver() {
            override fun onReceive(c: Context, battery: Intent) = checkPowerNow(battery)
        }
        registerReceiver(powerReceiver, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
    }

    /** Main thread. [battery] defaults to the current sticky state. */
    private fun checkPowerNow(battery: Intent? = PowerRules.battery(this)) {
        if (stopping) return
        ProfileStore.powerRules(this).stopReason(battery)?.let { stopForPower(it) }
    }

    /** A power-rule stop: the reason goes to the dashboard (exitNote) and to a
     *  notification that stays after the service is gone -- the user is likely
     *  away when it happens. No auto-resume. `stopping` is claimed here, not
     *  only in onDestroy (which runs later): a launch thread finishing its DNS
     *  in between must not start the miner, and the exit watcher must not
     *  replace this reason with a crash reason. */
    private fun stopForPower(reason: String) {
        synchronized(stateLock) {
            if (stopping) return
            stopping = true
        }
        Log.i(TAG, "power rule stop: $reason")
        exitNote = reason
        (getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager)
            .notify(NOTIF_STOP_ID, buildNotification("Mining stopped: $reason", ongoing = false))
        stopSelf()
    }

    private fun startMiner() {
        // Duplicate/late-start guard: claim the launch slot atomically so a
        // repeated delivery can't run config prep concurrently. The launch
        // itself re-checks under stateLock before pb.start().
        synchronized(stateLock) {
            if (process != null || stopping || launching) return
            launching = true
            // A fresh run: the last run's failure must not show while this
            // one is still resolving DNS. Not on a repeated delivery to a
            // live miner (returned above), whose current problem stays.
            logGen = MinerLog.reset()
            runSeq = launchSeq.incrementAndGet()
        }
        // Earlier runs' configs, an earlier app process's, the legacy shared
        // config.runtime.json. A stopped run still writing its own file either
        // loses it here or deletes it itself once it sees `stopping`.
        val seq = synchronized(stateLock) { runSeq }
        filesDir.listFiles { f -> isStaleRuntimeConfig(f.name, seq) }?.forEach { it.delete() }
        try {
            launchMiner()
        } finally {
            synchronized(stateLock) { launching = false }
        }
    }

    private fun launchMiner() {
        val binary = File(applicationInfo.nativeLibraryDir, "libprimo.so")
        if (!binary.exists()) {
            Log.e(TAG, "miner binary missing: ${binary.absolutePath}")
            exitNote = "miner binary missing"
            stopSelf()
            return
        }
        val config = configFile(this)
        // profiles.json is the source of truth (what the dashboard shows):
        // rebuild config.json from the active profile, so a kill between the
        // two writes of a Save cannot launch a different configuration.
        try {
            ProfileStore.writeActiveConfig(this)
        } catch (e: Exception) {
            // Launching the old config.json could mine with a previous wallet.
            Log.e(TAG, "cannot refresh config.json from the profile: ${e.message}")
            exitNote = "cannot write the config (storage full?)"
            stopSelf()
            return
        }
        if (!config.exists()) {
            Log.e(TAG, "config missing — open Configure first")
            exitNote = "no config — open Configure first"
            stopSelf()
            return
        }
        val (gen, seq) = synchronized(stateLock) { logGen to runSeq }
        val launchConfig = prepareLaunchConfig(config, File(filesDir, runtimeConfigName(seq))) ?: run {
            // A Stop that landed during the DNS owns the reason.
            synchronized(stateLock) { if (!stopping) exitNote = "cannot write the run config (storage full?)" }
            stopSelf()
            return
        }
        // The previous service's miner may still be exiting (onDestroy no
        // longer waits on the main thread): let it release the API port.
        reaper?.join(REAPER_JOIN_MS)
        var launched = false
        try {
            // --api-bind enables the status API the UI polls (always on 4068).
            // Bind LAN-wide (0.0.0.0) only if the user opted in; the in-app
            // dashboard still reaches it via 127.0.0.1 either way.
            val bindHost = if (ProfileStore.lanApi(this)) "0.0.0.0" else ApiClient.HOST
            val pb = ProcessBuilder(
                binary.absolutePath,
                "-c", launchConfig.absolutePath,
                "--api-bind", "$bindHost:${ApiClient.PORT}"
            ).directory(filesDir)
                .redirectErrorStream(true)
            // Any bundled shared libs (e.g. libc++_shared.so) ship in the same
            // nativeLibraryDir as the binary; point the loader at them.
            pb.environment()["LD_LIBRARY_PATH"] = binary.parent
            // Dev-fee proxy login tag becomes "<version>-apk" instead of
            // "<version>-cli" (see the miner's dev_fee.cpp devfee_client_tag).
            pb.environment()["PRIMO_PLATFORM"] = "apk"
            // RandomX fast mode needs a ~2.1 GiB dataset; on low-RAM devices
            // (or when the app is likely to be reaped for it) force light mode
            // (256 MiB, ~5x slower). Harmless for the other algos, which ignore
            // this env var.
            if (shouldUseLightRandomx())
                pb.environment()["PRIMO_RANDOMX_LIGHT"] = "1"
            // Launch under the lock: config prep above can take seconds (DNS),
            // during which the user may have hit Stop (onDestroy sets stopping
            // and destroys `process`). Launching after that would orphan a
            // miner with no service/notification/wakelock — and it would squat
            // the API port the next start's dashboard polls. A concurrent
            // second start is caught by the process != null re-check.
            val proc: Process
            synchronized(stateLock) {
                if (stopping || process != null) return
                proc = pb.start()
                process = proc
            }
            launched = true

            // Drain output to a log file so the pipe never blocks the miner.
            // Must never throw out of the thread — a logging failure must not
            // crash the service process.
            val log = File(filesDir, "miner.log")
            val drain = Thread {
                try {
                    proc.inputStream.bufferedReader().use { reader ->
                        // Bounded: a long run used to grow miner.log for as
                        // long as it lasted. Past LOG_ROTATE_BYTES the file
                        // moves to miner.log.1 (replacing the previous one)
                        // and a fresh miner.log starts.
                        File(filesDir, "miner.log.1").delete()   // a previous run's
                        var writer = log.bufferedWriter()
                        var written = 0L
                        try {
                            reader.forEachLine { line ->
                                if (written > LOG_ROTATE_BYTES) {
                                    writer.close()
                                    log.renameTo(File(filesDir, "miner.log.1"))
                                    writer = log.bufferedWriter()
                                    written = 0L
                                }
                                writer.write(line); writer.newLine(); writer.flush()
                                written += line.length + 1
                                MinerLog.onLine(gen, line)
                            }
                        } finally {
                            writer.close()
                        }
                    }
                } catch (e: Exception) {
                    Log.w(TAG, "log drain stopped: ${e.message}")
                }
            }.apply { isDaemon = true }
            drain.start()

            // Exit watcher: if the miner dies on its own (bad config, pool
            // auth failure, native crash), surface it and stop the service —
            // otherwise the UI would sit on "connecting…" forever. The reason
            // comes from the miner's last lines, which the drain may still be
            // reading when waitFor() returns — give it a moment to reach EOF.
            Thread {
                val code = try { proc.waitFor() } catch (_: InterruptedException) { -1 }
                if (!stopping) {
                    try { drain.join(1000) } catch (_: InterruptedException) {}
                    // Re-check after the join: a Stop or a power-rule stop in
                    // that second owns the reason now.
                    val crashed = synchronized(stateLock) {
                        if (stopping) false else { exitNote = MinerLog.exitReason(code); true }
                    }
                    if (crashed) {
                        Log.e(TAG, "miner exited unexpectedly (code $code)")
                        stopSelf()
                    }
                }
            }.apply { isDaemon = true }.start()

            // Best-effort: on rooted devices, pull the miner into the top-app
            // cpuset for full cores even when backgrounded. No-op without root.
            // Delayed so the mining threads exist before we move the group.
            Thread {
                try { Thread.sleep(2500) } catch (_: InterruptedException) {}
                RootBooster.boostToTopApp()
            }.apply { isDaemon = true }.start()
        } catch (e: Exception) {
            Log.e(TAG, "failed to launch miner", e)
            // A Stop or power-rule stop that landed meanwhile owns the reason.
            synchronized(stateLock) { if (!stopping) exitNote = "failed to launch miner" }
            stopSelf()
        } finally {
            // Not launched (stopped meanwhile, or pb.start() failed): nothing
            // reads this run's config, and a stopped run's must not linger.
            if (!launched) launchConfig.delete()
        }
    }

    /**
     * Android's app sandbox blocks DNS for a raw native subprocess (getaddrinfo
     * fails with "Could not resolve host"), even though TCP works. So resolve
     * the pool hosts here on the JVM side (Android's resolver works for the
     * app) and write a runtime config where each pool keeps its URL and gets
     * every resolved address as "resolve" (the miner passes them to curl, so
     * the host name stays for SNI and a dead first address is skipped). The
     * native DNS fallback still covers hosts no JVM lookup saw (the dev fee,
     * client.reconnect targets).
     * The user's editable config.json is left untouched.
     */
    /** The config the miner runs with, or null if even a plain copy could not
     *  be written (disk full): this runs on the launch thread, outside
     *  launchMiner's try, where an exception would kill the service. */
    private fun prepareLaunchConfig(src: File, out: File): File? {
        try {
            val json = JSONObject(src.readText())
            // A legacy single-pool config (top-level url, no pools[]) keeps the
            // old rewrite to an address; the miner reads "resolve" per pool.
            if (json.has("url") && json.optJSONArray("pools") == null)
                json.put("url", resolveUrl(json.optString("url")))
            // Every pool keeps its URL (the host name: SNI for TLS, the label)
            // and gets ALL its JVM-resolved addresses as "resolve", which the
            // miner hands to curl: a dead first address no longer strands the
            // pool, and TLS pools use the device's DNS too.
            json.optJSONArray("pools")?.let { arr ->
                for (i in 0 until arr.length()) {
                    val p = arr.optJSONObject(i) ?: continue
                    val addrs = resolveAll(p.optString("url"))
                    if (addrs.isNotEmpty()) p.put("resolve", org.json.JSONArray(addrs))
                }
            }
            out.writeTextAtomic(json.toString())
        } catch (e: Exception) {
            Log.w(TAG, "prepareLaunchConfig failed, using config as-is: ${e.message}")
            try {
                src.copyTo(out, overwrite = true)
            } catch (e2: Exception) {
                Log.e(TAG, "cannot write ${out.name}: ${e2.message}")
                return null
            }
        }
        return out
    }

    /**
     * Decide RandomX fast vs light mode from device RAM. Fast mode's 2.1 GiB
     * dataset plus the OS and other apps makes it unsafe below ~3 GiB total;
     * we also fall to light if the system is already low on memory (Android
     * would likely kill us mid-dataset otherwise). The native miner also
     * auto-falls-back if the dataset allocation itself fails — this just
     * avoids the wasted 14 s build and the OOM-kill risk. Overridable later
     * via a config key; auto for now.
     */
    private fun shouldUseLightRandomx(): Boolean {
        val am = getSystemService(Context.ACTIVITY_SERVICE) as android.app.ActivityManager
        val mi = android.app.ActivityManager.MemoryInfo()
        am.getMemoryInfo(mi)
        val totalGiB = mi.totalMem / (1024.0 * 1024.0 * 1024.0)
        if (totalGiB < 3.0) return true
        if (mi.lowMemory) return true
        // Need the dataset (2.1 GiB) to fit with headroom in what's free now.
        val availGiB = mi.availMem / (1024.0 * 1024.0 * 1024.0)
        return availGiB < 2.6
    }

    /** Every address the device resolves [url]'s host to, IPv4 first (pools
     *  and sandboxes with flaky IPv6); empty for an IP literal, an unparsable
     *  URL or a failed lookup (the miner then resolves, with its fallback). */
    private fun resolveAll(url: String): List<String> {
        val u = PoolUrl.parse(url) ?: return emptyList()
        if (u.isIpv4Literal || u.isIpv6Literal) return emptyList()
        return try {
            val addrs = InetAddress.getAllByName(u.host)
            val v4 = addrs.filterIsInstance<java.net.Inet4Address>().map { it.hostAddress }
            val v6 = addrs.filterIsInstance<java.net.Inet6Address>().map { it.hostAddress.substringBefore('%') }
            (v4 + v6).distinct().take(8).also { Log.i(TAG, "resolved ${u.host} -> $it") }
        } catch (e: Exception) {
            Log.w(TAG, "DNS resolve failed for ${u.host}: ${e.message}")
            emptyList()
        }
    }

    /** Rewrite one stratum URL's host to a resolved IP; on any failure the
     *  original URL is returned unchanged. (Legacy top-level url only.) */
    private fun resolveUrl(url: String): String {
        // A bracketed IPv6 literal is already an address: leave it (the regex
        // below could otherwise read "user:p@[::1]" as host "user").
        if (Regex("^[a-z0-9+]+://([^@/]*@)?\\[", RegexOption.IGNORE_CASE).containsMatchIn(url)) return url
        // e.g. stratum+tcp://[user:pass@]host:port -> scheme / userinfo / host / rest
        val m = Regex("^([a-z0-9]+(?:\\+[a-z0-9]+)?://)([^@/]*@)?([^:/@\\[]+)(.*)$", RegexOption.IGNORE_CASE)
            .find(url) ?: return url
        val (scheme, userinfo, host, rest) = m.destructured
        if (host.matches(Regex("^[0-9.]+$"))) return url  // already an IPv4 literal
        // TLS: an IP literal would drop SNI, which pools behind SNI routing
        // need; the native miner's own DNS fallback covers the sandbox case.
        if (scheme.lowercase().let { "ssl" in it || "tls" in it || it.startsWith("stratum+tcps") }) return url
        return try {
            // Prefer IPv4: it needs no URL bracketing and avoids pools
            // / sandboxes with flaky IPv6 routing. Fall back to a
            // bracketed IPv6 literal ([addr]) so the host:port colon
            // stays unambiguous to the miner's URL parser.
            val addrs = InetAddress.getAllByName(host)
            val v4 = addrs.firstOrNull { it is java.net.Inet4Address }
            val ip = when {
                v4 != null -> v4.hostAddress
                else -> "[${addrs.first().hostAddress}]"
            }
            Log.i(TAG, "resolved $host -> $ip")
            "$scheme$userinfo$ip$rest"
        } catch (e: Exception) {
            Log.w(TAG, "DNS resolve failed for $host: ${e.message}")
            url
        }
    }

    override fun onDestroy() {
        val proc: Process?
        synchronized(stateLock) {
            stopping = true  // before destroy(), so the exit watcher stays quiet
            handler.removeCallbacksAndMessages(null)
            powerReceiver?.let { unregisterReceiver(it) }
            powerReceiver = null
            if (current === this) current = null
            proc = process
            proc?.destroy()
            process = null
            wakeLock?.let { if (it.isHeld) it.release() }
            wakeLock = null
            wifiLock?.let { if (it.isHeld) it.release() }
            wifiLock = null
        }
        // Bounded wait for the subprocess to actually die. destroy() is NOT
        // guaranteed to be SIGKILL on modern Android (ojluni sends SIGTERM;
        // the docs call forced termination implementation-dependent), and a
        // native shutdown can exceed a second (stratum thread mid-DNS or
        // mid-connect). A survivor would squat the API port and make an
        // immediate restart fail loudly — so after the graceful window,
        // force-kill and wait again. Off the main thread: this sleep-polled
        // the UI for up to ~2 s; the next launch joins the reaper instead.
        if (proc != null) {
            val wl = (applicationContext.getSystemService(Context.POWER_SERVICE) as PowerManager)
                .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "primo:stop")
            wl.acquire(REAPER_JOIN_MS + 2_000L)   // the reaper must not stall in a suspend
            reaper = Thread {
                try {
                    if (!waitForExit(proc)) {
                        Log.w(TAG, "miner did not exit after destroy(); force killing")
                        forceKill(proc)
                        waitForExit(proc)
                    }
                } finally {
                    if (wl.isHeld) wl.release()
                }
            }.apply { isDaemon = true; start() }
        }
        // Here, not in the reaper: the next instance's onStartCommand (later
        // on this thread) sets it again, and a late reaper must not clear it.
        running = false
        super.onDestroy()
    }

    /** Poll for subprocess exit for up to ~1 s. True = it exited. */
    private fun waitForExit(proc: Process): Boolean {
        for (i in 0 until 20) {
            try { proc.exitValue(); return true } catch (_: IllegalThreadStateException) {}
            try { Thread.sleep(50) } catch (_: InterruptedException) { return false }
        }
        return try { proc.exitValue(); true } catch (_: IllegalThreadStateException) { false }
    }

    private fun forceKill(proc: Process) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            proc.destroyForcibly()
            return
        }
        // API 24/25: no destroyForcibly(). The subprocess is our own UID, so
        // SIGKILL it directly via its pid (core-library reflection is not
        // restricted on these API levels).
        try {
            val pidField = proc.javaClass.getDeclaredField("pid")
            pidField.isAccessible = true
            android.os.Process.sendSignal(pidField.getInt(proc), 9)
        } catch (e: Exception) {
            Log.w(TAG, "force kill failed: ${e.message}")
        }
    }

    private fun acquireWakeLock() {
        synchronized(stateLock) {
            // Repeated onStartCommand deliveries must not stack wakelocks —
            // overwriting a held lock's reference would leak it until reboot.
            if (wakeLock?.isHeld == true) return
            val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
            wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "primo:miner").apply {
                acquire()
            }
            acquireWifiLockLocked()
        }
    }

    /** HIGH_PERF keeps WiFi out of power save with the screen off (LOW_LATENCY,
     *  API 29+, applies only to a foreground app with the screen on, so it
     *  would not help here). Deprecated at API 34 but still honoured. Needs only
     *  WAKE_LOCK. No WiFi service (or a refusal) just means no lock: mining
     *  goes on over whatever network there is. Caller holds stateLock. */
    @Suppress("DEPRECATION")
    private fun acquireWifiLockLocked() {
        if (wifiLock?.isHeld == true) return
        try {
            val wm = applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager ?: return
            wifiLock = wm.createWifiLock(WifiManager.WIFI_MODE_FULL_HIGH_PERF, "primo:miner").apply {
                setReferenceCounted(false)
                acquire()
            }
        } catch (e: Exception) {
            Log.w(TAG, "WiFi lock unavailable: ${e.message}")
            wifiLock = null
        }
    }

    private fun buildNotification(text: String, ongoing: Boolean = true): Notification {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "Mining", NotificationManager.IMPORTANCE_LOW)
            )
            return Notification.Builder(this, CHANNEL_ID)
                .setContentTitle(getString(R.string.app_name))
                .setContentText(text)
                .setSmallIcon(android.R.drawable.stat_sys_download)
                .setOngoing(ongoing)
                .setOnlyAlertOnce(true)
                .build()
        }
        @Suppress("DEPRECATION")
        return Notification.Builder(this)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(text)
            .setSmallIcon(android.R.drawable.stat_sys_download)
            .setOngoing(ongoing)
            .setOnlyAlertOnce(true)
            .build()
    }
}
