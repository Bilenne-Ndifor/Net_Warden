package com.netwarden.netwarden_mobile

import android.app.AppOpsManager
import android.app.usage.NetworkStats
import android.app.usage.NetworkStatsManager
import android.app.usage.UsageStatsManager
import android.content.Context
import android.net.ConnectivityManager
import android.os.Build
import android.os.Process

/**
 * Flags apps that move a lot of data: uploads over the limit in 15 minutes (files leaving the phone),
 * large downloads, and especially transfers by apps that weren't on screen (started without the user).
 * Needs "Usage access" (Settings > Apps > Special access > Usage access > NetWarden).
 */
class TransferWatch(private val ctx: Context) {
    private val stop = java.util.concurrent.atomic.AtomicBoolean(false)
    private var thread: Thread? = null
    private val start = System.currentTimeMillis() - 2 * 3600 * 1000L     // fixed: totals are diffed per poll
    private val last = HashMap<Int, LongArray>()                           // uid -> [rx, tx] at last poll
    private val window = ArrayDeque<Pair<Long, Map<Int, LongArray>>>()     // recent per-poll deltas

    companion object {
        fun hasAccess(ctx: Context): Boolean {
            val ops = ctx.getSystemService(AppOpsManager::class.java)
            val mode = if (Build.VERSION.SDK_INT >= 29)
                ops.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), ctx.packageName)
            else @Suppress("DEPRECATION") ops.checkOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), ctx.packageName)
            return mode == AppOpsManager.MODE_ALLOWED
        }
    }

    fun start() {
        thread = Thread({
            while (!stop.get()) {
                try { if (Watchlist.option("watchTransfers", true) && hasAccess(ctx)) poll() } catch (_: Exception) { }
                try { Thread.sleep(5 * 60 * 1000L) } catch (_: InterruptedException) { break }
            }
        }, "nw-transfers").also { it.start() }
    }

    fun stop() { stop.set(true); thread?.interrupt() }

    @Suppress("DEPRECATION")
    private fun totals(): Map<Int, LongArray> {
        val nsm = ctx.getSystemService(NetworkStatsManager::class.java)
        val out = HashMap<Int, LongArray>()
        for (type in intArrayOf(ConnectivityManager.TYPE_WIFI, ConnectivityManager.TYPE_MOBILE)) {
            val stats = try { nsm.querySummary(type, null, start, System.currentTimeMillis() + 3600_000L) } catch (e: Exception) { continue }
            val b = NetworkStats.Bucket()
            while (stats.hasNextBucket()) {
                stats.getNextBucket(b)
                val t = out.getOrPut(b.uid) { LongArray(2) }
                t[0] += b.rxBytes; t[1] += b.txBytes
            }
            stats.close()
        }
        return out
    }

    private fun poll() {
        val now = System.currentTimeMillis()
        val cur = totals()
        if (last.isNotEmpty()) {
            val delta = HashMap<Int, LongArray>()
            for ((uid, v) in cur) {
                val p = last[uid] ?: continue
                delta[uid] = longArrayOf(maxOf(0, v[0] - p[0]), maxOf(0, v[1] - p[1]))
            }
            window.addLast(now to delta)
        }
        last.clear(); last.putAll(cur)
        while (window.isNotEmpty() && now - window.first().first > 16 * 60 * 1000L) window.removeFirst()
        if (window.isEmpty()) return
        val sum = HashMap<Int, LongArray>()
        for ((_, d) in window) for ((uid, v) in d) {
            val s = sum.getOrPut(uid) { LongArray(2) }; s[0] += v[0]; s[1] += v[1]
        }
        val upLim = Watchlist.optionInt("uploadMb", 50) * 1024L * 1024L
        val downLim = Watchlist.optionInt("downloadMb", 500) * 1024L * 1024L
        val recentlyUsed = recentApps(now - 16 * 60 * 1000L)
        val pm = ctx.packageManager
        for ((uid, v) in sum) {
            if (uid == Process.myUid() || uid < 0) continue
            val pkgs = pm.getPackagesForUid(uid)?.toList() ?: emptyList()
            val label = pkgs.firstOrNull()?.let {
                try { pm.getApplicationLabel(pm.getApplicationInfo(it, 0)).toString() } catch (e: Exception) { it }
            } ?: if (uid < 10000) "Android system" else "uid $uid"
            val background = pkgs.isNotEmpty() && pkgs.none { it in recentlyUsed }
            val mins = ((now - window.first().first) / 60000).coerceAtLeast(5)
            val where = if (background) " while it wasn't open on screen" else ""
            if (v[1] >= upLim) {
                Watchlist.recordActivity("$label uploaded ${v[1] / 1048576} MB in $mins min$where.",
                    if (background) "Something sent data without you using the app. Check it's expected (backup, sync)."
                    else "Large upload: make sure you meant to send these files.", label, background)
            }
            if (v[0] >= downLim) {
                Watchlist.recordActivity("$label downloaded ${v[0] / 1048576} MB in $mins min$where.",
                    "Large download (updates, videos or games are usually fine).", label, background)
            }
        }
    }

    private fun recentApps(since: Long): Set<String> = try {
        val usm = ctx.getSystemService(UsageStatsManager::class.java)
        usm.queryUsageStats(UsageStatsManager.INTERVAL_BEST, since, System.currentTimeMillis())
            .filter { it.lastTimeUsed >= since }.map { it.packageName }.toSet()
    } catch (e: Exception) { emptySet() }
}
