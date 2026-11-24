package com.netwarden.netwarden_mobile

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

class MainActivity : FlutterActivity() {
    private val VPN_REQUEST = 41
    private var pendingStart: MethodChannel.Result? = null
    private var sharedText: String? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        Watchlist.init(this)
        createChannels(this)
        readShare(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        readShare(intent)
    }

    /** Links shared to NetWarden ("Share > Check with NetWarden") or selected text ("Check link"). */
    private fun readShare(i: Intent?) {
        val t = when (i?.action) {
            Intent.ACTION_SEND -> i.getStringExtra(Intent.EXTRA_TEXT)
            Intent.ACTION_PROCESS_TEXT -> i.getCharSequenceExtra(Intent.EXTRA_PROCESS_TEXT)?.toString()
            Intent.ACTION_VIEW -> i.dataString
            else -> null
        }
        if (!t.isNullOrBlank()) sharedText = t
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "netwarden").setMethodCallHandler { call, result ->
            fun v() = call.argument<String>("value") ?: ""
            fun bg(work: () -> Any?) = Thread {
                val r = try { Result.success(work()) } catch (e: Exception) { Result.failure(e) }
                runOnUiThread {
                    r.fold({ result.success(it) }, { result.error("failed", it.message ?: "Failed", null) })
                }
            }.start()
            when (call.method) {
                "status" -> {
                    val s = Watchlist.status().toMutableMap()
                    s["running"] = DnsVpnService.running.get()
                    s["usageAccess"] = TransferWatch.hasAccess(this)
                    s["notifications"] = Build.VERSION.SDK_INT < 33 ||
                        checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
                    result.success(s)
                }
                "start" -> {
                    askNotifications()
                    val consent = VpnService.prepare(this)
                    if (consent != null) {
                        pendingStart = result
                        startActivityForResult(consent, VPN_REQUEST)
                    } else {
                        startVpn(); result.success(true)
                    }
                }
                "stop" -> {
                    startService(Intent(this, DnsVpnService::class.java).setAction(DnsVpnService.ACTION_STOP))
                    result.success(true)
                }
                "setMode" -> { Watchlist.setMode(call.argument<String>("category")!!, call.argument<Int>("mode")!!); result.success(true) }
                "update" -> bg { if (!Watchlist.loaded) Watchlist.reload(); Watchlist.update() }
                "load" -> bg { if (!Watchlist.loaded) Watchlist.reload(); true }
                "check" -> bg { if (!Watchlist.loaded) Watchlist.reload(); Watchlist.jsonToMap(Watchlist.check(v())) }
                "block" -> bg { Watchlist.block(v()) }
                "unblock" -> bg { Watchlist.unblock(v()); true }
                "trust" -> bg { Watchlist.trust(v()) }
                "untrust" -> bg { Watchlist.untrust(v()); true }
                "addCustom" -> bg { Watchlist.addCustom(v()) }
                "removeCustom" -> bg { Watchlist.removeCustom(v()); true }
                "clearHits" -> { Watchlist.clearHits(); result.success(true) }
                "checked" -> result.success(Watchlist.checkedList())
                "apps" -> bg { installedApps() }
                "setAppBlocked" -> {
                    Watchlist.setAppBlocked(call.argument<String>("pkg")!!, call.argument<Boolean>("blocked") ?: true)
                    result.success(true)
                }
                "blockIp" -> bg { Watchlist.blockIp(v()).also { reloadTunnel() } }
                "unblockIp" -> bg { Watchlist.unblockIp(v()); reloadTunnel(); true }
                "decide" -> {
                    val ok = Watchlist.answer(call.argument<String>("id") ?: "", call.argument<String>("action") ?: "leave",
                        call.argument<Boolean>("remember") ?: false)
                    if (ok) result.success(true) else result.error("failed", "That site was already answered", null)
                }
                "setOption" -> {
                    val key = call.argument<String>("key")!!
                    val value: Any = call.argument<Any>("value")!!
                    Watchlist.setOption(key, value); result.success(true)
                }
                "openUsageAccess" -> {
                    try { startActivity(Intent(android.provider.Settings.ACTION_USAGE_ACCESS_SETTINGS)) } catch (_: Exception) { }
                    result.success(true)
                }
                "takeShared" -> { result.success(sharedText); sharedText = null }
                else -> result.notImplemented()
            }
        }
    }

    private fun reloadTunnel() {
        if (DnsVpnService.running.get())
            startService(Intent(this, DnsVpnService::class.java).setAction(DnsVpnService.ACTION_RELOAD))
    }

    private val iconCache = HashMap<String, ByteArray>()

    /** Apps that may use the internet, with their icons, for the Apps tab. */
    private fun installedApps(): List<Map<String, Any?>> {
        val pm = packageManager
        val blocked = Watchlist.blockedApps().toSet()
        val size = (40 * resources.displayMetrics.density).toInt()
        return pm.getInstalledApplications(0)
            .filter { it.packageName != packageName &&
                pm.checkPermission(Manifest.permission.INTERNET, it.packageName) == PackageManager.PERMISSION_GRANTED }
            .map { ai ->
                val icon = iconCache.getOrPut(ai.packageName) {
                    try {
                        val d = pm.getApplicationIcon(ai)
                        val bmp = android.graphics.Bitmap.createBitmap(size, size, android.graphics.Bitmap.Config.ARGB_8888)
                        val c = android.graphics.Canvas(bmp)
                        d.setBounds(0, 0, size, size); d.draw(c)
                        java.io.ByteArrayOutputStream().also { bmp.compress(android.graphics.Bitmap.CompressFormat.PNG, 100, it) }.toByteArray()
                    } catch (e: Exception) { ByteArray(0) }
                }
                mapOf("pkg" to ai.packageName, "label" to pm.getApplicationLabel(ai).toString(),
                    "system" to ((ai.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0 &&
                        (ai.flags and android.content.pm.ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0),
                    "blocked" to (ai.packageName in blocked), "icon" to icon)
            }
            .sortedWith(compareBy({ it["system"] as Boolean }, { (it["label"] as String).lowercase() }))
    }

    private fun askNotifications() {
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 42)
        }
    }

    private fun startVpn() {
        val i = Intent(this, DnsVpnService::class.java).setAction(DnsVpnService.ACTION_START)
        if (Build.VERSION.SDK_INT >= 26) startForegroundService(i) else startService(i)
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == VPN_REQUEST) {
            val ok = resultCode == RESULT_OK
            if (ok) startVpn()
            pendingStart?.success(ok)
            pendingStart = null
        }
    }
}
