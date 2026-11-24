package com.netwarden.netwarden_mobile

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import org.json.JSONObject
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Local "VPN" that only carries DNS: the phone's DNS server is set to a private address inside the
 * tunnel, so every name lookup arrives here. Listed names are answered with "no such site" (block)
 * or forwarded to a public resolver with a warning notification. All other traffic never enters
 * the tunnel. Nothing leaves the phone except the DNS query itself.
 */
class DnsVpnService : VpnService() {
    companion object {
        const val ACTION_START = "com.netwarden.START"
        const val ACTION_STOP = "com.netwarden.STOP"
        const val ACTION_RELOAD = "com.netwarden.RELOAD"     // blocked IP list changed: rebuild the tunnel
        const val CH_STATUS = "status"
        const val CH_WARN = "warnings"
        private const val NOTIF_ID = 1
        private const val VPN_ADDR = "10.111.222.1"
        private const val VPN_DNS = "10.111.222.2"
        private val UPSTREAM = listOf("1.1.1.1", "8.8.8.8")
        val running = AtomicBoolean(false)
    }

    private var tun: ParcelFileDescriptor? = null
    private var reader: Thread? = null
    private val pool = Executors.newFixedThreadPool(8)
    private var out: FileOutputStream? = null
    private var updater: Thread? = null
    private var transfers: TransferWatch? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopVpn()
            stopSelf()
            return START_NOT_STICKY
        }
        Watchlist.init(this)
        createChannels(this)
        startInForeground()
        if (!running.get()) startVpn()
        else if (intent?.action == ACTION_RELOAD) rebuildTunnel()
        return START_STICKY
    }

    override fun onRevoke() {   // the user turned the VPN off in Android settings, or another VPN started
        stopVpn()
        stopSelf()
    }

    override fun onDestroy() {
        stopVpn()
        pool.shutdownNow()
        super.onDestroy()
    }

    /** The tunnel carries DNS (to our private DNS address) plus traffic to blocked IPs, which is dropped. */
    private fun buildTunnel(): ParcelFileDescriptor? {
        val b = Builder()
            .setSession("NetWarden")
            .addAddress(VPN_ADDR, 32)
            .addDnsServer(VPN_DNS)
            .addRoute(VPN_DNS, 32)
            .setBlocking(true)
        var v6 = false
        for (ip in Watchlist.blockedIps()) {
            val (a, p) = Watchlist.parseIp(ip) ?: continue
            try {
                if (a is java.net.Inet6Address && !v6) { b.addAddress("fd00:6e77::1", 128); v6 = true }
                b.addRoute(a, p)
            } catch (_: Exception) { }
        }
        try { b.addDisallowedApplication(packageName) } catch (_: Exception) { }   // our own list downloads
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) b.setMetered(false)
        return b.establish()
    }

    private fun rebuildTunnel() {
        val fresh = buildTunnel() ?: return
        val old = tun
        tun = fresh
        out = FileOutputStream(fresh.fileDescriptor)
        reader = Thread({ readLoop() }, "nw-dns").also { it.start() }
        try { old?.close() } catch (_: Exception) { }   // the old reader stops when its tunnel closes
    }

    private fun startVpn() {
        tun = buildTunnel() ?: return
        running.set(true)
        out = FileOutputStream(tun!!.fileDescriptor)
        Watchlist.onWarn = { hit -> notifyHit(this, hit) }
        Watchlist.onHold = { hit -> notifyHold(this, hit) }
        Watchlist.onDecided = { entry, allow ->
            release(entry, allow)
            getSystemService(NotificationManager::class.java).cancel(entry.hashCode())
        }
        reader = Thread({ readLoop() }, "nw-dns").also { it.start() }
        transfers = TransferWatch(this).also { it.start() }
        updater = Thread({
            if (!Watchlist.loaded) Watchlist.reload()
            if (Watchlist.needsUpdate()) Watchlist.update()
            updateStatus()
        }, "nw-lists").also { it.start() }
    }

    private fun stopVpn() {
        running.set(false)
        transfers?.stop()
        transfers = null
        for (e in held.keys.toList()) release(e, true)   // don't leave apps hanging
        Watchlist.onWarn = null
        Watchlist.onHold = null
        Watchlist.onDecided = null
        try { tun?.close() } catch (_: Exception) { }
        tun = null
        reader?.interrupt()
        if (Build.VERSION.SDK_INT >= 24) stopForeground(STOP_FOREGROUND_REMOVE) else @Suppress("DEPRECATION") stopForeground(true)
    }

    // ------------------------------------------------------------------ packet loop
    private fun readLoop() {
        val fd = tun ?: return
        val inp = FileInputStream(fd.fileDescriptor)
        val buf = ByteArray(32767)
        var lastStatus = 0L
        while (running.get()) {
            val n = try { inp.read(buf) } catch (e: Exception) { break }
            if (n <= 0) continue
            val pkt = buf.copyOf(n)
            pool.execute { try { handle(pkt) } catch (_: Exception) { } }
            val now = System.currentTimeMillis()
            if (now - lastStatus > 5000) { lastStatus = now; updateStatus() }
        }
    }

    private fun handle(p: ByteArray) {
        if (p.size < 28 || (p[0].toInt() shr 4) != 4) return          // IPv4 only (our DNS address is IPv4)
        val ihl = (p[0].toInt() and 0x0f) * 4
        if (p[9].toInt() != 17 || p.size < ihl + 8) return               // UDP only (TCP DNS falls back to UDP)
        val srcPort = u16(p, ihl)
        val dstPort = u16(p, ihl + 2)
        if (dstPort != 53) return
        val dns = p.copyOfRange(ihl + 8, p.size)
        val name = Dns.questionName(dns) ?: return
        val srcIp = InetAddress.getByAddress(p.copyOfRange(12, 16))
        val dstIp = InetAddress.getByAddress(p.copyOfRange(16, 20))
        val (pkg, app) = appFor(srcIp, srcPort, dstIp)
        val verdict = Watchlist.decide(name, app, pkg)
        if (verdict.code == 3 && verdict.entry != null) {
            // stop and ask: no answer until the user chooses (the app keeps waiting / retrying)
            val q = held.getOrPut(verdict.entry) { java.util.Collections.synchronizedList(mutableListOf()) }
            synchronized(q) { q.add(Held(p, ihl, srcPort, dns)); while (q.size > 12) q.removeAt(0) }
            if (!Watchlist.holds.containsKey(verdict.entry)) release(verdict.entry, Watchlist.allowedNow(verdict.entry))   // answered meanwhile
            return
        }
        // short TTLs: Android caches answers per network, so a blocked app must not reuse another app's answer
        val reply = if (verdict.code == 2) Dns.nxdomain(dns) else forward(dns)?.let { Dns.capTtl(it, 30) } ?: Dns.servfail(dns)
        write(Ip.udpReply(p, ihl, srcPort, reply))
    }

    private class Held(val pkt: ByteArray, val ihl: Int, val port: Int, val dns: ByteArray)
    private val held = java.util.concurrent.ConcurrentHashMap<String, MutableList<Held>>()

    /** The user answered: send the waiting apps their real answer (continue) or "no such site" (leave). */
    private fun release(entry: String, allow: Boolean) {
        val q = held.remove(entry) ?: return
        val items = synchronized(q) { q.toList() }
        for (h in items) pool.execute {
            val reply = if (allow) forward(h.dns) ?: Dns.servfail(h.dns) else Dns.nxdomain(h.dns)
            write(Ip.udpReply(h.pkt, h.ihl, h.port, reply))
        }
    }

    private fun forward(q: ByteArray): ByteArray? {
        for (server in UPSTREAM) {
            DatagramSocket().use { s ->
                protect(s)
                s.soTimeout = 4000
                try {
                    s.send(DatagramPacket(q, q.size, InetAddress.getByName(server), 53))
                    val rb = ByteArray(4096)
                    val rp = DatagramPacket(rb, rb.size)
                    s.receive(rp)
                    return rb.copyOf(rp.length)
                } catch (_: Exception) { }
            }
        }
        return null
    }

    @Synchronized
    private fun write(pkt: ByteArray) {
        try { out?.write(pkt) } catch (_: Exception) { }
    }

    private val labels = java.util.concurrent.ConcurrentHashMap<String, String>()

    /** (package, label) of the app that sent this DNS query (Android 10+), else (null, null). */
    private fun appFor(src: InetAddress, srcPort: Int, dst: InetAddress): Pair<String?, String?> {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return null to null
        return try {
            val cm = getSystemService(ConnectivityManager::class.java)
            val uid = cm.getConnectionOwnerUid(OsConstants.IPPROTO_UDP, InetSocketAddress(src, srcPort), InetSocketAddress(dst, 53))
            if (uid < 0) return null to null
            val pm = packageManager
            val pkg = pm.getPackagesForUid(uid)?.firstOrNull() ?: return null to (if (uid < 10000) "Android system" else null)
            pkg to labels.getOrPut(pkg) { pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString() }
        } catch (e: Exception) { null to null }
    }

    private fun u16(b: ByteArray, o: Int) = ((b[o].toInt() and 0xff) shl 8) or (b[o + 1].toInt() and 0xff)

    // ------------------------------------------------------------------ notifications
    private fun statusNotification(): Notification {
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val stop = PendingIntent.getService(this, 1, Intent(this, DnsVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE)
        val text = "Checked ${Watchlist.checked} lookups · ${Watchlist.warnedCount} warnings · ${Watchlist.blockedCount} blocked"
        return Notification.Builder(this, CH_STATUS)
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setContentTitle("NetWarden is protecting this phone")
            .setContentText(text)
            .setContentIntent(open)
            .setOngoing(true)
            .addAction(Notification.Action.Builder(null, "Turn off", stop).build())
            .build()
    }

    private fun startInForeground() {
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIF_ID, statusNotification(), ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, statusNotification())
        }
    }

    private fun updateStatus() {
        if (!running.get()) return
        try { getSystemService(NotificationManager::class.java).notify(NOTIF_ID, statusNotification()) } catch (_: Exception) { }
    }
}

/** Notification channels and the warning notification (also used by MainActivity). */
fun createChannels(ctx: Context) {
    val nm = ctx.getSystemService(NotificationManager::class.java)
    nm.createNotificationChannel(NotificationChannel(DnsVpnService.CH_STATUS, "Protection status", NotificationManager.IMPORTANCE_LOW))
    nm.createNotificationChannel(NotificationChannel(DnsVpnService.CH_WARN, "Dangerous site warnings", NotificationManager.IMPORTANCE_HIGH).apply {
        description = "A site on the malware, scam or ad watchlist was opened"
    })
}

/** A dangerous site is on hold: full-screen / heads-up alert that opens the Leave / Continue dialog. */
fun notifyHold(ctx: Context, hit: JSONObject) {
    val entry = hit.getString("entry")
    val id = hit.getString("id")
    val nid = entry.hashCode()
    val who = if (hit.isNull("app")) "An app" else hit.getString("app")
    val dialog = Intent(ctx, DecisionActivity::class.java).putExtra("id", id)
        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_NO_HISTORY)
    val full = PendingIntent.getActivity(ctx, nid, dialog, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
    fun action(label: String, act: String, req: Int): Notification.Action {
        val i = Intent(ctx, ActionReceiver::class.java).setAction(act).putExtra("id", id).putExtra("nid", nid)
        val pi = PendingIntent.getBroadcast(ctx, nid * 4 + req, i, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        return Notification.Action.Builder(null, label, pi).build()
    }
    val text = "$who is trying to open $entry, listed as ${hit.getString("category_name").lowercase()}. " +
        "Nothing loads until you choose."
    val n = Notification.Builder(ctx, DnsVpnService.CH_WARN)
        .setSmallIcon(R.drawable.ic_stat_shield)
        .setContentTitle("Stopped a dangerous site")
        .setContentText(text)
        .setStyle(Notification.BigTextStyle().bigText(text))
        .setContentIntent(full)
        .setFullScreenIntent(full, true)
        .setOngoing(true)
        .setCategory(Notification.CATEGORY_ALARM)
        .addAction(action("Leave site", ActionReceiver.LEAVE, 2))
        .addAction(action("Continue", ActionReceiver.CONTINUE, 3))
        .build()
    try { ctx.getSystemService(NotificationManager::class.java).notify(nid, n) } catch (_: SecurityException) { }
    // If NetWarden is on screen, or Android allows it, show the dialog straight away.
    try { ctx.startActivity(dialog) } catch (_: Exception) { }
}

fun notifyHit(ctx: Context, hit: JSONObject) {
    val entry = hit.getString("entry")
    val blocked = hit.optBoolean("blocked")
    val who = if (hit.isNull("app")) "An app" else hit.getString("app")
    val cat = hit.getString("category_name").lowercase()
    val id = entry.hashCode()
    fun action(label: String, act: String, req: Int): Notification.Action {
        val i = Intent(ctx, ActionReceiver::class.java).setAction(act).putExtra("entry", entry).putExtra("nid", id)
        val pi = PendingIntent.getBroadcast(ctx, id * 4 + req, i, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        return Notification.Action.Builder(null, label, pi).build()
    }
    val open = PendingIntent.getActivity(ctx, 2, Intent(ctx, MainActivity::class.java),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
    val title = if (blocked) "Blocked a dangerous site" else "Warning: dangerous site"
    val text = if (blocked) "$who tried to open $entry ($cat)."
    else "$who is opening $entry, listed as $cat by ${hit.getString("source")}. Don't enter passwords or download files."
    val b = Notification.Builder(ctx, DnsVpnService.CH_WARN)
        .setSmallIcon(R.drawable.ic_stat_shield)
        .setContentTitle(title)
        .setContentText(text)
        .setStyle(Notification.BigTextStyle().bigText(text))
        .setContentIntent(open)
        .setAutoCancel(true)
        .setCategory(Notification.CATEGORY_ALARM)
    if (hit.optString("kind") == "activity") {
        val t = hit.getString("what")
        b.setContentTitle(if (hit.optBoolean("remote")) "Data moved in the background" else "Large data transfer")
            .setContentText(t).setStyle(Notification.BigTextStyle().bigText("$t ${hit.optString("source")}"))
    } else {
        if (!blocked) b.addAction(action("Block it", ActionReceiver.BLOCK, 0))
        b.addAction(action("Trust", ActionReceiver.TRUST, 1))
    }
    try { ctx.getSystemService(NotificationManager::class.java).notify(id, b.build()) } catch (_: SecurityException) { }
}
