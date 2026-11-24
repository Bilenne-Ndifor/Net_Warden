package com.netwarden.netwarden_mobile

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.util.concurrent.ConcurrentHashMap

/**
 * The phone's watchlist: public lists of malware, scam (phishing) and ad sites, plus the user's own
 * watchlist, trusted sites and blocked sites. Same lists and false-alarm rules as NetWarden on the PC.
 *
 * Modes per category: 0 = off, 1 = warn (notification), 2 = block (the site doesn't resolve).
 */
object Watchlist {
    data class Feed(val id: String, val cat: String, val kind: String, val name: String, val url: String)

    val CATEGORIES = linkedMapOf(
        "malware" to "Malware",
        "scam" to "Scam / phishing",
        "ads" to "Ads & trackers",
        "custom" to "My watchlist",
    )

    val FEEDS = listOf(
        Feed("urlhaus", "malware", "domains", "URLhaus malware sites (abuse.ch, via malware-filter)",
            "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains.txt"),
        Feed("phishing_army", "scam", "domains", "Phishing Army scam sites",
            "https://phishing.army/download/phishing_army_blocklist.txt"),
        Feed("phishing_filter", "scam", "domains", "Phishing filter (PhishTank, OpenPhish, PhishStats)",
            "https://malware-filter.gitlab.io/malware-filter/phishing-filter-domains.txt"),
        Feed("openphish", "scam", "urls", "OpenPhish phishing links", "https://openphish.com/feed.txt"),
        Feed("stevenblack", "ads", "hosts", "StevenBlack ads & trackers",
            "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"),
    )

    private val PLATFORMS = setOf(
        "google.com", "googleapis.com", "googleusercontent.com", "gstatic.com", "youtube.com", "goo.gl",
        "microsoft.com", "live.com", "office.com", "office365.com", "sharepoint.com", "onedrive.com", "1drv.ms",
        "windows.net", "azureedge.net", "msn.com", "bing.com", "github.com", "githubusercontent.com", "github.io",
        "gitlab.com", "bitbucket.org", "dropbox.com", "dropboxusercontent.com", "discord.com", "discordapp.com",
        "discordapp.net", "discord.gg", "amazonaws.com", "amazon.com", "cloudfront.net", "apple.com", "icloud.com",
        "facebook.com", "fbcdn.net", "instagram.com", "whatsapp.net", "whatsapp.com", "telegram.org", "t.me",
        "mediafire.com", "mega.nz", "wetransfer.com", "cloudflare.com", "akamaihd.net", "akamaized.net",
        "twitter.com", "x.com", "linkedin.com", "yahoo.com", "adobe.com", "zoom.us", "slack.com",
        "steamcommunity.com", "steampowered.com", "android.com", "googlevideo.com", "gvt1.com", "gvt2.com",
    )
    private val SHARED_SUFFIXES = setOf(
        "pages.dev", "workers.dev", "r2.dev", "web.app", "firebaseapp.com", "netlify.app", "vercel.app",
        "herokuapp.com", "blogspot.com", "wordpress.com", "weebly.com", "wixsite.com", "000webhostapp.com",
        "glitch.me", "repl.co", "ngrok.io", "ngrok-free.app", "duckdns.org", "azurewebsites.net", "appspot.com",
        "co.uk", "com.au", "co.jp", "com.br", "co.za", "co.in",
    )
    private val DOMAIN_RE = Regex("^(?=.{4,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}$")
    private val HOSTS_SKIP = setOf("localhost", "localhost.localdomain", "local", "broadcasthost",
        "ip6-localhost", "ip6-loopback", "0.0.0.0", "127.0.0.1")

    @Volatile private var domains: Map<String, String> = emptyMap()   // domain -> feed id / "custom"
    @Volatile private var urls: Set<String> = emptySet()
    @Volatile var loaded = false
        private set
    @Volatile var updating = false
        private set

    private lateinit var dir: File
    private var state = JSONObject()
    val hits = ArrayDeque<JSONObject>()
    private val warned = ConcurrentHashMap<String, Long>()
    @Volatile var checked = 0L
    @Volatile var warnedCount = 0L
    @Volatile var blockedCount = 0L

    // ------------------------------------------------------------------ setup / state
    @Synchronized
    fun init(ctx: Context) {
        if (::dir.isInitialized) return
        dir = File(ctx.filesDir, "watchlist").apply { mkdirs() }
        val f = File(dir, "state.json")
        state = try { JSONObject(f.readText()) } catch (e: Exception) { JSONObject() }
        if (!state.has("modes")) state.put("modes", JSONObject().put("malware", 1).put("scam", 1).put("ads", 0).put("custom", 1))
        for (k in listOf("custom", "trusted", "blocked", "blockedApps", "blockedIps")) if (!state.has(k)) state.put(k, JSONArray())
        if (!state.has("feeds")) state.put("feeds", JSONObject())
        try {
            val h = JSONArray(File(dir, "hits.json").readText())
            for (i in 0 until h.length()) hits.addLast(h.getJSONObject(i))
        } catch (_: Exception) { }
    }

    @Synchronized
    private fun save() {
        val tmp = File(dir, "state.tmp")
        tmp.writeText(state.toString())
        tmp.renameTo(File(dir, "state.json"))
    }

    private fun saveHits() {
        val arr = JSONArray()
        synchronized(hits) { hits.take(200).forEach { arr.put(it) } }
        File(dir, "hits.json").writeText(arr.toString())
    }

    fun mode(cat: String): Int = state.getJSONObject("modes").optInt(cat, 1)

    @Synchronized
    fun setMode(cat: String, m: Int) {
        val before = mode(cat)
        state.getJSONObject("modes").put(cat, m)
        save()
        if ((before == 0) != (m == 0)) Thread { reload() }.start()   // categories that are off aren't loaded
    }

    private fun list(key: String): List<String> {
        val a = state.getJSONArray(key)
        return (0 until a.length()).map { a.getString(it) }
    }

    @Synchronized
    private fun addTo(key: String, v: String) {
        if (v !in list(key)) { state.getJSONArray(key).put(v); save() }
    }

    @Synchronized
    private fun removeFrom(key: String, v: String) {
        val keep = list(key).filter { it != v }
        state.put(key, JSONArray(keep)); save()
    }

    // ------------------------------------------------------------------ normalising
    fun normHost(h: String?): String? {
        var s = (h ?: "").trim().lowercase().trimEnd('.')
        if (s.startsWith("*.")) s = s.substring(2)
        return if (DOMAIN_RE.matches(s)) s else null
    }

    private fun hostOf(text: String): String? {
        var t = text.trim()
        if (t.isEmpty()) return null
        if (!t.contains("://")) t = "http://$t"
        return try { URI(t).host?.lowercase()?.trimEnd('.') } catch (e: Exception) { null }
    }

    private fun normUrl(text: String): String? {
        var t = text.trim()
        if (t.isEmpty()) return null
        if (!t.contains("://")) t = "http://$t"
        return try {
            val u = URI(t)
            val host = u.host?.lowercase()?.trimEnd('.') ?: return null
            host + (u.rawPath ?: "").trimEnd('/') + (if (u.rawQuery != null) "?" + u.rawQuery else "")
        } catch (e: Exception) { null }
    }

    private fun parents(host: String): Sequence<String> = sequence {
        val p = host.split(".")
        for (i in 1 until p.size - 1) yield(p.subList(i, p.size).joinToString("."))
    }

    private fun underPlatform(h: String) = h in PLATFORMS || parents(h).any { it in PLATFORMS }

    private fun trusted(h: String): Boolean {
        val t = list("trusted")
        return h in t || parents(h).any { it in t }
    }

    // ------------------------------------------------------------------ lists
    fun update(): Int {
        if (updating) return -1
        updating = true
        try {
            val meta = state.getJSONObject("feeds")
            for (f in FEEDS) {
                val st = meta.optJSONObject(f.id) ?: JSONObject().also { meta.put(f.id, it) }
                try {
                    val c = URL(f.url).openConnection() as HttpURLConnection
                    c.connectTimeout = 20000; c.readTimeout = 60000
                    c.setRequestProperty("User-Agent", "NetWarden-mobile")
                    c.inputStream.use { inp -> File(dir, "${f.id}.txt").outputStream().use { inp.copyTo(it) } }
                    st.put("updated", System.currentTimeMillis()); st.remove("error")
                } catch (e: Exception) {
                    st.put("error", (e.message ?: e.javaClass.simpleName).take(150))
                }
            }
            save()
        } finally { updating = false }
        reload()
        return domains.size
    }

    fun needsUpdate(): Boolean {
        val meta = state.getJSONObject("feeds")
        val oldest = FEEDS.minOf { meta.optJSONObject(it.id)?.optLong("updated", 0L) ?: 0L }
        return System.currentTimeMillis() - oldest > 24 * 3600 * 1000L
    }

    fun reload() {
        val d = HashMap<String, String>(300_000)
        val u = HashSet<String>()
        val meta = state.getJSONObject("feeds")
        for (f in FEEDS.sortedBy { mapOf("ads" to 0, "scam" to 1, "malware" to 2)[it.cat] }) {
            val file = File(dir, "${f.id}.txt")
            if (!file.exists()) continue
            var n = 0
            val skip = mode(f.cat) == 0
            file.bufferedReader().useLines { lines ->
                for (raw in lines) {
                    val line = raw.substringBefore('#').trim()
                    if (line.isEmpty() || line.startsWith("!")) continue
                    when (f.kind) {
                        "hosts" -> {
                            val parts = line.split(Regex("\\s+"))
                            for (h in if (parts.size > 1) parts.drop(1) else parts) {
                                if (h.lowercase() in HOSTS_SKIP) continue
                                val x = normHost(h) ?: continue
                                n++; if (!skip) d[x] = f.id
                            }
                        }
                        "domains" -> {
                            val x = normHost(line.split(Regex("\\s+"))[0]) ?: continue
                            n++; if (!skip) d[x] = f.id
                        }
                        "urls" -> {
                            val url = normUrl(line.split(Regex("\\s+"))[0]) ?: continue
                            n++
                            if (!skip) {
                                u.add(url)
                                val h = normHost(url.substringBefore('/').substringBefore('?').substringBefore(':'))
                                if (h != null && !underPlatform(h)) d[h] = f.id
                            }
                        }
                    }
                }
            }
            (meta.optJSONObject(f.id) ?: JSONObject().also { meta.put(f.id, it) }).put("count", n)
        }
        for (c in list("custom")) {
            val h = normHost(c)
            if (h != null) d[h] = "custom" else normUrl(c)?.let { u.add(it); normHost(it.substringBefore('/'))?.let { x -> d[x] = "custom" } }
        }
        domains = d; urls = u; loaded = true
        warned.clear()
    }

    // ------------------------------------------------------------------ matching
    data class Match(val entry: String, val feed: String, val cat: String)

    private fun catOf(feed: String) = if (feed == "custom") "custom" else FEEDS.firstOrNull { it.id == feed }?.cat ?: "malware"
    private fun feedName(feed: String) = if (feed == "custom") "your watchlist" else FEEDS.firstOrNull { it.id == feed }?.name ?: feed

    fun matchHost(host0: String): Match? {
        val host = normHost(host0) ?: return null
        if (trusted(host)) return null
        val d = domains
        d[host]?.let { f -> if (f == "custom" || !underPlatform(host)) return Match(host, f, catOf(f)) }
        for (p in parents(host)) {
            if (p in PLATFORMS || p in SHARED_SUFFIXES) break
            d[p]?.let { f -> return Match(p, f, catOf(f)) }
        }
        return null
    }

    // ------------------------------------------------------------------ stop and ask
    data class Verdict(val code: Int, val entry: String? = null)   // 0 allow, 1 allow+warn, 2 block, 3 hold

    private val sessionAllow = ConcurrentHashMap<String, Long>()
    private val sessionDeny = ConcurrentHashMap<String, Long>()
    val holds = ConcurrentHashMap<String, JSONObject>()           // entry -> pending hit
    var onHold: ((JSONObject) -> Unit)? = null
    var onDecided: ((String, Boolean) -> Unit)? = null             // entry, allowed

    fun option(key: String, def: Boolean) = state.optBoolean(key, def)
    fun optionInt(key: String, def: Int) = state.optInt(key, def)

    @Synchronized
    fun setOption(key: String, value: Any) { state.put(key, value); save() }

    // ------------------------------------------------------------------ checked sites + blocked apps / IPs
    private val checkedLog = object : LinkedHashMap<String, JSONObject>(600, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, JSONObject>?) = size > 1500
    }

    private fun logChecked(host: String, app: String?, pkg: String?, result: String, resultName: String, entry: String?) {
        val key = "${pkg ?: app ?: "?"}|$host"
        synchronized(checkedLog) {
            val r = checkedLog[key] ?: JSONObject().put("first", System.currentTimeMillis()).put("count", 0)
            r.put("t", System.currentTimeMillis()).put("site", host).put("app", app ?: JSONObject.NULL)
                .put("pkg", pkg ?: JSONObject.NULL).put("result", result).put("result_name", resultName)
                .put("entry", entry ?: host).put("count", r.optInt("count") + 1)
            checkedLog[key] = r
        }
    }

    fun checkedList(): List<Map<String, Any?>> =
        synchronized(checkedLog) { checkedLog.values.toList() }.sortedByDescending { it.optLong("t") }.take(600).map { jsonToMap(it) }

    fun blockedApps(): List<String> = list("blockedApps")
    fun setAppBlocked(pkg: String, blocked: Boolean) = if (blocked) addTo("blockedApps", pkg) else removeFrom("blockedApps", pkg)

    fun blockedIps(): List<String> = list("blockedIps")

    /** Validates "1.2.3.4", "1.2.3.0/24", "2001:db8::1" or "2001:db8::/32" -> (address, prefix). */
    fun parseIp(v: String): Pair<java.net.InetAddress, Int>? {
        val s = v.trim().lowercase()
        val parts = s.split("/")
        if (parts.size > 2) return null
        val addr = parts[0]
        // literals only (so getByName never does a name lookup): dotted IPv4, or IPv6 with ':' and hex digits
        val v4 = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$").matches(addr) && addr.split(".").all { it.toInt() <= 255 }
        val v6 = addr.contains(':') && addr.all { it.isDigit() || it in 'a'..'f' || it == ':' || it == '.' }
        if (!v4 && !v6) return null
        return try {
            val a = java.net.InetAddress.getByName(addr)
            val max = if (a is java.net.Inet4Address) 32 else 128
            val p = if (parts.size > 1) parts[1].toInt() else max
            if (p < 8 || p > max) null else a to p
        } catch (e: Exception) { null }
    }

    fun blockIp(v: String): String {
        val (a, p) = parseIp(v) ?: throw IllegalArgumentException("Enter an IP address like 203.0.113.7, or a range like 203.0.113.0/24")
        val norm = a.hostAddress + (if (p != (if (a is java.net.Inet4Address) 32 else 128)) "/$p" else "")
        addTo("blockedIps", norm); return norm
    }
    fun unblockIp(v: String) = removeFrom("blockedIps", v)

    /** Decision for a DNS lookup. */
    fun decide(host: String, appName: String?, pkg: String? = null): Verdict {
        checked++
        val h = normHost(host) ?: return Verdict(0)
        if (pkg != null && pkg in blockedApps()) {
            blockedCount++
            logChecked(h, appName, pkg, "app_blocked", "App blocked", h)
            return Verdict(2, h)
        }
        if (list("blocked").any { h == it || h.endsWith(".$it") }) {
            record("dns", h, Match(h, "custom", "custom"), appName, true); blockedCount++
            logChecked(h, appName, pkg, "blocked", "Blocked by you", h)
            return Verdict(2, h)
        }
        val m = matchHost(h)
        if (m == null) {
            logChecked(h, appName, pkg, "clean", "Not listed", null)
            return Verdict(0)
        }
        logChecked(h, appName, pkg, m.cat, CATEGORIES[m.cat] ?: m.cat, m.entry)
        val now = System.currentTimeMillis()
        if ((sessionAllow[m.entry] ?: 0L) > now) return Verdict(0, m.entry)
        if ((sessionDeny[m.entry] ?: 0L) > now) return Verdict(2, m.entry)
        val mode = mode(m.cat)
        if (mode == 0) return Verdict(0)
        if (mode == 2) {
            blockedCount++
            record("dns", h, m, appName, true)
            return Verdict(2, m.entry)
        }
        if (m.cat != "ads" && option("askFirst", true)) {
            synchronized(holds) {
                if (!holds.containsKey(m.entry)) {
                    val hit = record("dns", h, m, appName, false, pending = true)
                    if (hit != null) holds[m.entry] = hit
                }
            }
            return Verdict(3, m.entry)
        }
        record("dns", h, m, appName, false)
        return Verdict(1, m.entry)
    }

    /** The user's answer to a held site: continue (open it) or leave. */
    fun answer(id: String, action: String, remember: Boolean): Boolean {
        val entry = holds.entries.firstOrNull { it.value.optString("id") == id }?.key ?: return false
        val hit = holds.remove(entry) ?: return false
        val until = System.currentTimeMillis() + 12 * 3600 * 1000L
        val allow = action == "continue"
        if (allow) {
            sessionAllow[entry] = until; sessionDeny.remove(entry)
            if (remember) try { trust(entry) } catch (_: Exception) { }
        } else {
            sessionDeny[entry] = until; sessionAllow.remove(entry)
            if (remember) try { block(entry) } catch (_: Exception) { }
            if (remember) hit.put("blocked", true)
        }
        hit.put("pending", false).put("decision", action)
        try { saveHits() } catch (_: Exception) { }
        onDecided?.invoke(entry, allow)
        return true
    }

    fun pendingList(): List<Map<String, Any?>> = holds.values.map { jsonToMap(it) }

    fun allowedNow(entry: String) = (sessionAllow[entry] ?: 0L) > System.currentTimeMillis()

    /** Unusual activity found by TransferWatch (large uploads / downloads). */
    fun recordActivity(title: String, detail: String, app: String?, background: Boolean) {
        val now = System.currentTimeMillis()
        val key = "activity:$title"
        if (now - (warned[key] ?: 0L) < 30 * 60 * 1000L) return
        warned[key] = now
        val hit = JSONObject().put("t", now).put("kind", "activity").put("what", title).put("entry", key)
            .put("category", "activity").put("category_name", if (background) "Background transfer" else "Large transfer")
            .put("source", detail).put("blocked", false).put("app", app ?: JSONObject.NULL).put("id", "a$now")
            .put("remote", background)
        synchronized(hits) { hits.addFirst(hit); while (hits.size > 300) hits.removeLast() }
        try { saveHits() } catch (_: Exception) { }
        onWarn?.invoke(hit)
    }

    /** Check a link / site typed or shared by the user. */
    fun check(text: String): JSONObject {
        val out = JSONObject().put("query", text).put("listed", false)
        val host = hostOf(text) ?: return out
        out.put("host", host)
        if (trusted(host)) return out.put("trusted", true)
        val url = normUrl(text)
        var m: Match? = null
        if (url != null && url in urls) m = Match(url, "openphish", "scam")
        if (m == null) m = matchHost(host)
        if (m == null && list("blocked").any { host == it || host.endsWith(".$it") }) m = Match(host, "custom", "custom")
        if (m != null) {
            out.put("listed", true).put("entry", m.entry).put("category", m.cat)
                .put("category_name", CATEGORIES[m.cat]).put("source", feedName(m.feed))
        }
        return out
    }

    /** Returns the hit if it should raise a notification now (not shown again for 10 minutes). */
    var onWarn: ((JSONObject) -> Unit)? = null

    private fun record(kind: String, what: String, m: Match, app: String?, blocked: Boolean, pending: Boolean = false): JSONObject? {
        val now = System.currentTimeMillis()
        if (!pending && now - (warned[m.entry] ?: 0L) < 10 * 60 * 1000L) return null
        warned[m.entry] = now
        if (!blocked) warnedCount++
        val hit = JSONObject().put("t", now).put("kind", kind).put("what", what).put("entry", m.entry)
            .put("category", m.cat).put("category_name", CATEGORIES[m.cat]).put("source", feedName(m.feed))
            .put("blocked", blocked).put("app", app ?: JSONObject.NULL).put("id", "h$now${m.entry.hashCode()}")
            .put("pending", pending)
        synchronized(hits) {
            hits.addFirst(hit)
            while (hits.size > 300) hits.removeLast()
        }
        try { saveHits() } catch (_: Exception) { }
        if (pending) onHold?.invoke(hit) else onWarn?.invoke(hit)
        return hit
    }

    // ------------------------------------------------------------------ user actions
    fun block(v: String): String {
        val h = normHost(v) ?: hostOf(v)?.let { normHost(it) } ?: throw IllegalArgumentException("Enter a site name, like example.com")
        if (underPlatform(h)) throw IllegalArgumentException("$h is part of a big platform; blocking it would break many apps")
        addTo("blocked", h); removeFrom("trusted", h); return h
    }
    fun unblock(v: String) = removeFrom("blocked", v)
    fun trust(v: String): String {
        val h = normHost(v) ?: hostOf(v)?.let { normHost(it) } ?: throw IllegalArgumentException("Enter a site name, like example.com")
        addTo("trusted", h); removeFrom("blocked", h); warned.remove(h); return h
    }
    fun untrust(v: String) = removeFrom("trusted", v)
    fun addCustom(v: String): String {
        val t = v.trim().lowercase()
        val ok = normHost(t) ?: (if (t.startsWith("http")) normUrl(t)?.let { t } else null)
            ?: throw IllegalArgumentException("Enter a site (example.com) or a link (https://...)")
        addTo("custom", ok); Thread { reload() }.start(); return ok
    }
    fun removeCustom(v: String) { removeFrom("custom", v); Thread { reload() }.start() }
    fun clearHits() { synchronized(hits) { hits.clear() }; try { saveHits() } catch (_: Exception) { } }

    // ------------------------------------------------------------------ status for the UI
    fun status(): Map<String, Any?> {
        val meta = state.getJSONObject("feeds")
        val feeds = FEEDS.map { f ->
            val st = meta.optJSONObject(f.id) ?: JSONObject()
            mapOf("id" to f.id, "name" to f.name, "category" to f.cat, "count" to st.optInt("count", 0),
                "updated" to st.optLong("updated", 0L), "error" to (if (st.has("error")) st.getString("error") else null))
        }
        val hl = synchronized(hits) { hits.take(100).map { jsonToMap(it) } }
        return mapOf(
            "loaded" to loaded, "updating" to updating, "domains" to domains.size,
            "checked" to checked, "warned" to warnedCount, "blocked" to blockedCount,
            "modes" to CATEGORIES.keys.associateWith { mode(it) }, "categories" to CATEGORIES,
            "feeds" to feeds, "custom" to list("custom"), "trusted" to list("trusted"), "blockedSites" to list("blocked"),
            "hits" to hl, "pending" to pendingList(),
            "blockedApps" to blockedApps(), "blockedIps" to blockedIps(),
            "askFirst" to option("askFirst", true), "watchTransfers" to option("watchTransfers", true),
            "uploadMb" to optionInt("uploadMb", 50), "downloadMb" to optionInt("downloadMb", 500),
        )
    }

    fun jsonToMap(o: JSONObject): Map<String, Any?> =
        o.keys().asSequence().associateWith { k -> o.get(k).let { if (it == JSONObject.NULL) null else it } }
}
