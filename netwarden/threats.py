"""Threat watchlist: known malware, scam (phishing) and ad sites / IP addresses.

Sources are public lists published by security projects (downloaded daily into data/threats/) plus
the user's own watchlist. NetWarden checks
- every DNS answer it sees (a name is looked up *before* an app connects, so the warning comes first),
- every remote IP address apps connect to,
- links copied to the clipboard (done by the desktop agent) and links typed into "Check a link".
A hit raises a warning (pop-up + Activity + Watchlist tab). Per category it can also be blocked
automatically: the site is added to one managed firewall rule, "Watchlist blocks".

Big platforms (Google, GitHub, Dropbox, Discord, ...) are never flagged as a whole: malware links are
often hosted there, but blocking or warning on the platform would be a false alarm.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import re
import threading
import time
import urllib.request
from collections import deque
from urllib.parse import urlsplit

log = logging.getLogger("netwarden")

CATEGORIES = {
    "malware": "Malware",
    "scam": "Scam / phishing",
    "ads": "Ads & trackers",
    "custom": "My watchlist",
}

FEEDS = [
    {"id": "urlhaus", "cat": "malware", "kind": "domains", "name": "URLhaus malware sites (abuse.ch, via malware-filter)",
     "url": "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains.txt"},
    {"id": "feodo", "cat": "malware", "kind": "ips", "name": "Feodo Tracker botnet servers (abuse.ch)",
     "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"},
    {"id": "et_compromised", "cat": "malware", "kind": "ips", "name": "Emerging Threats compromised hosts",
     "url": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"},
    {"id": "phishing_army", "cat": "scam", "kind": "domains", "name": "Phishing Army scam sites",
     "url": "https://phishing.army/download/phishing_army_blocklist.txt"},
    {"id": "phishing_filter", "cat": "scam", "kind": "domains", "name": "Phishing filter (PhishTank, OpenPhish, PhishStats)",
     "url": "https://malware-filter.gitlab.io/malware-filter/phishing-filter-domains.txt"},
    {"id": "openphish", "cat": "scam", "kind": "urls", "name": "OpenPhish phishing links",
     "url": "https://openphish.com/feed.txt"},
    {"id": "stevenblack", "cat": "ads", "kind": "hosts", "name": "StevenBlack ads & trackers",
     "url": "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"},
]
FEED_HOSTS = sorted({urlsplit(f["url"]).hostname for f in FEEDS})
UPDATE_EVERY = 24 * 3600
WARN_AGAIN_AFTER = 15 * 60
BLOCK_RULE_NAME = "Watchlist blocks"

# Platforms whose own subdomains host other people's files: never flag the platform itself.
PLATFORMS = {
    "google.com", "googleapis.com", "googleusercontent.com", "gstatic.com", "youtube.com", "goo.gl",
    "microsoft.com", "live.com", "office.com", "office365.com", "sharepoint.com", "onedrive.com", "1drv.ms",
    "windows.net", "azureedge.net", "msn.com", "bing.com", "github.com", "githubusercontent.com", "github.io",
    "gitlab.com", "bitbucket.org", "dropbox.com", "dropboxusercontent.com", "discord.com", "discordapp.com",
    "discordapp.net", "discord.gg", "amazonaws.com", "amazon.com", "cloudfront.net", "apple.com", "icloud.com",
    "facebook.com", "fbcdn.net", "instagram.com", "whatsapp.net", "whatsapp.com", "telegram.org", "t.me",
    "mediafire.com", "mega.nz", "wetransfer.com", "cloudflare.com", "akamaihd.net", "akamaized.net",
    "twitter.com", "x.com", "linkedin.com", "yahoo.com", "adobe.com", "zoom.us", "slack.com",
    "steamcommunity.com", "steampowered.com", "anthropic.com", "claude.ai", "openai.com",
}
# Shared hosting suffixes: a listed customer subdomain counts, the suffix itself never does.
SHARED_SUFFIXES = {
    "pages.dev", "workers.dev", "r2.dev", "web.app", "firebaseapp.com", "netlify.app", "vercel.app",
    "herokuapp.com", "blogspot.com", "wordpress.com", "weebly.com", "wixsite.com", "000webhostapp.com",
    "glitch.me", "repl.co", "ngrok.io", "ngrok-free.app", "duckdns.org", "azurewebsites.net", "appspot.com",
    "co.uk", "com.au", "co.jp", "com.br", "co.za", "co.in",
}
_DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_LINK_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"']+", re.I)
_HOSTS_SKIP = {"localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost",
               "ip6-loopback", "0.0.0.0", "127.0.0.1"}


# --------------------------------------------------------------------------- parsing helpers
def norm_host(h: str) -> str | None:
    h = (h or "").strip().lower().rstrip(".")
    if h.startswith("*."):
        h = h[2:]
    return h if _DOMAIN_RE.match(h) else None


def norm_ip(s: str):
    try:
        ip = ipaddress.ip_address((s or "").strip().strip("[]"))
    except ValueError:
        return None
    if ip.is_private or ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip.is_link_local:
        return None
    return str(ip)


def norm_url(u: str) -> str | None:
    u = (u or "").strip()
    if not u:
        return None
    if "://" not in u:
        u = "http://" + u
    try:
        p = urlsplit(u)
    except ValueError:
        return None
    host = (p.hostname or "").lower().rstrip(".")
    if not host:
        return None
    path = p.path.rstrip("/")
    return f"{host}{path}" + (f"?{p.query}" if p.query else "")


def parents(host: str):
    """a.b.example.com -> b.example.com, example.com (never the bare TLD)."""
    parts = host.split(".")
    for i in range(1, len(parts) - 1):
        yield ".".join(parts[i:])


def under_platform(host: str) -> bool:
    return host in PLATFORMS or any(p in PLATFORMS for p in parents(host))


def parse_feed(kind: str, text: str):
    """-> (domains:set, ips:set, urls:set)"""
    domains, ips, urls = set(), set(), set()
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        if kind == "hosts":
            parts = line.split()
            for h in parts[1:] if len(parts) > 1 else parts:
                if h.lower() in _HOSTS_SKIP:
                    continue
                d = norm_host(h)
                if d:
                    domains.add(d)
        elif kind == "domains":
            tok = line.split()[0]
            ip = norm_ip(tok)
            if ip:
                ips.add(ip)
                continue
            d = norm_host(tok)
            if d:
                domains.add(d)
        elif kind == "ips":
            ip = norm_ip(line.split()[0].split("/")[0]) if "/" not in line.split()[0] else None
            if ip:
                ips.add(ip)
        elif kind == "urls":
            u = norm_url(line.split()[0])
            if not u:
                continue
            urls.add(u)
            host = u.split("/", 1)[0].split("?", 1)[0].split(":", 1)[0]
            ip = norm_ip(host)
            if ip:
                ips.add(ip)
            else:
                d = norm_host(host)
                if d and not under_platform(d):
                    domains.add(d)
    return domains, ips, urls


# --------------------------------------------------------------------------- watchlist
class Threats:
    def __init__(self, engine, data_dir):
        self.engine = engine
        self.dir = data_dir / "threats"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.domains: dict[str, str] = {}     # domain -> feed id
        self.ips: dict[str, str] = {}
        self.urls: dict[str, str] = {}
        self.meta_path = self.dir / "state.json"
        self.meta = {"feeds": {}, "custom": [], "trusted": [], "block_rule": None}
        try:
            if self.meta_path.exists():
                self.meta.update(json.loads(self.meta_path.read_text(encoding="utf-8")))
        except Exception:
            pass
        self.custom_nets: list = []
        self.hits = deque(maxlen=300)
        self.alerts = deque(maxlen=20)       # pending desktop pop-ups (taken by the agent)
        self._warned: dict[str, float] = {}
        self._flagged_ips: dict[str, dict] = {}   # ip -> hit, learned from DNS answers of listed names
        self._conn_seen: dict[tuple, float] = {}
        self.loaded = False
        # every site an app connected to, with the app and the result of the check (Pro > Sites)
        from collections import OrderedDict
        self.checked: "OrderedDict[tuple, dict]" = OrderedDict()
        # "stop and ask": sites held until the user chooses Continue or Leave
        self.gate = None
        self.gate_error = None
        self.holds: dict[str, dict] = {}          # entry -> hit (pending decision) + held packets
        self.session_allow: dict[str, float] = {}  # entry -> until (user chose Continue)
        self.session_deny: dict[str, float] = {}   # entry -> until (user chose Leave)
        self.busy = None
        self._stop = threading.Event()

    # ------------------------------------------------------------------ settings
    def _s(self, key, default=True):
        return bool(self.engine.settings.get(key, default))

    def enabled(self):
        return self._s("threat_watch")

    def warn_for(self, cat):
        return cat != "ads" or self._s("threat_warn_ads", False)

    def block_for(self, cat):
        return self._s(f"threat_block_{cat}", False)

    # ------------------------------------------------------------------ lifecycle
    def start(self):
        self.engine.src.dns.listeners.append(self.on_dns)
        if not self.engine.sim and self.engine.admin:
            try:
                from .gate import SiteGate
                self.gate = SiteGate(self.gate_decide)
                self.gate.start()
                threading.Thread(target=self._gate_health, daemon=True, name="gate-health").start()
            except Exception as e:  # noqa: BLE001
                self.gate_error = f"Can't hold sites before they open (WinDivert: {e}); warnings still work."
                log.warning(self.gate_error)
        threading.Thread(target=self._loop, daemon=True, name="threats").start()

    def stop(self):
        self._stop.set()
        if self.gate:
            self.gate.stop()
            # release anything still held so apps aren't left hanging
            for h in list(self.holds.values()):
                h["_packets"] = []

    def _loop(self):
        self.reload()
        if self._stop.wait(40):
            return
        while True:
            if self.enabled() and self._s("threat_auto_update"):
                oldest = min([f.get("updated", 0) for f in self.meta["feeds"].values()] or [0])
                if time.time() - oldest > UPDATE_EVERY or len(self.meta["feeds"]) < len(FEEDS):
                    self.update()
            if self._stop.wait(3600):
                return

    def _gate_health(self):
        """Fail-safe: if the site gate died, make sure it's closed and fall back to warnings."""
        while not self._stop.wait(5):
            g = self.gate
            if g is not None and (g.failed or not g.is_alive()):
                g.stop()
                self.gate = None
                self.gate_error = "The site gate stopped unexpectedly and was switched off; warnings still work."
                for h in list(self.holds.values()):
                    self.holds.pop(h["entry"], None)
                    h["pending"] = False
                self.engine.log("warn", self.gate_error)

    def _save(self):
        with self.lock:
            tmp = self.meta_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.meta, indent=1), encoding="utf-8")
            tmp.replace(self.meta_path)

    # ------------------------------------------------------------------ lists
    def update(self):
        """Download every feed (keeps the previous copy of a feed that fails)."""
        if self.busy:
            return
        self.busy = "downloading"
        from .updater import _TempAllow
        try:
            with _TempAllow(self.engine, FEED_HOSTS):
                for f in FEEDS:
                    st = self.meta["feeds"].setdefault(f["id"], {})
                    try:
                        req = urllib.request.Request(f["url"], headers={"User-Agent": "NetWarden-watchlist"})
                        with urllib.request.urlopen(req, timeout=60) as r:
                            body = r.read(80 * 1024 * 1024)
                        (self.dir / f"{f['id']}.txt").write_bytes(body)
                        st.update(updated=time.time(), error=None)
                    except Exception as e:  # noqa: BLE001
                        st["error"] = str(e)[:160]
                        log.info("Watchlist feed %s failed: %s", f["id"], e)
            self._save()
        finally:
            self.busy = None
        self.reload()
        n = len(self.domains) + len(self.ips)
        self.engine.log("info", f"Watchlist updated: {n:,} dangerous sites and addresses.")

    def reload(self):
        self.busy = self.busy or "loading"
        domains, ips, urls = {}, {}, {}
        # lower-priority categories first so malware/scam labels win on overlap
        order = sorted(FEEDS, key=lambda f: {"ads": 0, "scam": 1, "malware": 2}[f["cat"]])
        for f in order:
            p = self.dir / f"{f['id']}.txt"
            if not p.exists():
                continue
            try:
                d, i, u = parse_feed(f["kind"], p.read_text(encoding="utf-8", errors="replace"))
            except Exception as e:  # noqa: BLE001
                log.info("Watchlist feed %s unreadable: %s", f["id"], e)
                continue
            for x in d:
                domains[x] = f["id"]
            for x in i:
                ips[x] = f["id"]
            for x in u:
                urls[x] = f["id"]
            st = self.meta["feeds"].setdefault(f["id"], {})
            st["count"] = len(d) + len(i) + (len(u) if f["kind"] == "urls" else 0)
        nets = []
        for c in self.meta["custom"]:
            v = c["value"]
            if "/" in v and not v.startswith("http"):
                try:
                    nets.append(ipaddress.ip_network(v, strict=False))
                    continue
                except ValueError:
                    pass
            if norm_ip(v):
                ips[norm_ip(v)] = "custom"
            elif norm_host(v):
                domains[norm_host(v)] = "custom"
            elif norm_url(v):
                urls[norm_url(v)] = "custom"
        with self.lock:
            self.domains, self.ips, self.urls, self.custom_nets = domains, ips, urls, nets
            self.loaded = True
            self._conn_seen.clear()   # lists changed: re-check open connections
        if self.busy == "loading":
            self.busy = None

    # ------------------------------------------------------------------ matching
    def _trusted(self, host_or_ip):
        t = set(self.meta["trusted"])
        return host_or_ip in t or any(p in t for p in parents(host_or_ip)) if host_or_ip else False

    def _feed_cat(self, fid):
        if fid == "custom":
            return "custom"
        return next((f["cat"] for f in FEEDS if f["id"] == fid), "malware")

    def match_host(self, host: str):
        """-> (matched_entry, feed_id) or None"""
        host = norm_host(host or "")
        if not host or self._trusted(host):
            return None
        d = self.domains
        if host in d and (d[host] == "custom" or not under_platform(host)):
            return host, d[host]
        for p in parents(host):
            if p in PLATFORMS or p in SHARED_SUFFIXES:
                break
            if p in d:
                return p, d[p]
        return None

    def match_ip(self, ip: str):
        ip = norm_ip(ip or "")
        if not ip or self._trusted(ip):
            return None
        if ip in self.ips:
            return ip, self.ips[ip]
        if self.custom_nets:
            a = ipaddress.ip_address(ip)
            for n in self.custom_nets:
                if a.version == n.version and a in n:
                    return str(n), "custom"
        return None

    def _match_any(self, q):
        """-> (host, (entry, feed_id) | None) for a link, domain or IP."""
        u = norm_url(q)
        host = u.split("/", 1)[0].split("?", 1)[0].split(":", 1)[0] if u else None
        m = None
        if host and self._trusted(host):
            return host, None
        if u and u in self.urls:
            m = (u, self.urls[u])
        elif host and norm_ip(host):
            m = self.match_ip(host)
        elif host:
            m = self.match_host(host)
        return host, m

    def check_text(self, text: str, kind="clipboard"):
        """Find links in copied text; warn about listed ones. Returns the hits raised."""
        if not self.enabled() or not self.loaded or not text or len(text) > 4000:
            return []
        found = _LINK_RE.findall(text)
        if not found:
            t = text.strip()
            if not any(ch.isspace() for ch in t) and (norm_host(t) or norm_ip(t)):
                found = [t]
        hits = []
        for q in found[:20]:
            _host, m = self._match_any(q)
            if m:
                h = self._hit(kind, q.strip()[:300], m[0], m[1])
                if h:
                    hits.append(h)
        return hits

    def check(self, text: str) -> dict:
        """Check a link, domain or IP typed or copied by the user."""
        q = (text or "").strip()
        out = {"query": q, "listed": False}
        if not q:
            return out
        host, m = self._match_any(q)
        if host and self._trusted(host):
            out["trusted"] = True
        if m:
            entry, fid = m
            cat = self._feed_cat(fid)
            out.update(listed=True, entry=entry, category=cat, category_name=CATEGORIES[cat],
                       source=self._feed_name(fid), host=host)
        else:
            out["host"] = host
        return out

    def _feed_name(self, fid):
        if fid == "custom":
            return "your watchlist"
        return next((f["name"] for f in FEEDS if f["id"] == fid), fid)

    # ------------------------------------------------------------------ live checks
    def on_dns(self, host, ips):
        if not self.enabled() or not self.loaded:
            return
        m = self.match_host(host)
        if not m:
            return
        entry, fid = m
        if entry in self.holds:
            return
        hit = self._hit("dns", host, entry, fid, ips=list(ips)[:8])
        if hit:
            for ip in ips:
                self._flagged_ips[ip] = hit
            if len(self._flagged_ips) > 5000:
                self._flagged_ips.clear()

    def scan_connections(self, monitor):
        """Called every second by the engine with the live TCP connection list."""
        if not self.enabled() or not self.loaded:
            return
        t = time.time()
        for c in list(monitor.tcp_live):
            k = (c["app"], c["rip"])
            if t - self._conn_seen.get(k, 0) < WARN_AGAIN_AFTER:
                continue
            self._conn_seen[k] = t
            app = monitor.apps.get(c["app"])
            who = {"app": app.friendly if app else None, "exe": app.exe if app else None}
            host = self.engine.src.dns.ip2host.get(c["rip"])
            prev = self._flagged_ips.get(c["rip"])
            if prev:   # connection to an address of a listed name we already warned about
                if who["app"] and not prev.get("app"):
                    prev.update(who)
                    prev["kind"] = "connection"
                self._record_checked(c, who, host or prev["what"], prev["entry"], prev.get("_fid"))
                continue
            m = self.match_ip(c["rip"])
            if m:
                self._hit("connection", c["rip"], m[0], m[1], **who)
                self._record_checked(c, who, host or c["rip"], m[0], m[1])
                continue
            m = self.match_host(host) if host else None
            if m:
                self._hit("connection", host, m[0], m[1], ips=[c["rip"]], **who)
            self._record_checked(c, who, host or c["rip"], m[0] if m else None, m[1] if m else None)
        if len(self._conn_seen) > 20000:
            self._conn_seen.clear()

    # ------------------------------------------------------------------ stop and ask
    def ask_first(self, cat):
        """Hold this category's sites until the user decides? (ads are never held: far too many)"""
        return (self.gate is not None and cat != "ads" and self._s("threat_ask_first")
                and not self.block_for(cat))

    def gate_decide(self, kind, value, packet):
        """Called by the site gate for each DNS answer / new TCP connection. Must be fast."""
        if not self.enabled() or not self.loaded:
            return "pass"
        if kind == "dns":
            name, ips = value
            m = self.match_host(name)
            what, extra = name, {"ips": list(ips)[:8]}
        else:
            ip = value
            m = self.match_ip(ip)
            what, extra = ip, {}
            if not m:
                prev = self._flagged_ips.get(ip)
                if prev:
                    m = (prev["entry"], prev.get("_fid") or "malware")
                    what = prev["what"]
                else:
                    host = self.engine.src.dns.ip2host.get(ip)
                    m = self.match_host(host) if host else None
                    if m:
                        what = host
        if not m:
            return "pass"
        entry, fid = m
        cat = self._feed_cat(fid)
        t = time.time()
        if self.session_allow.get(entry, 0) > t:
            return "pass"
        if self.session_deny.get(entry, 0) > t:
            return "drop"
        if self.block_for(cat):
            self._hit("dns" if kind == "dns" else "connection", what, entry, fid, **extra)
            return "drop"
        if not self.ask_first(cat):
            return "pass"           # warn-only: the normal warning path reports it
        with self.lock:
            h = self.holds.get(entry)
            if h is None:
                h = self._hit("dns" if kind == "dns" else "connection", what, entry, fid,
                              pending=True, force=True, **extra)
                if h is None:
                    return "pass"
                h["_packets"] = []
                h["_fid"] = fid
                self.holds[entry] = h
            if kind == "dns":
                for ip in value[1]:
                    self._flagged_ips[ip] = h
                h["_packets"] = (h["_packets"] + [packet])[-6:]   # keep the latest answers
        return "hold"

    def pending(self):
        return [self._public(h) for h in self.holds.values()]

    def decide(self, hit_id, action, remember=False):
        """User's answer to a held site: 'continue' (open it) or 'leave' (don't)."""
        with self.lock:
            h = next((x for x in self.holds.values() if x["id"] == hit_id), None)
            if h is None:
                raise KeyError("that request was already answered")
            entry = h["entry"]
            self.holds.pop(entry, None)
        t = time.time()
        h["pending"] = False
        h["decision"] = action
        if action == "continue":
            self.session_allow[entry] = t + 12 * 3600
            self.session_deny.pop(entry, None)
            if self.gate:
                for pkt in h.get("_packets") or []:
                    self.gate.send(pkt)      # the app is usually still waiting for this answer
            if remember:
                self.trust(entry)
            self.engine.log("allow", f"You chose to continue to {h['what']}"
                                     + (" and trust it." if remember else " (for 12 hours)."))
        else:
            self.session_deny[entry] = t + 12 * 3600
            self.session_allow.pop(entry, None)
            if remember:
                self.block(entry, quiet=True)
                h["blocked"] = True
            self.engine.log("allow", f"You left {h['what']}: it stays blocked"
                                     + (" for good." if remember else " for 12 hours."))
        h["_packets"] = []
        return self._public(h)

    @staticmethod
    def _public(h):
        return {k: v for k, v in h.items() if not k.startswith("_")}

    def _record_checked(self, c, who, site, entry, fid):
        key = (c["app"], site)
        t = time.time()
        cat = self._feed_cat(fid) if fid else None
        r = self.checked.pop(key, None) or {"first": t, "count": 0}
        r.update(t=t, app=who["app"] or c["app"], exe=who["exe"], site=site, ip=c["rip"], port=c["rport"],
                 result=cat or "clean", result_name=CATEGORIES.get(cat, "Not listed") if cat else "Not listed",
                 entry=entry, source=self._feed_name(fid) if fid else None)
        r["count"] += 1
        self.checked[key] = r          # most recent at the end
        while len(self.checked) > 3000:
            self.checked.popitem(last=False)

    def checked_list(self, limit=500):
        return list(reversed(list(self.checked.values())[-limit:]))

    def _hit(self, kind, what, entry, fid, force=False, **extra):
        cat = self._feed_cat(fid)
        t = time.time()
        if self.session_allow.get(entry, 0) > t:
            return None             # the user already chose to continue to this site
        if not force and t - self._warned.get(entry, 0) < WARN_AGAIN_AFTER:
            return None
        self._warned[entry] = t
        hit = {"t": t, "kind": kind, "what": what, "entry": entry, "category": cat,
               "category_name": CATEGORIES[cat], "source": self._feed_name(fid), "blocked": False,
               "app": None, "exe": None, "id": f"{int(t * 1000):x}", "_fid": fid}
        hit.update({k: v for k, v in extra.items() if v is not None})
        if self.block_for(cat):
            hit["blocked"] = self.block(entry, quiet=True)
        self.hits.appendleft(hit)
        if hit.get("pending"):
            who = hit.get("app") or "Something on this PC"
            self.engine.log("alert", f"Stopped: {who} tried to open {what} ({CATEGORIES[cat].lower()}). "
                                     f"It's on hold until you choose Continue or Leave.")
        elif self.warn_for(cat) or hit["blocked"]:
            who = hit.get("app") or "Something on this PC"
            verb = "Blocked" if hit["blocked"] else "Warning"
            listed = ("it's on your watchlist" if cat == "custom" else
                      f"listed as {CATEGORIES[cat].lower()} by {hit['source']}")
            self.engine.log("alert", f"{verb}: {who} opened {what}; {listed}.")
            self.alerts.append(hit)
        return hit

    def take_alerts(self):
        out = []
        while self.alerts:
            out.append(self.alerts.popleft())
        return out

    # ------------------------------------------------------------------ user actions
    def block(self, entry, quiet=False) -> bool:
        """Add a site/address to the managed 'Watchlist blocks' firewall rule."""
        e = self.engine
        entry = (entry or "").strip().lower()
        host = norm_url(entry).split("/", 1)[0] if "/" in entry and not re.match(r"^[0-9a-f:.]+/\d+$", entry) else entry
        if not (norm_host(host) or norm_ip(host) or re.match(r"^[0-9a-f:.]+/\d+$", host)):
            if quiet:
                return False
            raise ValueError("enter a site name or IP address")
        if norm_host(host) and under_platform(host):
            if quiet:
                return False
            raise ValueError(f"{host} is part of a big platform; blocking it would break many sites")
        from .safety import NeedsConfirm
        try:
            with e.lock:
                rid = self.meta.get("block_rule")
                rule = next((r for r in e.rules if r["id"] == rid), None)
            if rule:
                if host in rule["remote"]:
                    return True
                e.update_rule(rid, {"remote": rule["remote"] + [host]})
            else:
                r = e.add_rule({"type": "block", "name": BLOCK_RULE_NAME, "remote": [host], "direction": "both"})
                self.meta["block_rule"] = r["id"]
                self._save()
            return True
        except NeedsConfirm as x:
            e.log("warn", f"Didn't block {host} automatically: " + "; ".join(x.reasons))
            if quiet:
                return False
            raise ValueError("; ".join(x.reasons))
        except Exception as x:  # noqa: BLE001
            if quiet:
                e.log("warn", f"Couldn't block {host}: {x}")
                return False
            raise

    def unblock(self, entry):
        e = self.engine
        rid = self.meta.get("block_rule")
        rule = next((r for r in e.rules if r["id"] == rid), None)
        if not rule:
            return False
        rest = [x for x in rule["remote"] if x != entry]
        if rest:
            e.update_rule(rid, {"remote": rest})
        else:
            e.delete_rule(rid)
            self.meta["block_rule"] = None
            self._save()
        return True

    def trust(self, value):
        v = (value or "").strip().lower()
        v = norm_host(v) or norm_ip(v) or (norm_url(v) or "").split("/", 1)[0]
        if not v:
            raise ValueError("enter a site name or IP address")
        if v not in self.meta["trusted"]:
            self.meta["trusted"].append(v)
            self._save()
        try:
            self.unblock(v)
        except Exception:
            pass
        self.engine.log("allow", f"Watchlist: you trust {v}; it won't be flagged again.")
        return v

    def untrust(self, value):
        self.meta["trusted"] = [x for x in self.meta["trusted"] if x != value]
        self._save()

    def add_custom(self, value, note=""):
        v = (value or "").strip()
        lv = v.lower()
        ok = norm_ip(lv) or norm_host(lv) or (lv.startswith(("http://", "https://")) and norm_url(lv))
        if not ok and "/" in lv:
            try:
                ipaddress.ip_network(lv, strict=False)
                ok = lv
            except ValueError:
                ok = None
        if not ok:
            raise ValueError("enter a site (example.com), a link (https://...), an IP address or a range (1.2.3.0/24)")
        if not any(c["value"] == lv for c in self.meta["custom"]):
            self.meta["custom"].append({"value": lv, "note": (note or "")[:120], "added": time.time()})
            self._save()
            self.reload()
        return lv

    def remove_custom(self, value):
        self.meta["custom"] = [c for c in self.meta["custom"] if c["value"] != value]
        self._save()
        self.reload()

    # ------------------------------------------------------------------ UI state
    def info(self) -> dict:
        feeds = []
        for f in FEEDS:
            st = self.meta["feeds"].get(f["id"], {})
            feeds.append({"id": f["id"], "name": f["name"], "category": f["cat"], "count": st.get("count", 0),
                          "updated": st.get("updated"), "error": st.get("error")})
        rid = self.meta.get("block_rule")
        rule = next((r for r in self.engine.rules if r["id"] == rid), None)
        day = time.time() - 86400
        return {
            "enabled": self.enabled(), "loaded": self.loaded, "busy": self.busy,
            "domains": len(self.domains), "ips": len(self.ips), "urls": len(self.urls),
            "feeds": feeds, "hits": [self._public(h) for h in list(self.hits)[:100]],
            "pending": self.pending(), "gate": self.gate is not None, "gate_error": self.gate_error,
            "today": sum(1 for h in self.hits if h["t"] > day and (self.warn_for(h["category"]) or h["blocked"])),
            "custom": self.meta["custom"], "trusted": self.meta["trusted"],
            "blocked": rule["remote"] if rule else [], "categories": CATEGORIES,
        }
