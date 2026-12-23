"""Community watchlist: NetWarden users submit dangerous sites, IPs, links and file fingerprints, vote on
each other's submissions, and report bad submissions or users to the admins.

Backend: Firebase (Auth + Firestore + Cloud Functions), used over plain REST so no SDK is needed:
- Sign-in with GitHub (OAuth device flow: the user types a short code on github.com; no secret in the app)
  or Stack Overflow (browser sign-in; a Cloud Function exchanges the code for a Firebase token).
- Submissions start as *pending*. Signed-in users vote; a Cloud Function counts the votes and moves a
  submission to *verified* (net score above +100) or *rejected* (below -100, or not verified within 30 days).
  The thresholds live in Firestore (config/community).
- Verified entries protect every NetWarden user (synced into the watchlist). Signed-in users can opt in to
  warnings for pending (unverified) entries; those never block anything.

The Firebase project is configured in netwarden/community_config.json (see backend/README.md). The backend
is isolated behind this module so it can be replaced later.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import re
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

log = logging.getLogger("netwarden")

TYPES = ("domain", "ip", "url", "hash")
CATEGORIES = {"malware": "Malware", "ransomware": "Ransomware", "phishing": "Phishing", "scam": "Scam",
              "botnet": "Botnet / C2", "spyware": "Spyware", "adware": "Adware", "tracker": "Tracker", "other": "Other"}
REPORT_REASONS = {"wrong": "Wrong / harmless site", "spam": "Spam", "harmful": "Harmful or illegal content",
                  "abuse": "Abusive user", "other": "Other"}
SYNC_EVERY = 30 * 60
CONFIG_FILE = Path(__file__).resolve().parent / "community_config.json"
_DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


# --------------------------------------------------------------------------- normalising (same as backend/functions/normalize.js)
def norm_domain(v):
    s = str(v or "").strip().lower()
    s = re.sub(r"^[a-z][a-z0-9+.-]*://", "", s)
    s = re.split(r"[/?#]", s)[0]
    s = re.sub(r":\d+$", "", s).rstrip(".")
    if s.startswith("*."):
        s = s[2:]
    if s.startswith("www."):
        s = s[4:]
    return s if _DOMAIN_RE.match(s) else None


def norm_ip(v):
    s = str(v or "").strip().lower()
    prefix = None
    if "/" in s:
        a, _, p = s.partition("/")
        if not re.fullmatch(r"\d{1,3}", p):
            return None
        s, prefix = a, int(p)
    if re.fullmatch(r"[0-9.]+", s):
        parts = s.split(".")
        if len(parts) != 4 or any(len(x) > 1 and x.startswith("0") for x in parts):
            return None
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return None
    if ip.version == 4:
        if prefix is None or prefix == 32:
            return str(ip)
        if not 8 <= prefix <= 32:
            return None
        return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))
    if prefix not in (None, 128):
        return None
    return ip.compressed


def norm_url(v):
    s = str(v or "").strip()
    if not re.match(r"^[a-z][a-z0-9+.-]*://", s, re.I):
        s = "http://" + s
    try:
        u = urllib.parse.urlsplit(s)
        port = u.port
    except ValueError:
        return None
    if u.scheme.lower() not in ("http", "https") or not u.hostname:
        return None
    host = norm_domain(u.hostname) or (norm_ip(u.hostname) and (f"[{norm_ip(u.hostname)}]" if ":" in u.hostname else norm_ip(u.hostname)))
    if not host:
        return None
    default = {"http": 80, "https": 443}[u.scheme.lower()]
    path = u.path.rstrip("/")
    out = f"{u.scheme.lower()}://{host}{':' + str(port) if port and port != default else ''}{path}{'?' + u.query if u.query else ''}"
    return out if len(out) <= 2000 else None


def norm_hash(v):
    s = str(v or "").strip().lower()
    return s if re.fullmatch(r"[0-9a-f]{64}", s) else None


def normalize(kind, value):
    return {"domain": norm_domain, "ip": norm_ip, "url": norm_url, "hash": norm_hash}.get(kind, lambda v: None)(value)


def guess_type(value):
    v = str(value or "").strip()
    if norm_hash(v):
        return "hash"
    if norm_ip(v):
        return "ip"
    if "/" in v.split("://", 1)[-1] or "?" in v or v.lower().startswith(("http://", "https://")):
        return "url"
    return "domain"


def doc_id(kind, norm):
    return hashlib.sha1(f"{kind}:{norm}".encode()).hexdigest()


# --------------------------------------------------------------------------- Firestore value encoding
def enc(v):
    if v is None:
        return {"nullValue": None}
    if isinstance(v, bool):
        return {"booleanValue": v}
    if isinstance(v, int):
        return {"integerValue": str(v)}
    if isinstance(v, float):
        return {"doubleValue": v}
    if isinstance(v, dict):
        return {"mapValue": {"fields": {k: enc(x) for k, x in v.items()}}}
    if isinstance(v, (list, tuple)):
        return {"arrayValue": {"values": [enc(x) for x in v]}}
    return {"stringValue": str(v)}


def dec(v):
    if not isinstance(v, dict) or not v:
        return None
    k, x = next(iter(v.items()))
    if k == "integerValue":
        return int(x)
    if k == "doubleValue":
        return float(x)
    if k == "timestampValue":
        from datetime import datetime
        try:
            return datetime.fromisoformat(x.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return None
    if k == "mapValue":
        return {a: dec(b) for a, b in (x.get("fields") or {}).items()}
    if k == "arrayValue":
        return [dec(i) for i in (x.get("values") or [])]
    if k == "nullValue":
        return None
    return x


def dec_doc(d):
    out = {k: dec(v) for k, v in (d.get("fields") or {}).items()}
    out["id"] = d["name"].rsplit("/", 1)[-1]
    return out


class CommunityError(Exception):
    pass


# --------------------------------------------------------------------------- the client
class Community:
    def __init__(self, engine, data_dir):
        self.engine = engine
        self.dir = Path(data_dir)
        self.auth_path = self.dir / "community_auth.json"
        self.cache_path = self.dir / "community_cache.json"
        self.cfg = self._load_config()
        self.auth = self._read(self.auth_path) or {}
        self.cache = self._read(self.cache_path) or {"verified": [], "pending": [], "synced": None}
        self.login = None          # sign-in in progress (GitHub device code / Stack Overflow redirect)
        self.lock = threading.RLock()
        self._stop = threading.Event()
        self.error = None
        self.on_change = None      # called after a sync (the watchlist reloads its lists)

    # ------------------------------------------------------------------ config / files
    @staticmethod
    def _read(p):
        try:
            return json.loads(Path(p).read_text(encoding="utf-8"))
        except Exception:
            return None

    def _write(self, p, data):
        tmp = Path(str(p) + ".tmp")
        tmp.write_text(json.dumps(data), encoding="utf-8")
        tmp.replace(p)

    def _load_config(self):
        cfg = {"apiKey": "", "projectId": "", "functionsRegion": "us-central1", "githubClientId": "",
               "stackOverflowClientId": "", "emulatorHost": ""}
        for p in (CONFIG_FILE, self.dir / "community_config.json"):    # data/ copy overrides the shipped one
            d = self._read(p)
            if isinstance(d, dict):
                cfg.update({k: v for k, v in d.items() if v not in (None,)})
        if os.environ.get("NETWARDEN_COMMUNITY_EMULATOR"):
            cfg["emulatorHost"] = os.environ["NETWARDEN_COMMUNITY_EMULATOR"]
        return cfg

    @property
    def configured(self):
        return bool(self.cfg.get("apiKey") and self.cfg.get("projectId"))

    # ------------------------------------------------------------------ endpoints
    def _emu(self):
        return self.cfg.get("emulatorHost") or ""

    def _auth_url(self, path):
        e = self._emu()
        base = f"http://{e}:9099/identitytoolkit.googleapis.com/v1" if e else "https://identitytoolkit.googleapis.com/v1"
        return f"{base}/{path}?key={self.cfg['apiKey']}"

    def _token_url(self):
        e = self._emu()
        base = f"http://{e}:9099/securetoken.googleapis.com/v1" if e else "https://securetoken.googleapis.com/v1"
        return f"{base}/token?key={self.cfg['apiKey']}"

    def _fs(self, path=""):
        e = self._emu()
        root = f"http://{e}:8080/v1" if e else "https://firestore.googleapis.com/v1"
        return f"{root}/projects/{self.cfg['projectId']}/databases/(default)/documents{path}"

    def _doc_name(self, path):
        return f"projects/{self.cfg['projectId']}/databases/(default)/documents/{path}"

    def _fn(self, name):
        e = self._emu()
        p, r = self.cfg["projectId"], self.cfg.get("functionsRegion") or "us-central1"
        return f"http://{e}:5001/{p}/{r}/{name}" if e else f"https://{r}-{p}.cloudfunctions.net/{name}"

    HOSTS = ("identitytoolkit.googleapis.com", "securetoken.googleapis.com", "firestore.googleapis.com",
             "github.com", "api.github.com")

    # ------------------------------------------------------------------ HTTP
    def _http(self, method, url, body=None, token=None, form=False, headers=None, timeout=25):
        data = None
        h = {"Accept": "application/json", "User-Agent": "NetWarden"}
        if headers:
            h.update(headers)
        if body is not None:
            if form:
                data = urllib.parse.urlencode(body).encode()
                h["Content-Type"] = "application/x-www-form-urlencoded"
            else:
                data = json.dumps(body).encode()
                h["Content-Type"] = "application/json"
        if token:
            h["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(url, data=data, method=method, headers=h)
        from .updater import _TempAllow
        hosts = list(self.HOSTS)
        if not self._emu() and self.cfg.get("projectId"):
            hosts.append(f"{self.cfg.get('functionsRegion') or 'us-central1'}-{self.cfg['projectId']}.cloudfunctions.net")
        try:
            with _TempAllow(self.engine, hosts):
                with urllib.request.urlopen(req, timeout=timeout) as r:
                    raw = r.read()
            return json.loads(raw or b"{}")
        except urllib.error.HTTPError as e:
            try:
                j = json.loads(e.read() or b"{}")
            except Exception:
                j = {}
            err = j.get("error") if isinstance(j, dict) else None
            msg = (err.get("message") if isinstance(err, dict) else err) or f"HTTP {e.code}"
            if e.code == 403 or "PERMISSION_DENIED" in str(msg):
                msg = "not allowed (" + str(msg)[:160] + ")"
            raise CommunityError(str(msg)[:300]) from None
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise CommunityError(f"can't reach the community server ({e})") from None

    # ------------------------------------------------------------------ session
    def signed_in(self):
        return bool(self.auth.get("refreshToken"))

    def id_token(self):
        if not self.signed_in():
            raise CommunityError("sign in first")
        with self.lock:
            if time.time() > self.auth.get("expires", 0) - 120:
                r = self._http("POST", self._token_url(), {"grant_type": "refresh_token",
                                                           "refresh_token": self.auth["refreshToken"]}, form=True)
                self.auth.update(idToken=r["id_token"], refreshToken=r["refresh_token"],
                                 expires=time.time() + int(r.get("expires_in", 3600)))
                self._write(self.auth_path, self.auth)
            return self.auth["idToken"]

    def _signed_in(self, r, provider, name=None, avatar=None, profile_url=None):
        self.auth = {"uid": r["localId"], "idToken": r["idToken"], "refreshToken": r["refreshToken"],
                     "expires": time.time() + int(r.get("expiresIn", 3600)), "provider": provider,
                     "name": name or r.get("displayName") or r.get("screenName") or "NetWarden user",
                     "avatar": avatar or r.get("photoUrl") or "", "profileUrl": profile_url or ""}
        self._write(self.auth_path, self.auth)
        if provider == "github":
            self._ensure_profile()
        self.auth["admin"] = self._is_admin()
        self._write(self.auth_path, self.auth)
        self.engine.log("info", f"Community: signed in as {self.auth['name']} ({provider}).")
        threading.Thread(target=self.sync, daemon=True).start()

    def _ensure_profile(self):
        uid = self.auth["uid"]
        try:
            self._http("GET", self._fs(f"/users/{uid}"), token=self.id_token())
            return
        except CommunityError:
            pass
        self._commit([{"update": {"name": self._doc_name(f"users/{uid}"),
                                  "fields": {"name": enc(self.auth["name"][:100]), "avatar": enc(self.auth["avatar"][:500]),
                                             "profileUrl": enc(self.auth.get("profileUrl", "")[:500]),
                                             "provider": enc("github")}},
                       "currentDocument": {"exists": False},
                       "updateTransforms": [{"fieldPath": "createdAt", "setToServerValue": "REQUEST_TIME"}]}])

    def _is_admin(self):
        try:
            self._http("GET", self._fs(f"/admins/{self.auth['uid']}"), token=self.id_token())
            return True
        except CommunityError:
            return False

    def sign_out(self):
        self.auth = {}
        self.login = None
        try:
            self.auth_path.unlink()
        except OSError:
            pass
        self.engine.log("info", "Community: signed out.")

    # ------------------------------------------------------------------ GitHub (device flow)
    def github_start(self):
        if not self.cfg.get("githubClientId"):
            raise CommunityError("GitHub sign-in isn't set up (githubClientId in community_config.json)")
        r = self._http("POST", "https://github.com/login/device/code",
                       {"client_id": self.cfg["githubClientId"], "scope": "read:user"}, form=True)
        if "device_code" not in r:
            raise CommunityError(r.get("error_description") or "GitHub didn't start the sign-in")
        self.login = {"provider": "github", "code": r["user_code"], "url": r["verification_uri"],
                      "expires": time.time() + int(r.get("expires_in", 900)), "status": "waiting"}
        threading.Thread(target=self._github_poll, args=(r["device_code"], int(r.get("interval", 5))),
                         daemon=True, name="github-login").start()
        return self.login

    def _github_poll(self, device_code, interval):
        login = self.login
        while login is self.login and time.time() < login["expires"]:
            time.sleep(interval)
            try:
                r = self._http("POST", "https://github.com/login/oauth/access_token",
                               {"client_id": self.cfg["githubClientId"], "device_code": device_code,
                                "grant_type": "urn:ietf:params:oauth:grant-type:device_code"}, form=True)
            except CommunityError as e:
                login.update(status="error", error=str(e))
                return
            err = r.get("error")
            if err == "authorization_pending":
                continue
            if err == "slow_down":
                interval += 5
                continue
            if err or not r.get("access_token"):
                login.update(status="error", error=r.get("error_description") or err or "GitHub sign-in failed")
                return
            try:
                self.github_finish(r["access_token"])
                login["status"] = "done"
            except CommunityError as e:
                login.update(status="error", error=str(e))
            return
        if login is self.login and login["status"] == "waiting":
            login.update(status="error", error="the code expired, try again")

    def github_finish(self, access_token=None, post_body=None):
        """Firebase signs in with the GitHub token (it checks it with GitHub itself)."""
        body = {"postBody": post_body or f"access_token={access_token}&providerId=github.com",
                "requestUri": "http://localhost", "returnSecureToken": True, "returnIdpCredential": True}
        r = self._http("POST", self._auth_url("accounts:signInWithIdp"), body)
        self._signed_in(r, "github", profile_url=f"https://github.com/{r.get('screenName')}" if r.get("screenName") else "")
        return self.status()

    # ------------------------------------------------------------------ Stack Overflow (browser + Cloud Function)
    def stackoverflow_start(self, redirect_uri):
        if not self.cfg.get("stackOverflowClientId"):
            raise CommunityError("Stack Overflow sign-in isn't set up (stackOverflowClientId in community_config.json)")
        state = secrets.token_urlsafe(16)
        self.login = {"provider": "stackoverflow", "state": state, "redirect": redirect_uri, "status": "waiting",
                      "expires": time.time() + 900}
        q = urllib.parse.urlencode({"client_id": self.cfg["stackOverflowClientId"], "scope": "",
                                    "redirect_uri": redirect_uri, "state": state})
        self.login["url"] = f"https://stackoverflow.com/oauth?{q}"
        return self.login

    def stackoverflow_callback(self, code, state):
        login = self.login
        if not login or login.get("provider") != "stackoverflow" or not secrets.compare_digest(state or "", login["state"]):
            raise CommunityError("this sign-in link is not from NetWarden, or it expired")
        try:
            r = self.call("stackOverflowSignIn", {"code": code, "redirectUri": login["redirect"]}, auth=False)
            s = self._http("POST", self._auth_url("accounts:signInWithCustomToken"),
                           {"token": r["token"], "returnSecureToken": True})
            s["localId"] = s.get("localId") or self._uid_from(s["idToken"])
            self._signed_in(s, "stackoverflow", r.get("name"), r.get("avatar"), r.get("profileUrl"))
            login["status"] = "done"
        except CommunityError as e:
            login.update(status="error", error=str(e))
            raise

    @staticmethod
    def _uid_from(id_token):
        import base64
        payload = id_token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(payload))["user_id"]

    # ------------------------------------------------------------------ Firestore helpers
    def _commit(self, writes):
        return self._http("POST", self._fs(":commit"), {"writes": writes}, token=self.id_token())

    def _query(self, q, token=None):
        rows = self._http("POST", self._fs(":runQuery"), {"structuredQuery": q}, token=token)
        return [dec_doc(r["document"]) for r in rows if isinstance(r, dict) and r.get("document")]

    @staticmethod
    def _eq(field, value):
        return {"fieldFilter": {"field": {"fieldPath": field}, "op": "EQUAL", "value": enc(value)}}

    def call(self, name, data, auth=True):
        r = self._http("POST", self._fn(name), {"data": data}, token=self.id_token() if auth else None, timeout=60)
        if "error" in r:
            raise CommunityError((r["error"] or {}).get("message", "failed"))
        return r.get("result")

    # ------------------------------------------------------------------ actions
    def submit(self, value, kind=None, category="malware", description="", evidence=""):
        kind = kind or guess_type(value)
        if kind not in TYPES:
            raise CommunityError("type must be a site, IP, link or file fingerprint")
        if category not in CATEGORIES:
            raise CommunityError("unknown category")
        norm = normalize(kind, value)
        if not norm:
            raise CommunityError({"domain": "enter a site name like example.com", "ip": "enter an IP like 203.0.113.7 or a range like 203.0.113.0/24",
                                  "url": "enter a link like https://example.com/page", "hash": "enter a SHA-256 fingerprint (64 hex characters)"}[kind])
        sid = doc_id(kind, norm)
        fields = {"type": kind, "value": norm, "category": category, "description": str(description)[:1000],
                  "evidence": str(evidence)[:1000], "authorUid": self.auth["uid"], "status": "pending",
                  "score": 0, "up": 0, "down": 0, "reports": 0}
        try:
            self._commit([{"update": {"name": self._doc_name(f"submissions/{sid}"), "fields": {k: enc(v) for k, v in fields.items()}},
                           "currentDocument": {"exists": False},
                           "updateTransforms": [{"fieldPath": "createdAt", "setToServerValue": "REQUEST_TIME"}]}])
        except CommunityError as e:
            if "exist" in str(e).lower() or "not allowed" in str(e).lower():
                existing = self.get(sid)
                if existing:
                    raise CommunityError(f"already submitted ({existing.get('status')}, score {existing.get('score', 0)}): vote on it instead") from None
            raise
        self.engine.log("info", f"Community: submitted {norm} as {CATEGORIES[category].lower()}.")
        return {"id": sid, "value": norm, "type": kind}

    def get(self, sid):
        try:
            return dec_doc(self._http("GET", self._fs(f"/submissions/{sid}"), token=self.id_token() if self.signed_in() else None))
        except CommunityError:
            return None

    def vote(self, sid, value):
        if value not in (1, -1, 0):
            raise CommunityError("vote must be up, down or none")
        name = self._doc_name(f"submissions/{sid}/votes/{self.auth['uid']}")
        if value == 0:
            self._commit([{"delete": name}])
        else:
            self._commit([{"update": {"name": name, "fields": {"value": enc(value)}},
                           "updateTransforms": [{"fieldPath": "at", "setToServerValue": "REQUEST_TIME"}]}])
        return {"ok": True}

    def report(self, kind, target_id, reason, details="", label=""):
        if kind not in ("submission", "user") or reason not in REPORT_REASONS:
            raise CommunityError("choose what to report and why")
        rid = secrets.token_hex(10)
        fields = {"kind": kind, "targetId": str(target_id)[:200], "targetLabel": str(label)[:300], "reason": reason,
                  "details": str(details)[:1000], "reporterUid": self.auth["uid"], "status": "open"}
        self._commit([{"update": {"name": self._doc_name(f"reports/{rid}"), "fields": {k: enc(v) for k, v in fields.items()}},
                       "currentDocument": {"exists": False},
                       "updateTransforms": [{"fieldPath": "createdAt", "setToServerValue": "REQUEST_TIME"}]}])
        return {"ok": True}

    def list(self, status="pending", limit=100):
        """Submissions for the window: pending / verified / rejected / mine (+ your vote on each)."""
        token = self.id_token() if self.signed_in() else None
        if status != "verified" and not token:
            raise CommunityError("sign in to see pending and rejected submissions")
        where = self._eq("authorUid", self.auth.get("uid")) if status == "mine" else self._eq("status", status)
        rows = self._query({"from": [{"collectionId": "submissions"}], "where": where,
                            "orderBy": [{"field": {"fieldPath": "createdAt"}, "direction": "DESCENDING"}],
                            "limit": limit}, token)
        if token and status == "pending" and rows:
            names = [self._doc_name(f"submissions/{r['id']}/votes/{self.auth['uid']}") for r in rows]
            got = self._http("POST", self._fs(":batchGet"), {"documents": names}, token=token)
            mine = {g["found"]["name"].split("/")[-3]: dec_doc(g["found"]).get("value") for g in got if g.get("found")}
            for r in rows:
                r["myVote"] = mine.get(r["id"], 0)
        for r in rows:
            r["own"] = r.get("authorUid") == self.auth.get("uid")
        return rows

    def admin_reports(self, status="open"):
        rows = self._query({"from": [{"collectionId": "reports"}], "where": self._eq("status", status),
                            "orderBy": [{"field": {"fieldPath": "createdAt"}, "direction": "DESCENDING"}],
                            "limit": 200}, self.id_token())
        return rows

    def admin_action(self, action, **kw):
        return self.call("adminAction", dict(kw, action=action))

    # ------------------------------------------------------------------ sync into the watchlist
    def start(self):
        threading.Thread(target=self._loop, daemon=True, name="community").start()

    def stop(self):
        self._stop.set()

    def _loop(self):
        if self._stop.wait(30):
            return
        while True:
            if self.configured and self.engine.settings.get("community_enabled", True) and not getattr(getattr(self.engine, "gaming", None), "active", False):
                self.sync()
            if self._stop.wait(SYNC_EVERY):
                return

    def _all(self, status, token):
        out, last = [], None
        for _ in range(50):                       # up to 50 pages of 500
            q = {"from": [{"collectionId": "submissions"}], "where": self._eq("status", status),
                 "orderBy": [{"field": {"fieldPath": "__name__"}, "direction": "ASCENDING"}], "limit": 500,
                 "select": {"fields": [{"fieldPath": f} for f in ("type", "value", "category", "score", "flagged")]}}
            if last:
                q["startAt"] = {"values": [{"referenceValue": last}], "before": False}
            rows = self._http("POST", self._fs(":runQuery"), {"structuredQuery": q}, token=token)
            docs = [r["document"] for r in rows if isinstance(r, dict) and r.get("document")]
            out += [dec_doc(d) for d in docs]
            if len(docs) < 500:
                break
            last = docs[-1]["name"]
        return out

    def sync(self):
        if not self.configured:
            return
        try:
            token = self.id_token() if self.signed_in() else None
            verified = self._all("verified", token)
            pending = []
            if token and self.engine.settings.get("community_pending_warn", False):
                pending = [p for p in self._all("pending", token) if not p.get("flagged")]
            keep = lambda rows: [{k: r.get(k) for k in ("id", "type", "value", "category")} for r in rows]  # noqa: E731
            self.cache = {"verified": keep(verified), "pending": keep(pending), "synced": time.time()}
            self._write(self.cache_path, self.cache)
            self.error = None
            if self.on_change:
                self.on_change()
        except CommunityError as e:
            self.error = str(e)
            log.info("community sync failed: %s", e)

    # ------------------------------------------------------------------ UI
    def status(self):
        a = self.auth
        lg = self.login
        return {
            "configured": self.configured, "emulator": bool(self._emu()),
            "github": bool(self.cfg.get("githubClientId")), "stackoverflow": bool(self.cfg.get("stackOverflowClientId")),
            "signedIn": self.signed_in(), "uid": a.get("uid"), "name": a.get("name"), "avatar": a.get("avatar"),
            "provider": a.get("provider"), "admin": bool(a.get("admin")), "profileUrl": a.get("profileUrl"),
            "login": {k: v for k, v in (lg or {}).items() if k not in ("state",)} if lg else None,
            "verified": len(self.cache.get("verified", [])), "pending": len(self.cache.get("pending", [])),
            "synced": self.cache.get("synced"), "error": self.error,
            "categories": CATEGORIES, "reasons": REPORT_REASONS,
        }
