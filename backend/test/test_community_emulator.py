"""End-to-end test of the community watchlist against the Firebase emulators.

    cd backend && firebase emulators:start --project demo-netwarden --only auth,firestore,functions
    python backend/test/test_community_emulator.py          (from the repository root)

Uses the real desktop client (netwarden/community.py), the real security rules and the real Cloud Functions.
"""
import json
import pathlib
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from netwarden import community as C  # noqa: E402

EMU, PROJECT = "127.0.0.1", "demo-netwarden"
FS = f"http://{EMU}:8080/v1/projects/{PROJECT}/databases/(default)/documents"
ok = lambda c, m: print(("PASS " if c else "FAIL ") + m) or (c or sys.exit(1))  # noqa: E731


def owner(method, path, body=None):
    """Admin access to the emulator (bypasses the rules): test setup only."""
    req = urllib.request.Request(FS + path, method=method, data=json.dumps(body).encode() if body else None,
                                 headers={"Authorization": "Bearer owner", "Content-Type": "application/json"})
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read() or b"{}")


class L:
    mode = "off"


class E:
    sim = False
    admin = False
    lockdown = L()

    def __init__(self):
        self.settings = {"community_enabled": True, "community_pending_warn": True}

    def log(self, *a):
        pass


def client():
    d = pathlib.Path(tempfile.mkdtemp())
    (d / "community_config.json").write_text(json.dumps({"apiKey": "fake-api-key", "projectId": PROJECT,
                                                         "githubClientId": "x", "emulatorHost": EMU}))
    c = C.Community(E(), d)
    c.engine.community = c
    return c


def github_user(name):
    c = client()
    claims = json.dumps({"sub": f"gh-{name}", "name": name, "email": f"{name}@example.com"})
    c.github_finish(post_body=f"id_token={claims}&providerId=github.com")
    return c


def wait(fn, what, timeout=20):
    t = time.time()
    while time.time() - t < timeout:
        v = fn()
        if v:
            return v
        time.sleep(0.5)
    ok(False, f"timed out waiting for {what}")


def fails(fn, needle=""):
    try:
        fn()
        return False
    except C.CommunityError as e:
        return needle.lower() in str(e).lower()


# reset + small thresholds so a handful of test users can decide
for coll in ("submissions", "users", "reports", "admins"):
    try:
        urllib.request.urlopen(urllib.request.Request(
            f"http://{EMU}:8080/emulator/v1/projects/{PROJECT}/databases/(default)/documents", method="DELETE"))
    except Exception:
        pass
owner("PATCH", "/config/community", {"fields": {"verifyAbove": {"integerValue": "2"}, "rejectBelow": {"integerValue": "-2"},
                                                "pendingDays": {"integerValue": "30"}, "reportsToFlag": {"integerValue": "2"},
                                                "maxSubmissionsPerDay": {"integerValue": "25"}}})

# 1. sign-in
alice, bob, carol, dave, frank = (github_user(n) for n in ("alice", "bob", "carol", "dave", "frank"))
ok(alice.signed_in() and alice.status()["provider"] == "github", "GitHub sign-in (Firebase signInWithIdp) works")
prof = owner("GET", f"/users/{alice.auth['uid']}")
ok(prof["fields"]["name"]["stringValue"] == "alice", "a profile is created at first sign-in")
eve = client()
eve.login = {"provider": "stackoverflow", "state": "s1", "redirect": "http://localhost:47800/api/community/so_callback",
             "status": "waiting"}
eve.stackoverflow_callback("test:4242:Eve", "s1")
ok(eve.auth["uid"] == "so:4242" and eve.auth["name"] == "Eve", "Stack Overflow sign-in (Cloud Function + custom token) works")
ok(fails(lambda: eve.stackoverflow_callback("test:1:X", "forged"), "not from NetWarden"), "a forged Stack Overflow callback is refused")

# 2. submissions
r = alice.submit("https://WWW.Evil-Test.example/login?x=1", category="phishing", description="fake bank login")
ok(r["type"] == "url" and r["value"] == "http://evil-test.example/login?x=1".replace("http:", "https:"), f"normalised: {r['value']}")
d1 = alice.submit("evil-test.example", category="phishing")
sub = wait(lambda: (alice.get(d1["id"]) or {}).get("authorName") and alice.get(d1["id"]), "the function to process the submission")
ok(sub["status"] == "pending" and sub["authorName"] == "alice", "a submission starts pending, author filled in by the function")
ok(fails(lambda: bob.submit("www.EVIL-test.example."), "already submitted"), "duplicates are merged (same id), with a clear message")
anon = client()
ok(fails(lambda: anon.list("pending"), "sign in"), "pending submissions need an account")

# 3. rules: no faking
ok(fails(lambda: bob._commit([{"update": {"name": bob._doc_name(f"submissions/{d1['id']}"), "fields": {"score": C.enc(500)}},
                               "updateMask": {"fieldPaths": ["score"]}}]), "not allowed"), "clients can't change a score")
ok(fails(lambda: alice.vote(d1["id"], 1), "not allowed"), "you can't vote on your own submission")
ok(fails(lambda: bob._commit([{"update": {"name": bob._doc_name(f"submissions/{d1['id']}/votes/{alice.auth['uid']}"),
                                          "fields": {"value": C.enc(1)}},
                               "updateTransforms": [{"fieldPath": "at", "setToServerValue": "REQUEST_TIME"}]}]), "not allowed"),
   "you can't vote in someone else's name")
ok(fails(lambda: bob._commit([{"update": {"name": bob._doc_name(f"submissions/{d1['id']}/votes/{bob.auth['uid']}"),
                                          "fields": {"value": C.enc(5)}},
                               "updateTransforms": [{"fieldPath": "at", "setToServerValue": "REQUEST_TIME"}]}]), "not allowed"),
   "a vote can only be +1 or -1")

# 4. voting: up to verified
bob.vote(d1["id"], 1)
carol.vote(d1["id"], 1)
dave.vote(d1["id"], -1)
dave.vote(d1["id"], 1)          # changed his mind: counted once
s = wait(lambda: (lambda x: x if x and x.get("score") == 3 else None)(alice.get(d1["id"])), "score 3")
ok(s["status"] == "verified" and s["up"] == 3 and s["down"] == 0, f"3 net votes > 2 -> verified ({s['status']}, {s['reason']})")
ok(fails(lambda: frank.vote(d1["id"], -1), "not allowed"), "no voting once decided")
ok(any(x["id"] == d1["id"] for x in anon.list("verified")), "verified entries are visible without an account")
mine = bob.list("pending")
ok(all(x["id"] != d1["id"] for x in mine), "it left the pending list")

# 5. voting down: rejected
d2 = bob.submit("203.0.113.7", category="botnet")
wait(lambda: (alice.get(d2["id"]) or {}).get("authorName") is not None, "processing")
for v in (alice, carol, dave):
    v.vote(d2["id"], -1)
s = wait(lambda: (lambda x: x if x and x.get("status") == "rejected" else None)(alice.get(d2["id"])), "rejection")
ok(s["score"] == -3, f"-3 net votes < -2 -> rejected ({s['reason']})")
pend = carol.list("pending")
d3 = carol.submit("45.33.32.9/24", category="malware")       # stored as the range 45.33.32.0/24
pend = alice.list("pending")
ok(any(x["id"] == d3["id"] and x["myVote"] == 0 for x in pend), "pending list shows your vote")
alice.vote(d3["id"], 1)
ok(next(x for x in alice.list("pending") if x["id"] == d3["id"])["myVote"] == 1, "...and remembers it")

# 6. reports, admin, ban
frank.report("submission", d3["id"], "wrong", "this is my company's range", label="45.33.32.0/24")
dave.report("user", carol.auth["uid"], "spam", label="carol")
ok(fails(lambda: bob.admin_reports(), "not allowed"), "only admins can read reports")
owner("PATCH", f"/admins/{alice.auth['uid']}", {"fields": {"note": {"stringValue": "test admin"}}})
alice.auth["admin"] = alice._is_admin()
ok(alice.status()["admin"], "admin role comes from the admins collection")
reps = alice.admin_reports()
ok(len(reps) == 2, f"admin sees the open reports ({len(reps)})")
ok(fails(lambda: bob.admin_action("ban", userId=carol.auth["uid"]), "admins only"), "non-admins can't ban")
urep = next(x for x in reps if x["kind"] == "user")
alice.admin_action("ban", userId=carol.auth["uid"], reportId=urep["id"])
ok(fails(lambda: carol.submit("banned-user-test.example"), "not allowed"), "a banned user can't submit")
ok(fails(lambda: carol.vote(d1["id"], 1), "not allowed"), "...or vote")
ok(len(alice.admin_reports()) == 1, "the handled report left the queue")
srep = alice.admin_reports()[0]
alice.admin_action("dismiss", reportId=srep["id"])
ok(not alice.admin_reports(), "dismissed")

# 7. expiry of old pending submissions
old = C.doc_id("domain", "old-pending.example")
owner("PATCH", f"/submissions/{old}", {"fields": {
    "type": {"stringValue": "domain"}, "value": {"stringValue": "old-pending.example"}, "category": {"stringValue": "scam"},
    "status": {"stringValue": "pending"}, "score": {"integerValue": "1"}, "authorUid": {"stringValue": "x"},
    "createdAt": {"timestampValue": "2020-01-01T00:00:00Z"}}})
res = alice.call("adminExpireNow", {})
s = alice.get(old)
ok(res["expired"] >= 1 and s["status"] == "rejected" and "30 days" in s["reason"], f"expired: {s['reason']}")

# 8. sync into the watchlist
from netwarden.threats import Threats  # noqa: E402
bob.engine.settings.update(threat_watch=True)
bob.sync()
ok(any(x["value"] == "evil-test.example" for x in bob.cache["verified"]) and
   any(x["value"] == "45.33.32.0/24" for x in bob.cache["pending"]), "sync gets verified + (opted-in) pending")
bob.engine.threats = th = Threats(bob.engine, bob.dir)
th.reload()
m = th.match_host("login.evil-test.example")
ok(m and th._feed_cat(m[1]) == "community", f"verified site matches: {th._feed_name(m[1])}")
m = th.match_ip("45.33.32.77")
ok(m and th._feed_cat(m[1]) == "community_pending" and not th.block_for("community_pending"),
   "pending range matches as unverified and is never blocked")
ok(th.warn_for("community_pending"), "pending warnings are on when opted in")
bob.engine.settings["community_pending_warn"] = False
ok(not th.warn_for("community_pending"), "...and off otherwise")

# 9. same normalisation in the app and on the server
samples = [("domain", "WWW.Example.COM."), ("domain", "https://sub.example.org:8443/x"), ("domain", "*.ads.example.net"),
           ("ip", "203.0.113.007"), ("ip", "203.0.113.9/24"), ("ip", "2001:DB8:0:0::1"), ("ip", "8.8.8.8/32"),
           ("url", "HTTPS://Example.com/Path/?q=1"), ("url", "example.com"), ("url", "http://[2001:db8::1]:8080/a"),
           ("hash", "A" * 64), ("domain", "not a domain")]
node = ROOT / "tools" / "node" / "node.exe"
js = ("const n=require('./backend/functions/normalize.js');const s=JSON.parse(process.argv[1]);"
      "console.log(JSON.stringify(s.map(([t,v])=>n.normalize(t,v))))")
out = json.loads(subprocess.run([str(node), "-e", js, json.dumps(samples)], cwd=ROOT, capture_output=True, text=True).stdout)
py = [C.normalize(t, v) for t, v in samples]
for (t, v), a, b in zip(samples, py, out):
    ok(a == b, f"{t} {v!r}: app {a!r} == server {b!r}")
print("all community tests passed")
