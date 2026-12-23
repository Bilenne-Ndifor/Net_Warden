"""Watchlist regression tests (no admin rights or network needed).

    python tests/test_watchlist.py          (from the repository root)
"""
import pathlib
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from netwarden.threats import Threats  # noqa: E402

ok = lambda c, m: print(("PASS " if c else "FAIL ") + m) or (c or sys.exit(1))  # noqa: E731


class D:
    listeners = []
    ip2host = {}


class Src:
    dns = D()


class L:
    mode = "off"


class E:
    settings = {}
    rules = []
    admin = True
    sim = False
    lockdown = L()
    src = Src()

    def log(self, k, m):
        pass


class FakeGate:
    def __init__(self):
        self.sent = []

    def send(self, p):
        self.sent.append(p)


class FakeCommunity:
    cache = {"verified": [{"type": "domain", "value": "bad-community.example", "category": "ransomware"},
                          {"type": "hash", "value": "a" * 64, "category": "malware"},
                          {"type": "ip", "value": "45.33.32.0/24", "category": "botnet"}],
             "pending": [{"type": "domain", "value": "maybe-bad.example", "category": "scam"}]}


e = E()
e.community = FakeCommunity()
t = Threats(e, pathlib.Path(tempfile.mkdtemp()))
t.meta["custom"] = [{"value": "evil-test.example", "note": "", "added": 0},
                    {"value": "203.0.113.0/24", "note": "", "added": 0}]
t.reload()

# your own watchlist (domains + IP ranges)
ok(t.match_host("www.evil-test.example")[1] == "custom", "own watchlist: domain and subdomains")
ok(t.match_ip("45.33.32.77")[1].startswith("community:"), "community verified IP range matches")
ok(t.match_host("bad-community.example") and t._feed_cat(t.match_host("bad-community.example")[1]) == "community",
   "community verified domain matches")
ok(t._feed_cat(t.match_host("maybe-bad.example")[1]) == "community_pending", "community pending domain is marked unverified")
ok(not t.block_for("community_pending") and not t.ask_first("community_pending"), "pending never blocks or holds")
ok(t.match_hash("A" * 64), "community file fingerprints match (case-insensitive)")
ok(t.check("a" * 64)["listed"], "Check a link accepts a fingerprint")
ok(t.check("https://google.com")["listed"] is False, "big platforms are never flagged")

# stop-and-ask hold logic
t.gate = FakeGate()
ok(t.gate_decide("dns", ("good.example.org", ["1.2.3.4"]), "p0") == "pass", "unlisted site passes")
ok(t.gate_decide("dns", ("www.evil-test.example", ["6.6.6.6"]), "p1") == "hold", "listed site is held")
ok(t.gate_decide("syn", "6.6.6.6", "s1") == "hold", "connection to its address is held")
h = t.pending()[0]
t.decide(h["id"], "continue")
ok(t.gate.sent == ["p1"], "Continue re-sends the held answer")
ok(t.gate_decide("dns", ("evil-test.example", ["6.6.6.6"]), "p2") == "pass", "after Continue it passes")
t.session_allow.clear()
t.gate_decide("dns", ("evil-test.example", ["6.6.6.6"]), "p3")
t.decide(t.pending()[0]["id"], "leave")
ok(t.gate_decide("dns", ("evil-test.example", ["6.6.6.6"]), "p4") == "drop", "after Leave it is dropped")
print("all watchlist tests passed")
