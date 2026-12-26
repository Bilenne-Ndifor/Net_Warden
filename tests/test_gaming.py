"""Gaming mode tests (no admin rights needed; Windows-changing calls are stubbed).

    python tests/test_gaming.py          (from the repository root)
"""
import pathlib
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from netwarden import gaming as G  # noqa: E402
from netwarden.threats import Threats  # noqa: E402

ok = lambda c, m: print(("PASS " if c else "FAIL ") + m) or (c or sys.exit(1))  # noqa: E731

# 1. recognising games
for exe, want in [(r"C:\Program Files (x86)\Steam\steamapps\common\Counter-Strike Global Offensive\game\bin\win64\cs2.exe", True),
                  (r"D:\Epic Games\Fortnite\FortniteGame\Binaries\Win64\FortniteClient-Win64-Shipping.exe", True),
                  (r"C:\Riot Games\VALORANT\live\VALORANT.exe", True),
                  (r"Z:\games\Bloodborne\bbport-windows\bloodborne.exe", True),
                  (r"C:\Program Files (x86)\Steam\steam.exe", False),
                  (r"C:\Program Files\Epic Games\Launcher\Portal\Binaries\Win64\EpicGamesLauncher.exe", False),
                  (r"C:\Program Files (x86)\Steam\steamapps\common\X\UnityCrashHandler64.exe", False),
                  (r"C:\Windows\System32\notepad.exe", False),
                  (r"C:\Users\me\Documents\My Games\notes.exe", False)]:
    ok(G.is_game(exe) == want, f"{'game' if want else 'not a game'}: {exe.split(chr(92))[-1]}")


# 2. a session: hogs paused, everything undone at the end, crash leftovers cleaned
class Mon:
    apps = {}


class L:
    mode = "off"


class E:
    sim = False
    admin = True
    monitor = Mon()
    lockdown = L()

    def __init__(self):
        self.settings = {"gaming_pause": ["fakesync.exe"], "gaming_power": False, "gaming_dscp": False,
                         "gaming_priority": False, "gaming_auto": True}
        self.rules = []
        self.logs = []

    def add_rule(self, r):
        r = dict(r, id=f"r{len(self.rules)}")
        self.rules.append(r)
        return r

    def delete_rule(self, rid):
        self.rules[:] = [r for r in self.rules if r["id"] != rid]

    def log(self, k, m):
        self.logs.append(m)


class FakeApp:
    def __init__(self, exe):
        self.exe = exe


G._run = lambda args, timeout=20: (0, "")             # powercfg / PowerShell: not touched in tests
e = E()
e.monitor.apps = {"x": FakeApp(r"C:\Users\me\AppData\Local\FakeSync\fakesync.exe")}
d = pathlib.Path(tempfile.mkdtemp())
g = G.Gaming(e, d)
g.start_mode("TestGame", manual=True)
ok(g.active and any(r.get("gaming_temp") and r["app"].endswith("fakesync.exe") for r in e.rules),
   "background sync app is paused while gaming")
ok(all(r.get("expires_at") for r in e.rules if r.get("gaming_temp")), "the pause has a fail-safe end time")
g.hold("permission", "Foo wants to connect")
g.stop_mode("test")
ok(not g.active and not any(r.get("gaming_temp") for r in e.rules), "ending gaming mode removes the pause")
ok(g.info()["last"]["held"] == 1 and e.gaming_ended["held"], "held notifications are summarised afterwards")

e2 = E()
e2.rules = [{"id": "old", "gaming_temp": True, "name": "Gaming mode: pause x"}]
(d / "gaming.json").write_text('{"active": true, "rules": ["old"], "power": null, "priority": {}}')
g2 = G.Gaming(e2, d)
g2.stop_mode("NetWarden restarted")
ok(not e2.rules, "leftovers from a crash are cleaned up at the next start")

# 2a. anti-cheat friendly + launcher downloads + power plan only on mains
calls = []
e4 = E()
e4.settings.update(gaming_anticheat_mode=True, gaming_pause_downloads=True, gaming_power=True)
e4.suspend_capture = lambda why: calls.append("suspend")
e4.resume_capture = lambda: calls.append("resume")
g4 = G.Gaming(e4, pathlib.Path(tempfile.mkdtemp()))
G.Gaming.plugged_in = staticmethod(lambda: False)
seen_power = []
G._run = lambda args, timeout=20: (seen_power.append(args) if args and args[0] == "powercfg" else None) or (0, "")
g4.start_mode("Game", manual=True)
dl = [r for r in e4.rules if r.get("gaming_temp") and r.get("remote")]
ok(calls == ["suspend"], "anti-cheat friendly: packet capture is paused while gaming")
ok(dl and "*.steamcontent.com" in dl[0]["remote"] and not dl[0].get("app"),
   "launcher download servers are blocked (not the launchers themselves)")
ok(not seen_power, "on battery the power plan is left alone")
g4.stop_mode("test")
ok(calls == ["suspend", "resume"] and not any(r.get("gaming_temp") for r in e4.rules),
   "ending gaming mode resumes capture and lifts the download block")
G.Gaming.plugged_in = staticmethod(lambda: True)
G._run = lambda args, timeout=20: (0, "")

# 2b. never automatic: only by hand, or with a program the user chose
class FakeProc:
    def __init__(self, pid, exe):
        self.info = {"pid": pid, "exe": exe}


import psutil  # noqa: E402
running = []
real_iter = psutil.process_iter
psutil.process_iter = lambda attrs=None: list(running)
e3 = E()
g3 = G.Gaming(e3, pathlib.Path(tempfile.mkdtemp()))
g3._measure = lambda: None
running[:] = [FakeProc(10, r"C:\Program Files (x86)\Steam\steamapps\common\Game\game.exe")]
g3._tick()
ok(not g3.active, "a game in a game folder does NOT start gaming mode by itself")
e3.settings["gaming_games"] = ["VALORANT.exe"]
g3._tick()
ok(not g3.active, "...nor does any program that isn't on your list")
running.append(FakeProc(11, r"C:\Riot Games\VALORANT\live\VALORANT.exe"))
g3._tick()
ok(g3.active and not g3.s["manual"] and g3.s["game"] == "VALORANT", "a program on your list starts gaming mode")
running[:] = []
g3._tick()
ok(g3.active, "it stays on briefly after the program closes (e.g. a launcher restart)")
g3._gone_since = time.time() - 61
g3._tick()
ok(not g3.active, "...and ends a minute after the program closed")
g3.start_mode("", manual=True)
g3._gone_since = time.time() - 600
g3._tick()
ok(g3.active, "switched on by hand, it stays on until you switch it off")
g3.stop_mode("test")
psutil.process_iter = real_iter

# 2c. switching it off while the trigger program still runs: it stays off until that program restarts
psutil.process_iter = lambda attrs=None: list(running)
e5 = E()
e5.settings["gaming_games"] = ["VALORANT.exe"]
g5 = G.Gaming(e5, pathlib.Path(tempfile.mkdtemp()))
g5._measure = lambda: None
running[:] = [FakeProc(11, r"C:\Riot Games\VALORANT\live\VALORANT.exe")]
g5._tick()
g5.stop_mode("you turned it off", by_user=True)
g5._tick()
ok(not g5.active, "switched off by you, it does not switch straight back on")
g5.hold("k", "t")
before = g5.info()["last"]
g5.stop_mode("again")
ok(g5.info()["last"] == before, "stopping twice keeps the session summary")
running[:] = []
g5._tick()
running[:] = [FakeProc(12, r"C:\Riot Games\VALORANT\live\VALORANT.exe")]
g5._tick()
ok(g5.active, "after the program restarts, it starts gaming mode again")
g5.stop_mode("test")
psutil.process_iter = real_iter

# 2d. site protection stays on by default; the download list has no shared-network hosts
from netwarden.engine import DEFAULT_SETTINGS  # noqa: E402
ok(DEFAULT_SETTINGS["gaming_anticheat_mode"] is False, "packet capture (site blocking) stays on unless you opt out")
ok(not any(x in h for h in G.DOWNLOAD_SERVERS for x in ("cloudflare", "akamai", "fastly")),
   "no shared-CDN hosts are blocked while gaming")

# 3. stop-and-ask can't wait for an answer mid-game: dangerous sites are blocked instead
class D:
    listeners = []
    ip2host = {}


class Src:
    dns = D()


class TE(E):
    src = Src()


te = TE()
te.gaming = type("Gm", (), {"active": True})()
t = Threats(te, pathlib.Path(tempfile.mkdtemp()))
t.meta["custom"] = [{"value": "evil-test.example", "note": "", "added": 0}]
t.reload()
t.gate = type("FG", (), {"send": lambda self, p: None})()
ok(t.gate_decide("dns", ("evil-test.example", ["6.6.6.6"]), "p") == "drop" and not t.pending(),
   "during gaming a dangerous site is blocked without a pop-up")
ok(any(h.get("note") == "blocked during gaming mode" for h in t.hits), "...and listed for afterwards")
te.gaming.active = False
t.session_deny.clear()
ok(t.gate_decide("dns", ("evil-test.example", ["6.6.6.6"]), "p2") == "hold", "outside gaming mode it asks as usual")

# 4. the ping meter uses Windows' ICMP API
p = G.Pinger()
r = p.ping("127.0.0.1")
p.close()
ok(r is not None and r < 50, f"ping to this PC works ({r} ms)")
st = G.Gaming._stats(__import__("collections").deque([10.0, 12.0, None, 11.0]))
ok(st["loss"] == 25 and st["avg"] == 11.0 and st["jitter"] > 0, f"ping stats: {st['avg']} ms, ±{st['jitter']}, {st['loss']}% lost")
print("all gaming tests passed")
