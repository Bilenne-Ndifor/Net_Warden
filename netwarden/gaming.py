"""Gaming mode: keep online games smooth and uninterrupted.

Never automatic: you switch it on yourself (window, tray), or it starts with programs you choose
(e.g. your game) and ends a minute after that program closes. While it's on:
- NetWarden holds its pop-ups and shows a summary afterwards. Dangerous sites are still blocked, just
  without asking (stop-and-ask can't wait for an answer mid-game).
- Bandwidth hogs are paused: cloud sync and auto-updaters (OneDrive, Dropbox, Google Drive, Edge / Chrome /
  Adobe updaters...), editable in settings. They get a normal timed block, so a crash can't leave them off.
- The game gets priority: "above normal" CPU priority, the high-performance power plan, and its network
  packets are marked as gaming traffic (DSCP 46) for routers that prioritise it.
- NetWarden postpones its own background work (list downloads, update checks, community sync).
- A ping meter (to your router and the internet) shows lag spikes while you play.
Everything is undone when gaming mode ends; leftovers are cleaned up at the next start after a crash.
"""
from __future__ import annotations

import ctypes
import json
import logging
import os
import socket
import statistics
import subprocess
import threading
import time
from collections import deque

log = logging.getLogger("netwarden")
CREATE_NO_WINDOW = 0x08000000
HIGH_PERF = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c"
ULTIMATE = "e9a42b02-d5df-448d-aa00-03f14749eb61"

# folders games are installed in (any program inside counts as a game, except the launchers themselves)
GAME_DIRS = ["\\steamapps\\common\\", "\\epic games\\", "\\riot games\\", "\\battle.net\\", "\\blizzard\\",
             "\\xboxgames\\", "\\windowsapps\\microsoft.gaming", "\\ea games\\", "\\electronic arts\\",
             "\\ubisoft game launcher\\games\\", "\\gog galaxy\\games\\", "\\gog games\\", "\\rockstar games\\",
             "\\games\\", "\\wargaming.net\\", "\\bethesda.net launcher\\games\\", "\\origin games\\"]
LAUNCHERS = {"steam.exe", "steamwebhelper.exe", "epicgameslauncher.exe", "epicwebhelper.exe", "riotclientservices.exe",
             "riotclientux.exe", "riotclientuxrender.exe", "battle.net.exe", "agent.exe", "eadesktop.exe",
             "eabackgroundservice.exe", "upc.exe", "ubisoftconnect.exe", "galaxyclient.exe", "rockstarservice.exe",
             "launcher.exe", "crashreporter.exe", "unitycrashhandler64.exe", "crashpad_handler.exe",
             "easyanticheat.exe", "easyanticheat_eos.exe", "beservice.exe", "vgc.exe", "vgtray.exe", "unins000.exe",
             "setup.exe", "redist.exe", "vc_redist.x64.exe", "dxsetup.exe", "uninstall.exe"}
# download servers of game launchers and Windows Update: their big downloads are the classic lag source.
# Only these servers are blocked, never the launchers themselves (games need them for sign-in and friends).
# (Hosts on shared networks such as Cloudflare, Fastly or Akamai are left out on purpose: blocking their
# addresses would also cut off unrelated sites, possibly the game itself.)
DOWNLOAD_SERVERS = [
    "*.steamcontent.com",                                                                   # Steam
    "download.epicgames.com", "download2.epicgames.com", "download3.epicgames.com", "download4.epicgames.com",
    "level3.blizzard.com", "us.cdn.blizzard.com",
    "eu.cdn.blizzard.com", "kr.cdn.blizzard.com",                                            # Battle.net
    "assets1.xboxlive.com", "assets2.xboxlive.com", "xvcf1.xboxlive.com", "xvcf2.xboxlive.com",  # Xbox / Store
    "*.dl.delivery.mp.microsoft.com", "dl.delivery.mp.microsoft.com", "*.do.dsp.mp.microsoft.com",  # Windows Update
    "download.dm.origin.com",                                                               # EA
    "cdn.gog.com",                                                                          # GOG
    "uplaypc-s-ubisoft.cdn.ubi.com",                                                         # Ubisoft
]
DEFAULT_PAUSE = ["onedrive.exe", "dropbox.exe", "googledrivefs.exe", "box.exe", "megasync.exe", "icloudDrive.exe",
                 "microsoftedgeupdate.exe", "googleupdate.exe", "updater.exe", "adobearm.exe", "armsvc.exe",
                 "teamsupdate.exe", "update.exe"]


def _run(args, timeout=20):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout, creationflags=CREATE_NO_WINDOW,
                           errors="replace")
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except Exception as e:  # noqa: BLE001
        return -1, str(e)


def is_game(exe: str | None) -> bool:
    if not exe:
        return False
    low = exe.lower()
    name = os.path.basename(low)
    if name in LAUNCHERS or "launcher" in name or "crash" in name or "helper" in name:
        return False
    if low.startswith(os.environ.get("SystemRoot", r"C:\Windows").lower() + os.sep):
        return False
    return any(d in low for d in GAME_DIRS)


# --------------------------------------------------------------------------- ping (ICMP echo via Windows API)
class Pinger:
    def __init__(self):
        from ctypes import wintypes
        self.ip = ctypes.WinDLL("iphlpapi")
        self.ip.IcmpCreateFile.restype = wintypes.HANDLE
        self.ip.IcmpSendEcho.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.WORD,
                                         ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD]
        self.ip.IcmpCloseHandle.argtypes = [wintypes.HANDLE]
        self.h = self.ip.IcmpCreateFile()

    def ping(self, addr: str, timeout_ms=1000):
        """-> round trip in ms, or None if lost."""
        try:
            a = int.from_bytes(socket.inet_aton(addr), "little")
        except OSError:
            return None
        data = b"NetWarden"
        reply = ctypes.create_string_buffer(64 + len(data) + 8)
        n = self.ip.IcmpSendEcho(self.h, a, data, len(data), None, reply, len(reply), timeout_ms)
        if not n:
            return None
        status = int.from_bytes(reply.raw[4:8], "little")
        rtt = int.from_bytes(reply.raw[8:12], "little")
        return float(rtt) if status == 0 else None

    def close(self):
        try:
            self.ip.IcmpCloseHandle(self.h)
        except Exception:
            pass


def default_gateway():
    rc, out = _run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                    "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1).NextHop"])
    gw = out.strip().splitlines()[-1].strip() if out.strip() else ""
    return gw if gw and gw != "0.0.0.0" else None


class Gaming:
    def __init__(self, engine, data_dir):
        self.engine = engine
        self.path = data_dir / "gaming.json"
        self.lock = threading.RLock()
        self.s = self._load()
        self.active = bool(self.s.get("active"))
        self._stop = threading.Event()
        self.ping = {"router": deque(maxlen=60), "internet": deque(maxlen=60)}
        self._pinger = None
        self._gone_since = None
        self._dismissed = set()      # trigger programs still running when you switched gaming mode off
        self.held = []               # pop-ups held while gaming (shown as a summary afterwards)

    # ------------------------------------------------------------------ state file (for crash clean-up)
    def _load(self):
        try:
            return json.loads(self.path.read_text(encoding="utf-8"))
        except Exception:
            return {}

    def _save(self):
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.s), encoding="utf-8")
        tmp.replace(self.path)

    def _set(self, key, default):
        return self.engine.settings.get(key, default)

    # ------------------------------------------------------------------ lifecycle
    def start(self):
        if self.s.get("active"):
            # NetWarden stopped while a game was running: undo the leftovers, then let detection decide again
            self.stop_mode("NetWarden restarted")
        threading.Thread(target=self._loop, daemon=True, name="gaming").start()

    def stop(self):
        self._stop.set()
        if self.active:
            self.stop_mode("NetWarden closed")

    def _loop(self):
        while not self._stop.wait(5):
            try:
                self._tick()
            except Exception:
                log.exception("gaming mode check failed")

    def _listed(self, exe):
        """Is this one of the programs the user chose to start gaming mode with?"""
        want = [x.strip().lower() for x in self._set("gaming_games", []) if x.strip()]
        low = (exe or "").lower()
        return bool(low) and any(low == w or os.path.basename(low) == w or os.path.basename(low) == w + ".exe"
                                 for w in want)

    def _running_games(self, listed_only=False):
        """{exe: [pids]}: the user's chosen programs, plus (for priority only) programs in game folders."""
        import psutil
        games = {}
        for p in psutil.process_iter(["pid", "exe"]):
            exe = p.info.get("exe")
            if exe and (self._listed(exe) or (not listed_only and is_game(exe))):
                games.setdefault(exe, []).append(p.info["pid"])
        return games

    def _tick(self):
        """Gaming mode never turns on by guessing: only by hand, or when one of the user's chosen programs
        starts. Started by a program, it ends a minute after that program closes."""
        if self.engine.sim:
            return
        if self.active:
            if self.s.get("manual"):
                self._apply_priority(self._running_games())
            else:
                trigger = self._running_games(listed_only=True)
                if trigger:
                    self._gone_since = None
                    self._apply_priority(self._running_games())
                else:
                    self._gone_since = self._gone_since or time.time()
                    if time.time() - self._gone_since > 60:
                        self.stop_mode(f"{self.s.get('game') or 'the program'} closed")
            self._measure()
        elif self._set("gaming_games", []):
            trigger = self._running_games(listed_only=True)
            self._dismissed &= set(trigger)          # once it closes, it may start gaming mode again
            fresh = [exe for exe in trigger if exe not in self._dismissed]
            if fresh:
                name = os.path.splitext(os.path.basename(fresh[0]))[0]
                self.start_mode(name, manual=False)

    # ------------------------------------------------------------------ on / off
    def start_mode(self, game="", manual=True):
        with self.lock:
            if self.active:
                return self.info()
            if self.engine.sim:
                raise ValueError("Gaming mode needs NetWarden running live (not in demo mode).")
            self.active = True
            self.held = []
            self.s = {"active": True, "manual": manual, "game": game, "started": time.time(), "rules": [],
                      "power": None, "priority": {}, "qos": []}
            self._save()
            paused = self._pause_hogs()
            self._pause_downloads()
            self._power(True)
            self._mark_game_traffic()
            if self._set("gaming_anticheat_mode", False):
                # some anti-cheats dislike network drivers: NetWarden's own capture steps aside while you play
                try:
                    self.engine.suspend_capture("gaming mode, anti-cheat friendly")
                    self.s["capture_paused"] = True
                    self._save()
                except Exception as e:  # noqa: BLE001
                    log.info("gaming mode: couldn't pause capture: %s", e)
            self.engine.log("info", f"Gaming mode on{' for ' + game if game else ''}: pop-ups held, "
                                    f"{len(paused)} background app(s) paused, game gets priority."
                            + (" Site protection is paused (anti-cheat mode)." if self.s.get("capture_paused") else ""))
        return self.info()

    def stop_mode(self, reason="you turned it off", by_user=False):
        with self.lock:
            if by_user and self.active and not self.engine.sim:
                try:
                    self._dismissed = set(self._running_games(listed_only=True))
                except Exception:
                    pass
            if not self.active and not self.s.get("active"):
                return self.info()                   # already off: keep the last session's summary
            self._stop_locked(reason)
        return self.info()

    def _stop_locked(self, reason):
        was = self.active
        self.active = False
        s = self.s
        for rid in s.get("rules", []):
            try:
                self.engine.delete_rule(rid)
            except Exception:
                pass
        for r in list(self.engine.rules):                         # also any left by a crash
            if r.get("gaming_temp"):
                try:
                    self.engine.delete_rule(r["id"])
                except Exception:
                    pass
        self._unmark_game_traffic()
        if s.get("capture_paused"):
            try:
                self.engine.resume_capture()
            except Exception:
                log.exception("gaming mode: couldn't resume capture")
        if s.get("power"):
            _run(["powercfg", "/setactive", s["power"]])
        self._restore_priority(s.get("priority", {}))
        held = len(self.held)
        self.s = {"active": False, "last": {"game": s.get("game"), "started": s.get("started"), "ended": time.time(),
                                            "held": held, "reason": reason}}
        self._save()
        for q in self.ping.values():
            q.clear()
        if was:
            self.engine.log("info", f"Gaming mode off ({reason})." + (f" {held} notification(s) were held: see the Activity list."
                                                                     if held else ""))
            self.engine.gaming_ended = {"held": list(self.held), "t": time.time()}

    # ------------------------------------------------------------------ what gaming mode changes
    def _pause_hogs(self):
        from .safety import NeedsConfirm
        names = {n.lower() for n in self._set("gaming_pause", DEFAULT_PAUSE)}
        if not names:
            return []
        seen = set()
        for a in list(self.engine.monitor.apps.values()):
            if a.exe and os.path.basename(a.exe).lower() in names and not is_game(a.exe):
                seen.add(a.exe)
        try:
            import psutil
            for p in psutil.process_iter(["exe"]):
                exe = p.info.get("exe")
                if exe and os.path.basename(exe).lower() in names and not is_game(exe):
                    seen.add(exe)
        except Exception:
            pass
        done = []
        for exe in sorted(seen):
            try:
                r = self.engine.add_rule({"type": "block", "app": exe, "direction": "both", "gaming_temp": True,
                                          "name": f"Gaming mode: pause {os.path.basename(exe)}",
                                          "expires_at": time.time() + 6 * 3600})     # fail-safe if we crash
                self.s["rules"].append(r["id"])
                done.append(os.path.basename(exe))
            except NeedsConfirm:
                pass
            except Exception as e:  # noqa: BLE001
                log.info("gaming mode: can't pause %s: %s", exe, e)
        self.s["paused"] = done
        self._save()
        return done

    def _pause_downloads(self):
        if not self._set("gaming_pause_downloads", True):
            return
        from .safety import NeedsConfirm
        try:
            r = self.engine.add_rule({"type": "block", "remote": list(DOWNLOAD_SERVERS), "direction": "out",
                                      "gaming_temp": True, "name": "Gaming mode: pause launcher & Windows Update downloads",
                                      "expires_at": time.time() + 6 * 3600})
            self.s["rules"].append(r["id"])
            self.s.setdefault("paused", []).append("launcher downloads")
            self._save()
        except NeedsConfirm:
            pass
        except Exception as e:  # noqa: BLE001
            log.info("gaming mode: can't pause downloads: %s", e)

    @staticmethod
    def plugged_in():
        """True on mains power or a desktop (no battery)."""
        try:
            import psutil
            b = psutil.sensors_battery()
            return b is None or bool(b.power_plugged)
        except Exception:
            return True

    def _power(self, on):
        if not on or not self._set("gaming_power", True):
            return
        if not self.plugged_in():
            log.info("gaming mode: on battery, keeping the current power plan")
            return
        rc, out = _run(["powercfg", "/getactivescheme"])
        cur = next((w for w in out.split() if w.count("-") == 4), None)
        if not cur or cur in (HIGH_PERF, ULTIMATE):
            return
        for scheme in (ULTIMATE, HIGH_PERF):
            if _run(["powercfg", "/setactive", scheme])[0] == 0:
                self.s["power"] = cur
                self._save()
                return

    def _apply_priority(self, games):
        if not self._set("gaming_priority", True):
            return
        import psutil
        for exe, pids in games.items():
            for pid in pids:
                if str(pid) in self.s.get("priority", {}):
                    continue
                try:
                    p = psutil.Process(pid)
                    before = p.nice()
                    if before == psutil.NORMAL_PRIORITY_CLASS:
                        p.nice(psutil.ABOVE_NORMAL_PRIORITY_CLASS)
                        self.s.setdefault("priority", {})[str(pid)] = before
                except Exception:
                    pass
        self._save()

    def _restore_priority(self, prio):
        import psutil
        for pid, before in (prio or {}).items():
            try:
                psutil.Process(int(pid)).nice(before)
            except Exception:
                pass

    def _mark_game_traffic(self):
        """Windows QoS: mark the games' packets DSCP 46 (expedited), honoured by gaming / WMM routers."""
        if not self._set("gaming_dscp", True):
            return
        # Windows applies DSCP from QoS policies on home (non-domain) PCs only with this switch
        _run(["reg", "add", r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\QoS", "/v", "Do not use NLA",
              "/t", "REG_SZ", "/d", "1", "/f"])
        games = list(self._running_games()) or []
        names = []
        for i, exe in enumerate(games[:8]):
            name = f"NetWardenGame_{i}"
            rc, _ = _run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                          f"New-NetQosPolicy -Name '{name}' -AppPathNameMatchCondition '{os.path.basename(exe)}' "
                          f"-DSCPAction 46 -IPProtocolMatchCondition Both -PolicyStore ActiveStore | Out-Null"])
            if rc == 0:
                names.append(name)
        self.s["qos"] = names
        self._save()

    def _unmark_game_traffic(self):
        _run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
              "Get-NetQosPolicy -PolicyStore ActiveStore -ErrorAction SilentlyContinue | "
              "Where-Object { $_.Name -like 'NetWardenGame_*' } | Remove-NetQosPolicy -PolicyStore ActiveStore -Confirm:$false"])

    # ------------------------------------------------------------------ ping meter
    def _measure(self):
        try:
            if self._pinger is None:
                self._pinger = Pinger()
                self._gw = default_gateway()
            if self._gw:
                self.ping["router"].append(self._pinger.ping(self._gw, 500))
            self.ping["internet"].append(self._pinger.ping("1.1.1.1", 1000))
        except Exception:
            pass

    @staticmethod
    def _stats(q):
        vals = [v for v in q if v is not None]
        if not q:
            return None
        lost = sum(1 for v in q if v is None)
        return {"last": q[-1], "avg": round(statistics.mean(vals), 1) if vals else None,
                "jitter": round(statistics.pstdev(vals), 1) if len(vals) > 1 else 0.0,
                "loss": round(100 * lost / len(q)), "samples": [v for v in list(q)[-30:]]}

    # ------------------------------------------------------------------ for other parts of NetWarden
    def quiet(self):
        """Should pop-ups and background work wait?"""
        return self.active

    def hold(self, kind, text):
        self.held.append({"t": time.time(), "kind": kind, "text": text})

    def info(self):
        s = self.s
        return {"active": self.active, "capture_paused": bool(s.get("capture_paused")), "game": s.get("game"), "manual": s.get("manual"), "started": s.get("started"),
                "paused": s.get("paused", []), "held": len(self.held), "held_items": self.held[-50:], "last": s.get("last"),
                "ping": {"router": self._stats(self.ping["router"]), "internet": self._stats(self.ping["internet"])},
                "available": not self.engine.sim and self.engine.admin}
