"""Unusual activity: large file transfers, remote access and heavy resource use.

Every 10 seconds NetWarden looks at
- data per app over the last 10 minutes: a large upload can be files leaving the PC; it is marked
  *remote-initiated* when another computer connected in to that app (file sharing, Remote Desktop, SSH...),
- inbound sessions on remote-access ports and remote-control apps that are streaming,
- CPU and disk use per process: sustained heavy use (e.g. a hidden crypto-miner), with a lower bar for
  programs started from outside the PC (remote desktop sessions, WMI / PsExec / WinRM / SSH).
Each finding is flagged once (per app and kind) per 30 minutes.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import threading
import time
from collections import deque

log = logging.getLogger("netwarden")

MB = 1024 * 1024
WINDOW = 600            # seconds for the transfer totals
REPEAT = 1800           # don't flag the same thing again for 30 minutes

REMOTE_PORTS = {3389: "Remote Desktop", 5900: "VNC", 5901: "VNC", 5902: "VNC", 22: "SSH",
                445: "Windows file sharing", 139: "Windows file sharing", 5985: "PowerShell remoting",
                5986: "PowerShell remoting", 21: "FTP", 3283: "Apple Remote Desktop"}
REMOTE_APPS = {"anydesk.exe": "AnyDesk", "teamviewer.exe": "TeamViewer", "teamviewer_service.exe": "TeamViewer",
               "rustdesk.exe": "RustDesk", "remoting_host.exe": "Chrome Remote Desktop",
               "screenconnect.clientservice.exe": "ScreenConnect", "srstreamer.exe": "Splashtop",
               "splashtopstreamer.exe": "Splashtop", "winvnc.exe": "VNC", "tvnserver.exe": "TightVNC",
               "vncserver.exe": "VNC", "parsecd.exe": "Parsec", "quickassist.exe": "Quick Assist"}
# programs that start other programs on behalf of someone elsewhere
REMOTE_PARENTS = {"wmiprvse.exe", "winrshost.exe", "wsmprovhost.exe", "psexesvc.exe", "paexec.exe", "sshd.exe",
                  "rdpinit.exe", "rdpclip.exe"} | set(REMOTE_APPS)
SKIP_PROCS = {"system idle process", "idle", "memory compression", "registry"}


def _lan(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def _session_of(pid: int):
    try:
        import ctypes
        sid = ctypes.c_ulong()
        if ctypes.windll.kernel32.ProcessIdToSessionId(pid, ctypes.byref(sid)):
            return sid.value
    except Exception:
        pass
    return None


def _console_session():
    try:
        import ctypes
        return ctypes.windll.kernel32.WTSGetActiveConsoleSessionId()
    except Exception:
        return None


class Watchdog:
    def __init__(self, engine, data_dir):
        self.engine = engine
        self.path = data_dir / "watchdog.json"
        self.state = {"ignored": []}
        try:
            if self.path.exists():
                self.state.update(json.loads(self.path.read_text(encoding="utf-8")))
        except Exception:
            pass
        self.flags = deque(maxlen=200)
        self.alerts = deque(maxlen=20)
        self._hist: dict[str, deque] = {}
        self._last: dict[tuple, float] = {}
        self._procs: dict[int, object] = {}
        self._io: dict[int, int] = {}
        self._hot: dict[tuple, int] = {}
        self._stop = threading.Event()
        self.inbound: dict[int, list] = {}      # pid -> [(local_port, remote_ip)]

    def _s(self, k, d):
        return self.engine.settings.get(k, d)

    def start(self):
        threading.Thread(target=self._loop, daemon=True, name="watchdog").start()

    def stop(self):
        self._stop.set()

    def _loop(self):
        while not self._stop.wait(10):
            if not self._s("watch_activity", True):
                continue
            try:
                self.tick()
            except Exception:
                log.exception("activity watch failed")

    # ------------------------------------------------------------------ helpers
    def _ignored(self, name):
        return (name or "").lower() in self.state["ignored"]

    def ignore(self, name):
        n = (name or "").lower()
        if n and n not in self.state["ignored"]:
            self.state["ignored"].append(n)
            self.path.write_text(json.dumps(self.state), encoding="utf-8")

    def unignore(self, name):
        self.state["ignored"] = [x for x in self.state["ignored"] if x != (name or "").lower()]
        self.path.write_text(json.dumps(self.state), encoding="utf-8")

    def _flag(self, key, kind, title, detail, app=None, exe=None, remote=False, peer=None, severity="warn"):
        t = time.time()
        if t - self._last.get(key, 0) < REPEAT:
            return
        self._last[key] = t
        f = {"id": f"a{int(t * 1000):x}{len(self.flags)}", "t": t, "kind": kind, "title": title, "detail": detail,
             "app": app, "exe": exe, "remote": remote, "peer": peer, "severity": "high" if remote else severity}
        self.flags.appendleft(f)
        self.alerts.append(f)
        self.engine.log("alert", f"{title} {detail}")

    # ------------------------------------------------------------------ one pass
    def tick(self):
        t = time.time()
        if not self.engine.sim:
            self._scan_inbound()
            if self._s("watch_remote", True):
                self._remote_sessions()
        self._transfers(t)
        if not self.engine.sim:
            self._resources()

    def _scan_inbound(self):
        """Established connections that another computer opened to a listening port on this PC."""
        import psutil
        listen, est = {}, []
        try:
            conns = psutil.net_connections(kind="tcp")
        except Exception:
            return
        for c in conns:
            if not c.pid or not c.laddr:
                continue
            if c.status == "LISTEN":
                listen.setdefault(c.pid, set()).add(c.laddr.port)
            elif c.status == "ESTABLISHED" and c.raddr and c.raddr.ip not in ("127.0.0.1", "::1"):
                est.append(c)
        inbound = {}
        for c in est:
            if c.laddr.port in listen.get(c.pid, ()):
                inbound.setdefault(c.pid, []).append((c.laddr.port, c.raddr.ip))
        self.inbound = inbound

    def _remote_sessions(self):
        for pid, peers in self.inbound.items():
            for lport, rip in peers:
                svc = REMOTE_PORTS.get(lport)
                if not svc:
                    continue
                where = "on your local network" if _lan(rip) else "from the internet"
                self._flag(("remote", rip, svc), "remote", f"Remote access: {rip} is connected to this PC via {svc}.",
                           f"The connection came {where}. If you didn't expect this, disconnect the network and "
                           f"change your passwords.", app=svc, remote=True, peer=rip)
        # remote-control apps: only when they are actually streaming (a session is open)
        for a in list(self.engine.monitor.apps.values()):
            name = (a.name or "").lower()
            if name in REMOTE_APPS and a.rate_up > 150 * 1024 and not self._ignored(name):
                self._flag(("remote-app", name), "remote", f"{REMOTE_APPS[name]} is sharing this PC's screen.",
                           f"It's sending {a.rate_up / MB:.1f} MB/s, which means someone is connected to a remote "
                           f"session. If that isn't you or someone you invited, close {REMOTE_APPS[name]}.",
                           app=a.friendly, exe=a.exe, remote=True)

    def _transfers(self, t):
        up_lim = max(1, int(self._s("watch_upload_mb", 200))) * MB
        down_lim = max(1, int(self._s("watch_download_mb", 2000))) * MB
        mon = self.engine.monitor
        for key, a in list(mon.apps.items()):
            h = self._hist.setdefault(key, deque())
            h.append((t, a.up, a.down))
            while h and t - h[0][0] > WINDOW:
                h.popleft()
            if len(h) < 2 or self._ignored(a.name):
                continue
            du, dd = h[-1][1] - h[0][1], h[-1][2] - h[0][2]
            mins = max(1, round((h[-1][0] - h[0][0]) / 60))
            peers = [rip for pid in a.pids for _lp, rip in self.inbound.get(pid, [])]
            remote = bool(peers)
            by = f" to {peers[0]}, which connected in to this PC" if remote else ""
            if du >= up_lim:
                what = "files are being copied off this PC" if remote else "this could be files or backups leaving the PC"
                self._flag(("up", key), "transfer", f"Large upload: {a.friendly} sent {du / MB:,.0f} MB in {mins} min{by}.",
                           f"Check that you expected this: {what}.", app=a.friendly, exe=a.exe, remote=remote,
                           peer=peers[0] if peers else None)
            if dd >= down_lim:
                self._flag(("down", key), "transfer", f"Large download: {a.friendly} received {dd / MB:,.0f} MB in {mins} min"
                           + (f" from {peers[0]}, which connected in to this PC." if remote else "."),
                           "Usually updates or games; flagged so you know." if not remote else
                           "Another computer is pushing data to this PC.", app=a.friendly, exe=a.exe, remote=remote,
                           peer=peers[0] if peers else None, severity="info")
        for k in list(self._hist):
            if k not in mon.apps:
                del self._hist[k]

    def _resources(self):
        import psutil
        ncpu = psutil.cpu_count() or 1
        cpu_lim = max(5, int(self._s("watch_cpu_pct", 50)))
        console = _console_session()
        me = os.getpid()
        seen = set()
        for p in psutil.process_iter(["pid", "name", "exe", "ppid"]):
            pid = p.info["pid"]
            name = (p.info["name"] or "").lower()
            if pid in (0, 4, me) or name in SKIP_PROCS or self._ignored(name):
                continue
            seen.add(pid)
            proc = self._procs.get(pid)
            if proc is None:
                self._procs[pid] = p
                try:
                    p.cpu_percent(None)            # first call only primes the counter
                    self._io[pid] = sum(p.io_counters()[2:4])
                except Exception:
                    pass
                continue
            try:
                cpu = proc.cpu_percent(None) / ncpu
                io = sum(proc.io_counters()[2:4])
            except Exception:
                continue
            disk = (io - self._io.get(pid, io)) / 10 / MB          # MB/s over the 10 s tick
            self._io[pid] = io
            origin = self._remote_origin(proc, pid, console)
            lim = cpu_lim / 2 if origin else cpu_lim
            need = 3 if origin else 12                             # 30 s remote, 2 min otherwise
            k = ("cpu", pid)
            self._hot[k] = self._hot.get(k, 0) + 1 if cpu >= lim else 0
            if self._hot[k] >= need:
                self._flag(("cpu", name, bool(origin)), "cpu",
                           f"Heavy CPU use: {p.info['name']} has used {cpu:.0f}% of the processor for "
                           f"{self._hot[k] * 10 // 60 or 1} min" + (f", started {origin}." if origin else "."),
                           "Hidden crypto-miners and malware often look like this." if origin else
                           "Fine if you're gaming, rendering or compiling; otherwise check what it is.",
                           app=p.info["name"], exe=p.info["exe"], remote=bool(origin))
            k = ("disk", pid)
            heavy_disk = disk >= (20 if origin else 150)
            self._hot[k] = self._hot.get(k, 0) + 1 if heavy_disk else 0
            if self._hot[k] >= (3 if origin else 6):
                self._flag(("disk", name, bool(origin)), "disk",
                           f"Heavy file activity: {p.info['name']} is reading/writing {disk:.0f} MB/s"
                           + (f", started {origin}." if origin else "."),
                           "Large file movement started from outside this PC." if origin else
                           "Lots of files are being read or written (copying, backup, or ransomware encrypting files).",
                           app=p.info["name"], exe=p.info["exe"], remote=bool(origin))
        for pid in list(self._procs):
            if pid not in seen:
                self._procs.pop(pid, None)
                self._io.pop(pid, None)
                self._hot.pop(("cpu", pid), None)
                self._hot.pop(("disk", pid), None)

    def _remote_origin(self, proc, pid, console):
        """'from a Remote Desktop session' / 'by <parent> (remote)' / None."""
        sid = _session_of(pid)
        if sid not in (None, 0) and console not in (None, 0xFFFFFFFF) and sid != console:
            return "in a Remote Desktop session"
        try:
            parent = proc.parent()
            for _ in range(4):
                if parent is None:
                    break
                pn = parent.name().lower()
                if pn in REMOTE_PARENTS:
                    return f"remotely (by {parent.name()})"
                parent = parent.parent()
        except Exception:
            pass
        if self.inbound.get(pid):
            return f"for {self.inbound[pid][0][1]}, which connected in to this PC"
        return None

    # ------------------------------------------------------------------ UI
    def take_alerts(self):
        out = []
        while self.alerts:
            out.append(self.alerts.popleft())
        return out

    def info(self):
        day = time.time() - 86400
        return {"flags": list(self.flags)[:100], "ignored": self.state["ignored"],
                "today": sum(1 for f in self.flags if f["t"] > day)}
