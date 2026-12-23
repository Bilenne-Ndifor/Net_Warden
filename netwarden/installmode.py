"""Installation mode: install software from an unknown source under NetWarden's watch.

Turn it on before running the installer, turn it off when the installation is done. Meanwhile:

1. **New programs get no internet until you allow them.** Every program that appears in the new app's
   folder, that the installer starts, that gets registered to start automatically (a service, task or
   startup entry: the "sub-software"), or that is dropped into a Windows folder is blocked with a firewall
   rule ("Installation mode: <name>") until you allow it.
2. **Changes outside the app's own folder** are reported, grouped by folder, with sensitive places
   (Windows, System32, other programs, startup folders, your documents) highlighted.
3. **System changes** are compared with a snapshot taken at the start: startup entries, scheduled tasks,
   services, drivers, Defender exclusions / real-time protection, root certificates, hosts file, proxy,
   UAC, firewall rules, debugger hijacks (IFEO), Winlogon and WMI persistence. Most can be undone.
4. **Hidden code protection.** Script hosts (PowerShell, mshta, wscript, certutil, bitsadmin, regsvr32,
   rundll32...) have no internet during the session; suspicious commands (encoded/hidden PowerShell,
   download-and-run, adding antivirus exclusions, deleting backups...) are flagged; every new program is
   checked for a valid signature, scanned with Microsoft Defender, and checked for signs of hidden code
   (packed/encrypted contents, system-file look-alikes, hidden files, double extensions).

The session survives a restart (installers often ask for one) and is finished from the window or tray.
"""
from __future__ import annotations

import base64
import ctypes
import json
import logging
import math
import os
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path

log = logging.getLogger("netwarden")
CREATE_NO_WINDOW = 0x08000000

EXEC_EXT = {".exe", ".dll", ".sys", ".scr", ".com", ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js",
            ".jse", ".wsf", ".hta", ".msi", ".jar", ".cpl", ".ocx"}
PROG_EXT = {".exe", ".scr", ".com"}            # what a firewall rule can block
SCRIPT_HOSTS = ["powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "certutil.exe",
                "bitsadmin.exe", "regsvr32.exe", "rundll32.exe", "curl.exe", "hh.exe", "msxsl.exe",
                "installutil.exe", "regasm.exe", "regsvcs.exe", "msbuild.exe", "cmstp.exe", "odbcconf.exe"]
SYSTEM_NAMES = {"svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe", "smss.exe",
                "explorer.exe", "dllhost.exe", "taskhostw.exe", "spoolsv.exe", "conhost.exe", "wininit.exe",
                "rundll32.exe", "lsm.exe", "dwm.exe", "ctfmon.exe", "searchindexer.exe", "runtimebroker.exe"}
SUSPICIOUS = [
    (r"-e(nc(odedcommand)?)?\s+[a-z0-9+/=]{20,}", "runs an encoded (hidden) PowerShell command"),
    (r"-w(indowstyle)?\s+hidden", "runs a script in a hidden window"),
    (r"(downloadstring|downloadfile|downloaddata|invoke-webrequest|iwr\s|net\.webclient|start-bitstransfer)",
     "downloads something from the internet"),
    (r"(\biex\b|invoke-expression)", "runs code built at run time (Invoke-Expression)"),
    (r"frombase64string", "decodes hidden (base64) data"),
    (r"(add-mppreference|set-mppreference).*(exclusion|disable)", "changes antivirus settings"),
    (r"(vssadmin|wmic)\s.*shadow.*delete|delete\s+shadows", "deletes backups (shadow copies)"),
    (r"bcdedit.*(recoveryenabled|ignoreallfailures)", "turns off Windows recovery"),
    (r"certutil.*(-urlcache|-decode|-addstore)", "uses certutil to download, decode or install certificates"),
    (r"bitsadmin.*/transfer", "uses BITS to download files"),
    (r"mshta(\.exe)?\s+[\"']?(https?:|javascript:|vbscript:)", "runs a script from the internet with mshta"),
    (r"regsvr32.*/i:\s*https?:", "loads code from the internet with regsvr32"),
    (r"rundll32.*(javascript:|http)", "runs script code through rundll32"),
    (r"schtasks.*/create", "creates a scheduled task"),
    (r"reg(\.exe)?\s+add\s+.*\\(run|runonce|winlogon|image file execution options)", "adds a startup / hijack registry entry"),
    (r"netsh\s+(advfirewall|firewall)\s+.*(add|set)", "changes Windows Firewall"),
    (r"(net\s+user\s+\S+\s+\S+\s+/add|net\s+localgroup\s+administrators\s+\S+\s+/add)", "creates a user / admin account"),
    (r"(attrib\s+\+h|attrib\s+\+s)", "hides files"),
    (r"(wevtutil\s+cl|clear-eventlog)", "clears event logs"),
]
SUSPICIOUS_RE = [(re.compile(p, re.I), why) for p, why in SUSPICIOUS]
PROC_CREATE_AUDIT = "{0CCE922B-69AE-11D9-BED3-505054503030}"
CMDLINE_KEY = r"HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit"


def _env(name, default=""):
    return os.environ.get(name, default)


def _low(p):
    return os.path.normcase(os.path.abspath(p)) if p else ""


def _run(args, timeout=60):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout, creationflags=CREATE_NO_WINDOW,
                           errors="replace")
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except Exception as e:  # noqa: BLE001
        return -1, str(e)


def _ps(script, timeout=90):
    enc = base64.b64encode(script.encode("utf-16-le")).decode()
    return _run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                 "-EncodedCommand", enc], timeout)


def _psq(s):
    return "'" + str(s).replace("'", "''") + "'"


def exe_from_command(cmd: str) -> str | None:
    """'"C:\\x y\\a.exe" -arg' / C:\\x\\a.exe -arg / rundll32 C:\\x\\a.dll,Entry -> the program path."""
    if not cmd:
        return None
    c = os.path.expandvars(cmd.strip())
    if c.startswith('"'):
        p = c[1:].split('"', 1)[0]
    else:
        m = re.match(r"(.+?\.(exe|com|scr|bat|cmd|dll|ps1|vbs|js))\b", c, re.I)
        p = m.group(1) if m else c.split(" ")[0]
    p = p.strip()
    if p.lower().startswith("\\??\\"):
        p = p[4:]
    if p.lower().startswith("\\systemroot\\"):
        p = os.path.join(_env("SystemRoot", r"C:\Windows"), p[12:])
    if p.lower().startswith("system32\\"):
        p = os.path.join(_env("SystemRoot", r"C:\Windows"), p)
    # rundll32 / regsvr32 host: report the DLL they load instead
    name = os.path.basename(p).lower()
    if name in ("rundll32.exe", "regsvr32.exe"):
        m = re.search(r"([a-z]:\\[^,\"]+?\.(dll|ocx|cpl))", c, re.I)
        if m:
            return m.group(1)
    return p or None


_DEVMAP = {"t": 0.0, "map": {}}


def dos_path(p: str) -> str:
    """'\\Device\\HarddiskVolume34\\games\\setup.exe' -> 'Z:\\games\\setup.exe' (event logs use device paths)."""
    if not p or not p.lower().startswith("\\device\\"):
        return p
    if time.time() - _DEVMAP["t"] > 60:
        try:
            from .winapi import device_path_map
            _DEVMAP["map"], _DEVMAP["t"] = device_path_map(), time.time()
        except Exception:
            pass
    low = p.lower()
    for dev, letter in _DEVMAP["map"].items():
        if low.startswith(dev + "\\"):
            return letter + p[len(dev):]
    return p


UNINSTALLER_RE = re.compile(r"^(unins\d*|uninst\w*|uninstall\w*)\.exe$", re.I)


def entropy(path, limit=4 * 1024 * 1024):
    try:
        with open(path, "rb") as f:
            data = f.read(limit)
    except OSError:
        return None
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts if c)


# --------------------------------------------------------------------------- file watcher
class DriveWatcher(threading.Thread):
    """ReadDirectoryChangesW on a whole drive: every file created / changed / renamed / deleted."""

    def __init__(self, root, sink):
        super().__init__(daemon=True, name=f"fs-{root[0]}")
        from ctypes import wintypes
        self.root = root
        self.sink = sink
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        k.CreateFileW.restype = wintypes.HANDLE
        k.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                  wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
        k.ReadDirectoryChangesW.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, wintypes.BOOL,
                                            wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p,
                                            ctypes.c_void_p]
        k.CancelIoEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
        k.CloseHandle.argtypes = [wintypes.HANDLE]
        self.k = k
        # FILE_LIST_DIRECTORY, share all, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS
        self.h = k.CreateFileW(root, 0x0001, 0x7, None, 3, 0x02000000, None)
        if not self.h or self.h == wintypes.HANDLE(-1).value:
            raise OSError(f"can't watch {root} ({ctypes.get_last_error()})")
        self.running = True
        self.overflows = 0

    def run(self):
        from ctypes import wintypes
        size = 512 * 1024
        buf = ctypes.create_string_buffer(size)
        got = wintypes.DWORD()
        flags = 0x1 | 0x2 | 0x10   # file name, dir name, last write
        while self.running:
            ok = self.k.ReadDirectoryChangesW(self.h, buf, size, True, flags, ctypes.byref(got), None, None)
            if not ok:
                if not self.running:
                    break
                time.sleep(0.5)
                continue
            if got.value == 0:
                self.overflows += 1          # too many changes at once: some were lost
                continue
            raw = buf.raw[:got.value]
            off = 0
            while True:
                nxt, action, ln = int.from_bytes(raw[off:off + 4], "little"), \
                    int.from_bytes(raw[off + 4:off + 8], "little"), int.from_bytes(raw[off + 8:off + 12], "little")
                name = raw[off + 12:off + 12 + ln].decode("utf-16-le", "replace")
                try:
                    self.sink(action, self.root + name)
                except Exception:
                    pass
                if not nxt:
                    break
                off += nxt

    def stop(self):
        self.running = False
        try:
            self.k.CancelIoEx(self.h, None)
            self.k.CloseHandle(self.h)
        except Exception:
            pass


# --------------------------------------------------------------------------- process-creation events (4688)
class ProcessEvents:
    """Security event 4688 (a process was created) with its command line, via EvtSubscribe."""

    def __init__(self, sink):
        from ctypes import wintypes
        self.sink = sink
        w = ctypes.WinDLL("wevtapi", use_last_error=True)
        self.CB = ctypes.WINFUNCTYPE(wintypes.DWORD, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p)
        w.EvtSubscribe.restype = ctypes.c_void_p
        w.EvtSubscribe.argtypes = [ctypes.c_void_p, ctypes.c_void_p, wintypes.LPCWSTR, wintypes.LPCWSTR,
                                   ctypes.c_void_p, ctypes.c_void_p, self.CB, wintypes.DWORD]
        w.EvtRender.restype = wintypes.BOOL
        w.EvtRender.argtypes = [ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
                                ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD)]
        w.EvtClose.argtypes = [ctypes.c_void_p]
        self.w = w
        self._cb = self.CB(self._callback)
        self.handle = w.EvtSubscribe(None, None, "Security", "*[System[(EventID=4688)]]", None, None, self._cb, 1)
        if not self.handle:
            raise OSError(f"EvtSubscribe failed ({ctypes.get_last_error()})")

    def _callback(self, action, ctx, ev):
        from ctypes import wintypes
        try:
            if action != 1:
                return 0
            used, count = wintypes.DWORD(), wintypes.DWORD()
            self.w.EvtRender(None, ev, 1, 0, None, ctypes.byref(used), ctypes.byref(count))
            if not used.value:
                return 0
            buf = ctypes.create_string_buffer(used.value)
            if not self.w.EvtRender(None, ev, 1, used.value, buf, ctypes.byref(used), ctypes.byref(count)):
                return 0
            import xml.etree.ElementTree as ET
            root = ET.fromstring(buf.raw[:used.value].decode("utf-16-le", "replace").rstrip("\x00"))
            d = {}
            for el in root.iter():
                if el.tag.endswith("Data") and el.get("Name"):
                    d[el.get("Name").lower()] = (el.text or "").strip()
            self.sink({"pid": int(d.get("newprocessid", "0"), 16), "ppid": int(d.get("processid", "0"), 16),
                       "exe": dos_path(d.get("newprocessname") or ""), "parent_exe": dos_path(d.get("parentprocessname") or ""),
                       "cmd": d.get("commandline") or "", "t": time.time()})
        except Exception:
            pass
        return 0

    def close(self):
        if self.handle:
            try:
                self.w.EvtClose(self.handle)
            except Exception:
                pass
            self.handle = None


# --------------------------------------------------------------------------- system snapshot
SNAPSHOT_PS = r"""
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$o = [ordered]@{}
function Vals($p) { if (Test-Path $p) { $k = Get-ItemProperty $p; foreach ($x in $k.PSObject.Properties) { if ($x.Name -notlike 'PS*') { [pscustomobject]@{ k = "$p|$($x.Name)"; v = "$($x.Value)" } } } } }
$o.run = @(foreach ($p in 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run','HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce','HKCU:\Software\Microsoft\Windows\CurrentVersion\Run','HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce') { Vals $p })
$o.startup = @(foreach ($d in [Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup')) { if ($d -and (Test-Path $d)) { Get-ChildItem -LiteralPath $d -File -Force | ForEach-Object { [pscustomobject]@{ k = $_.FullName; v = "$($_.Length)" } } } })
$o.task = @(Get-ScheduledTask | ForEach-Object { [pscustomobject]@{ k = $_.TaskPath + $_.TaskName; v = (($_.Actions | ForEach-Object { ("$($_.Execute) $($_.Arguments)").Trim() }) -join ' ; '); s = "$($_.State)" } })
$o.service = @(Get-CimInstance Win32_Service | ForEach-Object { [pscustomobject]@{ k = $_.Name; v = "$($_.PathName)"; s = "$($_.StartMode)"; n = "$($_.DisplayName)" } })
$o.driver = @(Get-CimInstance Win32_SystemDriver | ForEach-Object { [pscustomobject]@{ k = $_.Name; v = "$($_.PathName)"; s = "$($_.StartMode)"; n = "$($_.DisplayName)" } })
try { $m = Get-MpPreference -ErrorAction Stop
  $o.defender = @(@($m.ExclusionPath | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ k = "path|$_"; v = '' } }) + @($m.ExclusionProcess | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ k = "process|$_"; v = '' } }) + @($m.ExclusionExtension | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ k = "extension|$_"; v = '' } }) + @([pscustomobject]@{ k = 'realtime|off'; v = "$([bool]$m.DisableRealtimeMonitoring)" }))
} catch { $o.defender = @() }
$h = "$env:SystemRoot\System32\drivers\etc\hosts"
$o.hosts = @([pscustomobject]@{ k = 'hosts'; v = (Get-FileHash -LiteralPath $h -Algorithm SHA256).Hash })
$is = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$o.proxy = @([pscustomobject]@{ k = 'ProxyEnable'; v = "$($is.ProxyEnable)" }, [pscustomobject]@{ k = 'ProxyServer'; v = "$($is.ProxyServer)" }, [pscustomobject]@{ k = 'AutoConfigURL'; v = "$($is.AutoConfigURL)" })
$o.rootcert = @(foreach ($s in 'LocalMachine','CurrentUser') { Get-ChildItem "Cert:\$s\Root" | ForEach-Object { [pscustomobject]@{ k = "$s|$($_.Thumbprint)"; v = "$($_.Subject)" } } })
$u = Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System'
$o.uac = @([pscustomobject]@{ k = 'EnableLUA'; v = "$($u.EnableLUA)" }, [pscustomobject]@{ k = 'ConsentPromptBehaviorAdmin'; v = "$($u.ConsentPromptBehaviorAdmin)" })
$o.firewall = @(Get-NetFirewallRule -Enabled True | Where-Object { $_.DisplayName -notlike 'NetWarden*' } | ForEach-Object { [pscustomobject]@{ k = $_.Name; v = "$($_.DisplayName)|$($_.Direction)|$($_.Action)" } })
$o.ifeo = @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' | ForEach-Object { $d = (Get-ItemProperty $_.PSPath).Debugger; if ($d) { [pscustomobject]@{ k = $_.PSChildName; v = "$d" } } })
$w = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
$o.winlogon = @([pscustomobject]@{ k = 'Shell'; v = "$($w.Shell)" }, [pscustomobject]@{ k = 'Userinit'; v = "$($w.Userinit)" })
$o.wmi = @(Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer | ForEach-Object { [pscustomobject]@{ k = "$($_.Name)"; v = "$($_.CimClass.CimClassName)" } })
$o.uninstall = @(foreach ($p in 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*') { Get-ItemProperty $p | ForEach-Object { [pscustomobject]@{ k = $_.PSChildName; v = "$($_.InstallLocation)"; n = "$($_.DisplayName)"; u = "$($_.UninstallString)"; i = "$($_.DisplayIcon)" } } })
$o | ConvertTo-Json -Depth 4 -Compress
"""

CAT_INFO = {   # category -> (title, severity)
    "run": ("Startup entry added", "medium"),
    "startup": ("Startup folder item added", "medium"),
    "task": ("Scheduled task added", "medium"),
    "service": ("Service installed", "medium"),
    "driver": ("Driver installed", "high"),
    "defender": ("Antivirus (Defender) setting changed", "high"),
    "hosts": ("Hosts file changed", "high"),
    "proxy": ("Proxy setting changed", "high"),
    "rootcert": ("Root certificate added", "high"),
    "uac": ("User Account Control changed", "high"),
    "firewall": ("Firewall rule added", "medium"),
    "ifeo": ("Program hijack (debugger) set", "high"),
    "winlogon": ("Windows sign-in program changed", "high"),
    "wmi": ("Hidden WMI startup added", "high"),
    "uninstall": ("App registered in Windows", "info"),
}
REVERT_LABEL = {"run": "Remove entry", "startup": "Quarantine file", "task": "Disable task", "service": "Disable service",
                "driver": "Disable driver", "defender": "Undo", "hosts": "Restore hosts file", "proxy": "Restore proxy",
                "rootcert": "Remove certificate", "uac": "Restore UAC", "firewall": "Disable rule", "ifeo": "Remove hijack",
                "winlogon": "Restore", "wmi": "Remove"}


# --------------------------------------------------------------------------- the mode
class InstallMode:
    def __init__(self, engine, data_dir):
        self.engine = engine
        self.dir = data_dir / "installmode"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.path = self.dir / "session.json"
        self.lock = threading.RLock()
        self.s = self._load()
        self.watchers = []
        self.events = None
        self._stop = threading.Event()
        self._thread = None
        self._scan_q: list[str] = []
        self._dirty = False
        self.error = None
        sysroot = _env("SystemRoot", r"C:\Windows")
        self.bases = [_low(p) for p in (_env("ProgramFiles"), _env("ProgramFiles(x86)"), _env("ProgramData"),
                                         _env("LOCALAPPDATA"), os.path.join(_env("LOCALAPPDATA"), "Programs"),
                                         _env("APPDATA")) if p]
        self.sysroot = _low(sysroot)
        prof = _low(_env("USERPROFILE"))
        self.noise = [_low(p) for p in [
            os.path.join(sysroot, "Prefetch"), os.path.join(sysroot, "Logs"), os.path.join(sysroot, "SoftwareDistribution"),
            os.path.join(sysroot, "servicing"), os.path.join(sysroot, "WinSxS"), os.path.join(sysroot, "System32", "winevt"),
            os.path.join(sysroot, "System32", "LogFiles"), os.path.join(sysroot, "System32", "config"),
            os.path.join(sysroot, "System32", "sru"), os.path.join(sysroot, "System32", "wdi"),
            os.path.join(sysroot, "System32", "Tasks"), os.path.join(sysroot, "ServiceProfiles"),
            os.path.join(sysroot, "appcompat"), os.path.join(sysroot, "bootstat.dat"),
            os.path.join(_env("ProgramData", r"C:\ProgramData"), "Microsoft"),
            os.path.join(prof, "AppData", "Local", "Microsoft"), os.path.join(prof, "AppData", "Local", "Packages"),
            os.path.join(prof, "AppData", "Local", "Google", "Chrome", "User Data"),
            os.path.join(prof, "AppData", "Local", "BraveSoftware"), os.path.join(prof, "AppData", "Local", "Mozilla"),
            os.path.join(prof, "AppData", "Roaming", "Mozilla"), os.path.join(prof, "AppData", "Local", "D3DSCache"),
            os.path.join(prof, "AppData", "Local", "CrashDumps"), os.path.join(prof, "AppData", "Roaming", "Microsoft", "Windows", "Recent"),
            os.path.join(prof, "AppData", "Local", "NVIDIA"), os.path.join(prof, "AppData", "Local", "pip"),
            str(self.engine.data_dir),
        ]] + [_low(str(Path(__file__).resolve().parent.parent))]
        self.temp_dirs = [_low(p) for p in (_env("TEMP"), _env("TMP"), os.path.join(sysroot, "Temp")) if p]
        self.startup_dirs = [_low(os.path.join(_env("APPDATA"), r"Microsoft\Windows\Start Menu\Programs\Startup")),
                             _low(os.path.join(_env("ProgramData"), r"Microsoft\Windows\Start Menu\Programs\StartUp"))]
        self.personal = [_low(os.path.join(prof, d)) for d in ("Documents", "Desktop", "Pictures", "Videos", "Music",
                                                               "OneDrive")]

    # ------------------------------------------------------------------ persistence of the session
    def _load(self):
        try:
            return json.loads(self.path.read_text(encoding="utf-8"))
        except Exception:
            return {"active": False}

    def _save(self):
        with self.lock:
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.s, default=list), encoding="utf-8")
            tmp.replace(self.path)
            self._dirty = False

    def max_age(self):
        try:
            return max(0.25, float(getattr(self.engine, "settings", {}).get("install_max_hours", 4))) * 3600
        except (TypeError, ValueError, AttributeError):
            return 4 * 3600

    def resume(self):
        """Called at engine start. Fail-safes first, then an unfinished session (e.g. the installer asked
        for a restart) goes on."""
        self._repair()
        if not self.s.get("active") or self.engine.sim:
            return
        if time.time() - self.s.get("started", 0) > self.max_age():
            self.safe_end("it ran longer than the time limit")
            return
        # crash-loop guard: if NetWarden keeps dying while installation mode runs, stop resuming it
        self.s["resume_count"] = self.s.get("resume_count", 0) + 1
        self._save()
        if self.s["resume_count"] > 3:
            self.safe_end("NetWarden stopped unexpectedly several times while it was on")
            return
        log.info("Resuming installation mode")
        self._start_monitors()

    def _repair(self):
        """Undo leftovers that could cut programs off for good: temporary blocks of a session that is no
        longer running, and records of blocks whose firewall rule no longer exists."""
        rules = {r["id"]: r for r in self.engine.rules}
        active = self.s.get("active")
        for rid, r in list(rules.items()):
            if r.get("install_temp") and not active:
                try:
                    self.engine.delete_rule(rid)
                    log.info("install mode: removed leftover temporary block %s", r.get("name"))
                except Exception:
                    pass
        changed = False
        for rec in self.s.get("programs", {}).values():
            if rec.get("blocked") and rec.get("rule") not in rules:
                rec["blocked"], rec["rule"] = False, None
                changed = True
        if changed:
            self._save()

    def safe_end(self, reason):
        """Fail-safe finish: no final scan (that could be what's failing), just undo the temporary changes."""
        log.warning("Installation mode ended automatically: %s", reason)
        self._stop.set()
        for w in self.watchers:
            try:
                w.stop()
            except Exception:
                pass
        self.watchers = []
        if self.events:
            try:
                self.events.close()
            except Exception:
                pass
            self.events = None
        self._cleanup_temporary()
        self.s["active"] = False
        self.s["finished"] = time.time()
        self.s["ended_by"] = reason
        self._save()
        self.save_report()
        self.engine.log("alert", f"Installation mode ended automatically ({reason}). Temporary blocks were removed; "
                                 f"new programs stay blocked until you allow them in Pro > Install mode.")

    def _cleanup_temporary(self):
        for r in list(self.engine.rules):
            if r.get("install_temp"):
                try:
                    self.engine.delete_rule(r["id"])
                except Exception:
                    pass
        self.s["temp_rules"] = []
        try:
            self._restore_process_audit()
        except Exception:
            log.exception("install mode: restoring process auditing failed")

    # ------------------------------------------------------------------ start / finish
    def start(self, block_installer=False, block_scripts=True, scan=True, installer=None):
        if self.engine.sim:
            raise ValueError("Installation mode needs NetWarden running live (not in demo mode).")
        if not self.engine.admin:
            raise ValueError("Installation mode needs NetWarden running as Administrator.")
        if self.s.get("active"):
            return self.info()
        self.engine.log("info", "Installation mode on: taking a snapshot of startup entries, services and security settings…")
        snap = self._snapshot()
        self.s = {"active": True, "started": time.time(), "finished": None,
                  "options": {"block_installer": bool(block_installer), "block_scripts": bool(block_scripts),
                              "scan": bool(scan)},
                  "baseline": snap, "baseline_hosts": self._read_hosts(), "roots": [], "family": {}, "installer": None,
                  "programs": {}, "findings": [], "outside": {}, "processes": [], "temp_rules": [],
                  "audit_prev": None, "snap_ok": bool(snap)}
        if installer:
            self.s["installer_hint"] = _low(installer)
        self._save()
        self._start_monitors()
        self.engine.log("alert", "Installation mode is on. Run the installer now; new programs get no internet until you allow them.")
        return self.info()

    def _start_monitors(self):
        self._stop.clear()
        o = self.s["options"]
        if o.get("block_scripts") and not self.s.get("temp_rules"):
            self._block_script_hosts()
        self._enable_process_audit()
        try:
            self.events = ProcessEvents(self._on_process)
        except Exception as e:  # noqa: BLE001
            self.events = None
            self.error = f"process events unavailable ({e}); falling back to polling"
        self.watchers = []
        for d in self._fixed_drives():
            try:
                w = DriveWatcher(d, self._on_file)
                w.start()
                self.watchers.append(w)
            except Exception as e:  # noqa: BLE001
                log.info("install mode: can't watch %s: %s", d, e)
        self._thread = threading.Thread(target=self._loop, daemon=True, name="install-mode")
        self._thread.start()

    def suspend(self):
        """NetWarden is closing: stop watching but keep the session (it resumes at the next start)."""
        self._stop.set()
        for w in self.watchers:
            w.stop()
        self.watchers = []
        if self.events:
            self.events.close()
            self.events = None
        if self.s.get("started"):
            self._save()

    def finish(self):
        if not self.s.get("active"):
            return self.info()
        self._stop.set()
        for w in self.watchers:
            w.stop()
        self.watchers = []
        if self.events:
            self.events.close()
            self.events = None
        try:
            self._check_system()          # last look for changes
            self._scan_pending(force=True)
        except Exception:
            log.exception("install mode final check failed")
        self._cleanup_temporary()
        self.s["active"] = False
        self.s["finished"] = time.time()
        self._save()
        self.save_report()
        blocked = sum(1 for p in self.s["programs"].values() if p.get("blocked"))
        high = sum(1 for f in self.s["findings"] if f["severity"] == "high" and not f.get("reverted"))
        self.engine.log("info", f"Installation mode finished: {len(self.s['programs'])} new program(s), {blocked} still "
                                f"blocked from the internet, {high} serious change(s) to review.")
        return self.info()

    # ------------------------------------------------------------------ helpers: drives, audit, script hosts
    @staticmethod
    def _fixed_drives():
        out = []
        try:
            mask = ctypes.windll.kernel32.GetLogicalDrives()
            for i in range(26):
                if mask & (1 << i):
                    root = f"{chr(65 + i)}:\\"
                    if ctypes.windll.kernel32.GetDriveTypeW(root) in (2, 3):   # removable, fixed
                        out.append(root)
        except Exception:
            out = ["C:\\"]
        return out

    def _enable_process_audit(self):
        if self.s.get("audit_prev") is None:
            rc, out = _run(["auditpol", "/get", f"/subcategory:{PROC_CREATE_AUDIT}", "/r"])
            prev = "success" in out.lower().splitlines()[-1].lower() if rc == 0 and out.strip() else False
            rc2, out2 = _run(["reg", "query", CMDLINE_KEY, "/v", "ProcessCreationIncludeCmdLine_Enabled"])
            self.s["audit_prev"] = {"success": bool(prev), "cmdline": "0x1" in out2 if rc2 == 0 else None}
            self._save()
        _run(["auditpol", "/set", f"/subcategory:{PROC_CREATE_AUDIT}", "/success:enable"])
        _run(["reg", "add", CMDLINE_KEY, "/v", "ProcessCreationIncludeCmdLine_Enabled", "/t", "REG_DWORD", "/d", "1", "/f"])

    def _restore_process_audit(self):
        prev = self.s.get("audit_prev") or {}
        if not prev.get("success"):
            _run(["auditpol", "/set", f"/subcategory:{PROC_CREATE_AUDIT}", "/success:disable"])
        if prev.get("cmdline") is None:
            _run(["reg", "delete", CMDLINE_KEY, "/v", "ProcessCreationIncludeCmdLine_Enabled", "/f"])
        elif prev.get("cmdline") is False:
            _run(["reg", "add", CMDLINE_KEY, "/v", "ProcessCreationIncludeCmdLine_Enabled", "/t", "REG_DWORD", "/d", "0", "/f"])
        self.s["audit_prev"] = None

    def _block_script_hosts(self):
        from .safety import NeedsConfirm
        sysroot = _env("SystemRoot", r"C:\Windows")
        dirs = [os.path.join(sysroot, "System32"), os.path.join(sysroot, "SysWOW64"),
                os.path.join(sysroot, "System32", "WindowsPowerShell", "v1.0"),
                os.path.join(sysroot, "SysWOW64", "WindowsPowerShell", "v1.0"),
                os.path.join(_env("ProgramFiles"), "PowerShell", "7")]
        ids = []
        for d in dirs:
            for name in SCRIPT_HOSTS:
                p = os.path.join(d, name)
                if not os.path.isfile(p):
                    continue
                try:
                    r = self.engine.add_rule({"type": "block", "app": p, "direction": "out",
                                              "name": f"Installation mode (temporary): {name}", "install_temp": True,
                                              "expires_at": self.s["started"] + self.max_age() + 600})
                    ids.append(r["id"])
                except NeedsConfirm as e:
                    log.info("install mode: not blocking %s: %s", p, e.reasons)
                except Exception as e:  # noqa: BLE001
                    log.info("install mode: can't block %s: %s", p, e)
        self.s["temp_rules"] = ids
        self._save()

    # ------------------------------------------------------------------ path classification
    def _under(self, p, roots):
        return any(p == r or p.startswith(r + os.sep) for r in roots if r)

    def _is_noise(self, p):
        if self._under(p, self.noise):
            return True
        low = p.lower()
        if "\\$recycle.bin" in low or "\\system volume information" in low or low.endswith(
                ("pagefile.sys", "swapfile.sys", "hiberfil.sys", "ntuser.dat", "ntuser.dat.log1", "ntuser.dat.log2")):
            return True
        ext = os.path.splitext(low)[1]
        if ext in EXEC_EXT:
            return False
        if self._under(p, self.temp_dirs) or ext in (".log", ".etl", ".tmp", ".evtx", ".pf", ".db-journal", ".lock"):
            return True
        return False

    def install_root_of(self, p):
        for r in self.s.get("roots", []):
            if p == r or p.startswith(r + os.sep):
                return r
        return None

    def _maybe_root(self, p):
        """A folder created right inside Program Files / ProgramData / AppData is the new app's folder."""
        parent = os.path.dirname(p)
        if parent in self.bases and p not in self.s["roots"] and os.path.isdir(p) and not self._is_noise(p):
            self.s["roots"].append(p)
            self._dirty = True
            return True
        return False

    def _app_registered(self, key, v, old):
        """A new entry in Windows' installed-apps list: its InstallLocation (or the uninstaller's folder) is
        the app folder, wherever it is (Program Files, D:\\Games, ...)."""
        if old:   # an existing app was updated: not this installation's folder
            return
        loc = (v.get("v") or "").strip().strip('"')
        if not loc:
            for cand in (v.get("u"), v.get("i")):
                exe = exe_from_command(cand or "")
                if exe and os.path.isabs(exe) and not os.path.basename(exe).lower() in ("msiexec.exe",):
                    loc = os.path.dirname(exe)
                    break
        name = v.get("n") or key
        if loc and os.path.isabs(loc):
            self.add_root(loc, f"registered as \"{name}\" in Windows' installed apps")
        self._finding("uninstall", f"App installed: {name}", f"Install location: {loc or 'unknown'}", "info",
                      item={"cat": "uninstall", "key": key})

    def add_root(self, folder, why="set by you"):
        """Treat `folder` as the new app's folder: its files are the app's own (not 'outside' changes) and its
        programs are blocked from the internet like the rest of the app."""
        r = _low(folder.rstrip("\\/"))
        if not r or len(r) <= 3 or r == self.sysroot or r in self.bases or self._under(r, [self.sysroot]):
            raise ValueError("that folder can't be the app's folder (a drive, Windows or Program Files itself)")
        with self.lock:
            if self.install_root_of(r):
                return self.info()
            # a wider folder replaces narrower ones inside it
            self.s["roots"] = [x for x in self.s["roots"] if not self._under(x, [r])] + [r]
            self.s.setdefault("root_why", {})[r] = why
            # changes already counted as "outside" belong to the app
            for folder_ in [f for f in self.s["outside"] if f == r or self._under(f, [r])]:
                self.s["outside"].pop(folder_, None)
            for path, rec in list(self.s["programs"].items()):
                if self._under(path, [r]):
                    self._new_program(path, why="in the app's folder")
            self._dirty = True
        self.engine.log("info", f"Installation mode: app folder {r} ({why}).")
        return self.info()

    def remove_root(self, folder):
        r = _low(folder)
        with self.lock:
            self.s["roots"] = [x for x in self.s["roots"] if x != r]
            self._save()
        return self.info()

    def _track_new_dir(self, p):
        """Remember folders created during the session (outside Temp); one that fills up with files or gets
        programs is the app folder (installers can install anywhere, e.g. D:\\Games\\X)."""
        if self._under(p, self.temp_dirs) or self._is_noise(p) or self.install_root_of(p):
            return
        with self.lock:
            tops = self.s.setdefault("new_dirs", {})
            if any(p == t or p.startswith(t + os.sep) for t in tops):
                return
            if len(tops) < 300 and os.path.isdir(p):
                tops[p] = 0

    def _count_new_dir(self, p, ext):
        promote = None
        with self.lock:
            tops = self.s.get("new_dirs") or {}
            for t in list(tops):
                if p.startswith(t + os.sep):
                    tops[t] += 1
                    if (ext in PROG_EXT or ext == ".dll" or tops[t] >= 30) and self.s.get("installer"):
                        tops.pop(t, None)
                        promote = t
                    break
        if promote:
            try:
                self.add_root(promote, "new folder the installer filled with files")
            except ValueError:
                pass

    def _root_for_program(self, exe):
        """Program run by the installer from Program Files\\X (a reinstall into an existing folder): X is the app's folder."""
        for b in self.bases:
            if exe.startswith(b + os.sep):
                top = os.path.join(b, exe[len(b) + 1:].split(os.sep, 1)[0])
                if (top != exe and top not in self.s["roots"] and not self._is_noise(top)
                        and not self._under(top, self.temp_dirs) and top not in self.temp_dirs):
                    self.s["roots"].append(top)
                    self._dirty = True
                return

    def sensitivity(self, p):
        if p.lower().endswith(os.sep + "hosts") and "drivers" in p.lower():
            return "high", "the hosts file"
        if self._under(p, self.startup_dirs):
            return "high", "a startup folder"
        if self._under(p, [os.path.join(self.sysroot, "system32"), os.path.join(self.sysroot, "syswow64")]):
            return "high", "Windows system folder"
        if self._under(p, [self.sysroot]):
            return "high", "the Windows folder"
        if self._under(p, self.personal):
            return "medium", "your personal files"
        for b in self.bases[:2]:
            if self._under(p, [b]):
                return "medium", "another program's folder"
        if self._under(p, self.temp_dirs):
            return "info", "a temporary folder"
        return "info", "elsewhere"

    # ------------------------------------------------------------------ live events
    def _on_file(self, action, path):
        if not self.s.get("active"):
            return
        p = _low(path)
        if action in (1, 5):
            if not self._maybe_root(p):
                self._track_new_dir(p)
        if self._is_noise(p):
            return
        ext = os.path.splitext(p)[1]
        if action in (1, 5) and UNINSTALLER_RE.match(os.path.basename(p)) and not self._under(p, self.temp_dirs):
            try:
                self.add_root(os.path.dirname(p), f"the uninstaller {os.path.basename(p)} was created there")
            except ValueError:
                pass
        root = self.install_root_of(p)
        if not root and action in (1, 3, 5):
            self._count_new_dir(p, ext)
            root = self.install_root_of(p)
        with self.lock:
            if ext in EXEC_EXT and action in (1, 3, 5):
                self._new_program(p, why="created in the app's folder" if root else None)
            if root:
                return
            if action == 2 and ext not in EXEC_EXT:
                return
            folder = os.path.dirname(p)
            sev, where = self.sensitivity(p)
            g = self.s["outside"].get(folder)
            if g is None:
                if len(self.s["outside"]) > 600:
                    return
                g = self.s["outside"][folder] = {"folder": folder, "count": 0, "samples": [], "severity": sev,
                                                 "where": where, "first": time.time(), "deleted": 0}
            g["count"] += 1
            g["last"] = time.time()
            if action == 2:
                g["deleted"] += 1
            name = os.path.basename(p)
            if name not in g["samples"] and len(g["samples"]) < 6:
                g["samples"].append(name)
            self._dirty = True

    def _new_program(self, p, why=None, ran=False, persist=None):
        progs = self.s["programs"]
        rec = progs.get(p)
        if rec is None:
            if len(progs) > 2000:
                return None
            rec = progs[p] = {"path": p, "name": os.path.basename(p), "first": time.time(), "why": [], "blocked": False,
                              "rule": None, "allowed": False, "checks": {}, "flags": [], "scanned": False}
            self._scan_q.append(p)
        if why and why not in rec["why"]:
            rec["why"].append(why)
        if ran:
            rec["ran"] = True
        if persist and persist not in rec["why"]:
            rec["why"].append(persist)
        self._dirty = True
        # block from the internet: programs of the new app, programs the installer ran, anything made to
        # start by itself, and programs dropped into Windows / startup folders
        sev, _ = self.sensitivity(p)
        if self._protected(p):
            return rec
        should = (os.path.splitext(p)[1] in PROG_EXT and not rec["allowed"] and
                  (self.install_root_of(p) or ran or persist or sev == "high"))
        if should and not rec["blocked"]:
            # the installer and its helpers unpacked to Temp do the downloading: blocked only if the user asked
            part_of_installer = self._is_installer(p) or (ran and self._under(p, self.temp_dirs) and not persist)
            if part_of_installer and not self.s["options"].get("block_installer"):
                note = "part of the installer (allowed while installing)"
                if note not in rec["why"]:
                    rec["why"].append(note)
                return rec
            self._block(rec)
        return rec

    def _protected(self, p):
        """Never cut these off: NetWarden itself and programs Windows depends on."""
        import sys
        from .safety import is_critical
        own = _low(os.path.dirname(sys.executable))
        try:
            return p.startswith(own + os.sep) or is_critical(p)
        except Exception:
            return p.startswith(own + os.sep)

    def _is_installer(self, p):
        inst = self.s.get("installer")
        return bool(inst) and _low(inst.get("exe", "")) == p

    def _block(self, rec):
        from .safety import NeedsConfirm
        try:
            r = self.engine.add_rule({"type": "block", "app": rec["path"], "direction": "both",
                                      "name": f"Installation mode: {rec['name']}", "install_block": True})
            rec["blocked"], rec["rule"] = True, r["id"]
        except NeedsConfirm as e:
            rec.setdefault("flags", []).append("not blocked: " + "; ".join(e.reasons))
        except Exception as e:  # noqa: BLE001
            rec.setdefault("flags", []).append(f"not blocked: {e}")
        self._dirty = True

    def _on_process(self, ev):
        if not self.s.get("active"):
            return
        raw = ev["exe"]
        if raw.lower().startswith("\\device\\"):
            # drive letter unknown (e.g. a drive mounted just now): the command line usually has the real path
            cand = exe_from_command(ev.get("cmd") or "")
            if cand and os.path.basename(cand).lower() == os.path.basename(raw).lower() and ":" in cand:
                raw = cand
        exe = _low(raw)
        name = os.path.basename(exe)
        fam = self.s["family"]
        if self._own(ev):
            return
        real_ppid = None
        try:
            import psutil
            real_ppid = psutil.Process(ev["pid"]).ppid()   # the real parent survives UAC elevation
        except Exception:
            pass
        with self.lock:
            in_family = (str(ev["ppid"]) in fam or (real_ppid is not None and str(real_ppid) in fam)
                         or self._installer_helper(exe))
            hint = self.s.get("installer_hint")
            looks_installer = (
                (hint and exe == hint) or
                (not self.s.get("installer") and self._installer_like(exe, ev["cmd"])) or
                (name == "msiexec.exe" and ("/i" in ev["cmd"].lower() or "/package" in ev["cmd"].lower())))
            if looks_installer and not in_family:
                fam[str(ev["pid"])] = {"exe": exe, "root": True}
                if not self.s.get("installer"):
                    self.s["installer"] = {"exe": exe, "pid": ev["pid"], "cmd": ev["cmd"][:500], "t": ev["t"]}
                    self.engine.log("info", f"Installation mode: watching installer {os.path.basename(exe)}.")
                    self._scan_q.append(exe)
                in_family = True
            elif in_family:
                fam[str(ev["pid"])] = {"exe": exe}
            # every process: suspicious command lines are flagged (family or not)
            why = self._suspicious(ev["cmd"])
            if in_family or why:
                entry = {"t": ev["t"], "pid": ev["pid"], "exe": exe, "cmd": ev["cmd"][:1000],
                         "parent": _low(ev["parent_exe"]), "family": in_family, "why": why}
                self.s["processes"].append(entry)
                if len(self.s["processes"]) > 500:
                    self.s["processes"] = self.s["processes"][-500:]
            if why:
                who = "The installer" if in_family else os.path.basename(_low(ev["parent_exe"])) or "A program"
                f = self._finding("command", f"Suspicious command: {who} started {name}", f"It {why}.", "high",
                                  item={"exe": exe})
                f["count"] = f.get("count", 0) + 1
                f["command"] = ev["cmd"][:1000]
                f["detail"] = f"It {why}. Command: {ev['cmd'][:300]}" + (f" (seen {f['count']}×)" if f["count"] > 1 else "")
            if in_family and not exe.startswith(self.sysroot + os.sep) and os.path.splitext(exe)[1] in PROG_EXT:
                if not self._is_installer(exe):
                    self._root_for_program(exe)
                self._new_program(exe, why="started by the installer", ran=True)
            self._dirty = True

    def _own(self, ev):
        """NetWarden's own helper commands (netsh, PowerShell) are not the installer's."""
        import sys
        me = os.getpid()
        if ev["ppid"] == me or ev["pid"] == me:
            return True
        # NetWarden's private Python (C:\Program Files\NetWarden\.venv) runs nothing but NetWarden
        own_dir = _low(os.path.dirname(sys.executable))
        parent = _low(ev.get("parent_exe") or "")
        return bool(parent) and parent.startswith(own_dir + os.sep) and os.path.basename(parent).startswith("python")

    def _installer_helper(self, exe):
        """Programs the installer unpacked and ran: a program in Temp written during the session, the
        installer re-launching itself (e.g. elevated), or a program in the app's folder."""
        if not self.s.get("installer"):
            return False
        if self._is_installer(exe) or self.install_root_of(exe):
            return True
        if self._under(exe, self.temp_dirs):
            try:
                return os.path.getctime(exe) >= self.s["started"] - 5
            except OSError:
                return False
        return False

    def _installer_like(self, exe, cmd):
        name = os.path.basename(exe)
        if exe.startswith(self.sysroot + os.sep):
            return False
        prof = _low(_env("USERPROFILE"))
        user_places = [os.path.join(prof, d) for d in ("downloads", "desktop", "documents")] + self.temp_dirs
        drive_removable = False
        try:
            drive_removable = ctypes.windll.kernel32.GetDriveTypeW(exe[:3]) in (2, 4)
        except Exception:
            pass
        return ((self._under(exe, [_low(x) for x in user_places]) and not self._under(exe, self.temp_dirs))
                or drive_removable or re.search(r"(setup|install|installer|_inst|-inst)", name, re.I) is not None)

    @staticmethod
    def _suspicious(cmd):
        if not cmd:
            return None
        hits = [why for rx, why in SUSPICIOUS_RE if rx.search(cmd)]
        return "; ".join(dict.fromkeys(hits)) if hits else None

    def _finding(self, cat, title, detail, severity, item=None, revert=None):
        key = (cat, title, detail)
        for f in self.s["findings"]:
            if (f["cat"], f["title"], f.get("_key", f["detail"])) == key:
                return f
        f = {"id": f"f{len(self.s['findings'])}{int(time.time() * 1000) % 100000}", "t": time.time(), "cat": cat,
             "title": title, "detail": detail, "severity": severity, "item": item or {}, "revert": revert,
             "reverted": False, "_key": detail}
        self.s["findings"].append(f)
        self._dirty = True
        if severity == "high":
            wd = getattr(self.engine, "watchdog", None)
            if wd is not None:
                wd.alerts.append({"id": f["id"], "t": f["t"], "kind": "install", "title": title, "detail": detail,
                                  "app": None, "exe": None, "remote": True, "severity": "high"})
            self.engine.log("alert", f"Installation mode: {title}. {detail[:200]}")
        return f

    # ------------------------------------------------------------------ background loop
    def _loop(self):
        last_sys = 0.0
        began = time.time()
        errors = 0
        while not self._stop.wait(2):
            try:
                if time.time() - self.s.get("started", 0) > self.max_age():
                    self.finish()
                    self.engine.log("alert", "Installation mode finished by itself (time limit reached). "
                                             "Review the report in Pro > Install mode.")
                    return
                if self.s.get("resume_count") and time.time() - began > 120:
                    self.s["resume_count"] = 0        # running fine: reset the crash-loop counter
                    self._dirty = True
                if not self.events:
                    self._poll_processes()
                self._scan_pending()
                if time.time() - last_sys > 20:
                    last_sys = time.time()
                    self._check_system()
                if self._dirty:
                    self._save()
                errors = 0
            except Exception:
                errors += 1
                log.exception("installation mode loop failed")
                if errors >= 10:          # keeps failing: end safely instead of half-working
                    self.safe_end("it kept running into errors")
                    return

    def _poll_processes(self):
        """Fallback when process-creation events aren't available."""
        import psutil
        seen = self.s.setdefault("_polled", [])
        start = self.s["started"]
        for p in psutil.process_iter(["pid", "ppid", "exe", "cmdline", "create_time"]):
            i = p.info
            if (i["create_time"] or 0) < start or i["pid"] in seen:
                continue
            seen.append(i["pid"])
            try:
                parent = psutil.Process(i["ppid"]).exe()
            except Exception:
                parent = ""
            self._on_process({"pid": i["pid"], "ppid": i["ppid"], "exe": i["exe"] or "", "parent_exe": parent,
                              "cmd": " ".join(i["cmdline"] or []), "t": i["create_time"]})
        if len(seen) > 5000:
            del seen[:2500]

    # ------------------------------------------------------------------ new program checks
    def _scan_pending(self, force=False):
        if not self._scan_q:
            return
        q, self._scan_q = self._scan_q[:40], self._scan_q[40:]
        todo = [p for p in q if os.path.isfile(p)]
        if not todo:
            return
        sigs = self._signatures(todo)
        for p in todo:
            rec = self.s["programs"].get(p)
            if rec is None and self._is_installer(p):
                rec = self.s["programs"][p] = {"path": p, "name": os.path.basename(p), "first": time.time(),
                                               "why": ["the installer"], "blocked": False, "rule": None,
                                               "allowed": False, "checks": {}, "flags": [], "scanned": False}
            if rec is None:
                continue
            sig = sigs.get(p, {})
            rec["checks"]["signature"] = sig.get("status", "Unknown")
            rec["checks"]["publisher"] = sig.get("signer")
            flags = rec.setdefault("flags", [])
            ext = os.path.splitext(p)[1]
            if sig.get("status") not in ("Valid", None) and ext in (".exe", ".dll", ".sys", ".msi", ".scr"):
                flags.append("not signed by a known publisher" if sig.get("status") == "NotSigned"
                             else f"signature {sig.get('status', '').lower()}")
            if ext in (".exe", ".dll", ".sys", ".scr"):
                e = entropy(p)
                rec["checks"]["entropy"] = round(e, 2) if e is not None else None
                if e and e > 7.3 and sig.get("status") != "Valid":
                    # compressed data is common in games and installers, so it's a note, not an alarm
                    flags.append("packed / compressed contents (can hide code; common in games and installers)")
            name = os.path.basename(p)
            th = getattr(self.engine, "threats", None)
            if th is not None and getattr(th, "hashes", None) and ext in (".exe", ".dll", ".sys", ".scr", ".msi"):
                from .installreport import sha256
                rec["sha256"] = rec.get("sha256") or sha256(p, limit=300 * 1024 * 1024)
                m = th.match_hash(rec["sha256"]) if rec["sha256"] else None
                if m:
                    flags.append("reported by " + th._feed_name(m[1]))
            if name in SYSTEM_NAMES and not p.startswith(self.sysroot + os.sep):
                flags.append(f"uses a Windows system name ({name}) outside the Windows folder")
            if re.search(r"\.(pdf|docx?|xlsx?|jpg|png|txt|mp4)\.(exe|scr|com|js|vbs)$", name, re.I):
                flags.append("double file extension (disguised program)")
            try:
                if ctypes.windll.kernel32.GetFileAttributesW(p) & 0x2:
                    flags.append("hidden file")
            except Exception:
                pass
            if self.s["options"].get("scan") and ext in (".exe", ".dll", ".sys", ".scr", ".msi", ".ps1", ".vbs", ".js", ".bat", ".cmd", ".jar", ".hta"):
                rec["checks"]["defender"] = self._defender_scan(p)
                if rec["checks"]["defender"] == "threat":
                    flags.append("Microsoft Defender found a threat")
            rec["flags"] = list(dict.fromkeys(flags))
            rec["scanned"] = True
            serious = [f for f in rec["flags"] if f.startswith(("Microsoft Defender", "uses a Windows", "double",
                                                                   "reported by the NetWarden community,",
                                                                   "reported by the NetWarden community as"))
                       or f == "reported by the NetWarden community"]
            if serious:
                self._finding("program", f"Suspicious program: {rec['name']}", f"{p}: " + "; ".join(rec["flags"]),
                              "high", item={"path": p})
            self._dirty = True

    @staticmethod
    def _signatures(paths):
        lst = ",".join(_psq(p) for p in paths)
        rc, out = _ps("@(" + lst + ") | ForEach-Object { $s = Get-AuthenticodeSignature -LiteralPath $_; "
                      "[pscustomobject]@{ p = $_; status = \"$($s.Status)\"; signer = $s.SignerCertificate.Subject } } "
                      "| ConvertTo-Json -Compress", timeout=120)
        res = {}
        try:
            data = json.loads(out.strip() or "[]")
            if isinstance(data, dict):
                data = [data]
            for d in data:
                signer = d.get("signer") or ""
                m = re.search(r"CN=\"?([^\",]+)", signer)
                res[_low(d["p"])] = {"status": d.get("status") or "Unknown", "signer": m.group(1) if m else None}
        except Exception:
            pass
        return res

    @staticmethod
    def _defender_scan(p):
        cands = sorted(Path(_env("ProgramData", r"C:\ProgramData"), "Microsoft", "Windows Defender", "Platform").glob("*/MpCmdRun.exe"),
                       reverse=True) + [Path(_env("ProgramFiles"), "Windows Defender", "MpCmdRun.exe")]
        exe = next((c for c in cands if c.is_file()), None)
        if not exe:
            return "not available"
        rc, _out = _run([str(exe), "-Scan", "-ScanType", "3", "-File", p, "-DisableRemediation"], timeout=180)
        return {0: "clean", 2: "threat"}.get(rc, "not scanned")

    # ------------------------------------------------------------------ system snapshot + diff
    def _snapshot(self):
        rc, out = _ps(SNAPSHOT_PS, timeout=120)
        try:
            data = json.loads(next(l for l in out.splitlines() if l.startswith("{")))
        except Exception:
            log.warning("install mode snapshot failed: %s", out[-300:])
            return {}
        snap = {}
        for cat, items in data.items():
            if isinstance(items, dict):
                items = [items]
            snap[cat] = {str(i.get("k")): {k: v for k, v in i.items() if k != "k"} for i in (items or []) if i}
        return snap

    @staticmethod
    def _read_hosts():
        try:
            return Path(_env("SystemRoot", r"C:\Windows"), "System32", "drivers", "etc", "hosts").read_text(
                encoding="utf-8", errors="replace")
        except Exception:
            return None

    def _check_system(self):
        base = self.s.get("baseline") or {}
        if not base:
            return
        cur = self._snapshot()
        if not cur:
            return
        for cat, items in cur.items():
            old = base.get(cat, {})
            for k, v in items.items():
                if k in old and old[k].get("v") == v.get("v") and cat not in ("task", "service", "driver"):
                    continue
                if k in old and cat in ("task", "service", "driver") and old[k].get("v") == v.get("v"):
                    continue
                self._system_change(cat, k, v, old.get(k))

    def _system_change(self, cat, k, v, old):
        if cat == "uninstall":
            self._app_registered(k, v, old)
            return
        title, sev = CAT_INFO.get(cat, (cat, "medium"))
        val = v.get("v", "")
        detail, item, persist_exe = "", {"cat": cat, "key": k, "value": val, "old": (old or {}).get("v")}, None
        if cat == "run":
            path, name = k.rsplit("|", 1)
            detail = f"{name} → {val}  ({path.replace('HKLM:', 'HKLM').replace('HKCU:', 'HKCU')})"
            persist_exe = exe_from_command(val)
        elif cat == "startup":
            detail = k
            persist_exe = k
        elif cat == "task":
            detail = f"{k} runs {val}"
            persist_exe = exe_from_command(val)
        elif cat in ("service", "driver"):
            detail = f"{v.get('n') or k} ({k}) runs {val}, start: {v.get('s')}"
            persist_exe = exe_from_command(val)
        elif cat == "defender":
            kind, what = k.split("|", 1)
            if kind == "realtime":
                if val != "True":
                    return
                title, detail = "Defender real-time protection turned off", "Microsoft Defender's real-time protection was disabled."
            else:
                title, detail = f"Defender exclusion added ({kind})", f"Defender now skips {kind} {what}"
        elif cat == "hosts":
            detail = "Websites can be redirected through the hosts file. NetWarden kept the old version."
        elif cat == "proxy":
            if not val and not (old or {}).get("v"):
                return
            detail = f"{k}: {(old or {}).get('v') or '(none)'} → {val or '(none)'}. A proxy can read your web traffic."
        elif cat == "rootcert":
            detail = f"{val}. A new root certificate lets its owner impersonate any website (read HTTPS traffic)."
        elif cat == "uac":
            detail = f"{k}: {(old or {}).get('v')} → {val}"
        elif cat == "firewall":
            disp, direction, action = (val.split("|") + ["", "", ""])[:3]
            if action != "Allow":
                return
            sev = "high" if direction == "Inbound" else "medium"
            title = "Firewall opened for incoming connections" if direction == "Inbound" else "Firewall allow rule added"
            detail = f"{disp} ({direction.lower()})"
        elif cat == "ifeo":
            detail = f"Starting {k} will run {val} instead"
            persist_exe = exe_from_command(val)
        elif cat == "winlogon":
            detail = f"{k}: {(old or {}).get('v')} → {val}"
            persist_exe = exe_from_command(val.split(",")[-1] if val else "")
        elif cat == "wmi":
            detail = f"WMI event consumer {k} ({val}) can run code silently at events or start-up."
        f = self._finding(cat, title, detail, sev, item=item, revert=REVERT_LABEL.get(cat))
        if persist_exe:
            pe = _low(persist_exe)
            f["item"]["exe"] = pe
            if os.path.isfile(pe) and not pe.startswith(self.sysroot + os.sep):
                rec = self._new_program(pe, persist=f"starts automatically ({CAT_INFO.get(cat, (cat,))[0].lower()})")
                if rec and not rec.get("checks"):
                    self._scan_q.append(pe)
            elif pe.startswith(self.sysroot + os.sep) and os.path.basename(pe) in SCRIPT_HOSTS:
                f["severity"] = "high"   # persistence through a script host = hidden code

    # ------------------------------------------------------------------ user actions
    def allow(self, path):
        with self.lock:
            rec = self.s["programs"].get(_low(path))
            if not rec:
                raise KeyError("unknown program")
            if rec.get("rule"):
                try:
                    self.engine.delete_rule(rec["rule"])
                except Exception:
                    pass
            rec.update(blocked=False, rule=None, allowed=True)
            self._save()
        self.engine.log("allow", f"Installation mode: {rec['name']} may use the internet.")
        return rec

    def block(self, path):
        if os.path.splitext(_low(path))[1] not in PROG_EXT:
            raise ValueError("only programs (.exe) can be blocked; a DLL or script runs inside another program")
        with self.lock:
            rec = self.s["programs"].get(_low(path))
            if not rec:
                raise KeyError("unknown program")
            rec["allowed"] = False
            if not rec["blocked"]:
                self._block(rec)
            self._save()
        return rec

    def allow_all(self):
        for p in [p for p, r in self.s["programs"].items() if r.get("blocked")]:
            self.allow(p)
        return self.info()

    def mark_installer(self, pid):
        """The user says which process is the installer (if NetWarden guessed wrong or didn't see it)."""
        import psutil
        p = psutil.Process(int(pid))
        exe = _low(p.exe())
        with self.lock:
            self.s["installer"] = {"exe": exe, "pid": p.pid, "cmd": " ".join(p.cmdline())[:500], "t": p.create_time()}
            self.s["family"][str(p.pid)] = {"exe": exe, "root": True}
            for c in p.children(recursive=True):
                self.s["family"][str(c.pid)] = {"exe": _low(c.exe())}
            self._save()
        return self.info()

    def recent_processes(self):
        """Processes started since installation mode began (to pick the installer from)."""
        import psutil
        out = []
        for p in psutil.process_iter(["pid", "name", "exe", "create_time"]):
            if (p.info["create_time"] or 0) >= self.s.get("started", time.time()) and p.info["exe"]:
                out.append({"pid": p.info["pid"], "name": p.info["name"], "exe": p.info["exe"]})
        return out[-60:]

    def revert(self, fid):
        with self.lock:
            f = next((x for x in self.s["findings"] if x["id"] == fid), None)
        if f is None:
            raise KeyError("unknown change")
        if f.get("reverted"):
            return f
        it = f["item"]
        cat, k, old = it.get("cat"), it.get("key"), it.get("old")
        ps = None
        if cat == "run":
            path, name = k.rsplit("|", 1)
            ps = f"Remove-ItemProperty -LiteralPath {_psq(path)} -Name {_psq(name)} -ErrorAction Stop"
        elif cat == "startup":
            q = self.dir / "quarantine"
            q.mkdir(exist_ok=True)
            shutil.move(k, q / (str(int(time.time())) + "_" + os.path.basename(k)))
        elif cat == "task":
            tp, tn = k.rsplit("\\", 1)
            ps = f"Disable-ScheduledTask -TaskPath {_psq(tp + chr(92))} -TaskName {_psq(tn)} -ErrorAction Stop | Out-Null"
        elif cat == "service":
            ps = (f"Stop-Service -Name {_psq(k)} -Force -ErrorAction SilentlyContinue; "
                  f"Set-Service -Name {_psq(k)} -StartupType Disabled -ErrorAction Stop")
        elif cat == "driver":
            rc, out = _run(["sc.exe", "config", k, "start=", "disabled"])
            if rc != 0:
                raise ValueError(out.strip()[:200])
        elif cat == "defender":
            kind, what = k.split("|", 1)
            ps = {"path": f"Remove-MpPreference -ExclusionPath {_psq(what)}",
                  "process": f"Remove-MpPreference -ExclusionProcess {_psq(what)}",
                  "extension": f"Remove-MpPreference -ExclusionExtension {_psq(what)}",
                  "realtime": "Set-MpPreference -DisableRealtimeMonitoring $false"}[kind]
        elif cat == "hosts":
            orig = self.s.get("baseline_hosts")
            if orig is None:
                raise ValueError("the original hosts file wasn't saved")
            Path(_env("SystemRoot", r"C:\Windows"), "System32", "drivers", "etc", "hosts").write_text(orig, encoding="utf-8")
        elif cat == "proxy":
            key = "'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings'"
            ps = (f"Remove-ItemProperty -Path {key} -Name {_psq(k)} -ErrorAction SilentlyContinue" if old in (None, "")
                  else f"Set-ItemProperty -Path {key} -Name {_psq(k)} -Value {_psq(old)}")
        elif cat == "rootcert":
            store, thumb = k.split("|", 1)
            ps = f"Remove-Item -LiteralPath {_psq(f'Cert:/{store}/Root/{thumb}')} -ErrorAction Stop"
        elif cat == "uac":
            ps = (f"Set-ItemProperty -Path 'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' "
                  f"-Name {_psq(k)} -Value {int(old or 1)} -Type DWord")
        elif cat == "firewall":
            ps = f"Disable-NetFirewallRule -Name {_psq(k)} -ErrorAction Stop"
        elif cat == "ifeo":
            ps = (f"Remove-ItemProperty -LiteralPath {_psq('HKLM:/SOFTWARE/Microsoft/Windows NT/CurrentVersion/Image File Execution Options/' + k)} "
                  f"-Name Debugger -ErrorAction Stop")
        elif cat == "winlogon":
            if not old:
                raise ValueError("the original value wasn't saved")
            ps = (f"Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon' "
                  f"-Name {_psq(k)} -Value {_psq(old)}")
        elif cat == "wmi":
            ps = (f"Get-CimInstance -Namespace root\\subscription -ClassName __EventConsumer | "
                  f"Where-Object {{ $_.Name -eq {_psq(k)} }} | Remove-CimInstance")
        else:
            raise ValueError("this change can't be undone automatically")
        if ps:
            rc, out = _ps(ps + "; 'ok'")
            if rc != 0 or "ok" not in out:
                raise ValueError(out.strip()[-200:] or "undo failed")
        f["reverted"] = True
        self._save()
        self.engine.log("allow", f"Installation mode: undone: {f['title']} ({f['detail'][:120]})")
        return f

    # ------------------------------------------------------------------ report document
    def report(self, fmt="html"):
        """-> (bytes, file name, content type) for the current / last session."""
        from . import installreport as R
        if not self.s.get("started"):
            raise KeyError("installation mode hasn't been used yet")
        with self.lock:
            data = R.build(self)
        stamp = time.strftime("%Y-%m-%d_%H%M", time.localtime(self.s["started"]))
        inst = os.path.splitext(os.path.basename((self.s.get("installer") or {}).get("exe") or "install"))[0]
        name = re.sub(r"[^A-Za-z0-9_.-]+", "_", f"NetWarden-install-report_{inst}_{stamp}")
        if fmt == "json":
            return R.to_json(data), name + ".json", "application/json"
        return R.to_html(data), name + ".html", "text/html; charset=utf-8"

    def save_report(self):
        """Keep a copy of the finished session's report in data/installmode/reports (last 20)."""
        try:
            d = self.dir / "reports"
            d.mkdir(exist_ok=True)
            for fmt in ("html", "json"):
                body, name, _ = self.report(fmt)
                (d / name).write_bytes(body)
            self.s["report_file"] = str(d / name.replace(".json", ".html"))
            self._save()
            old = sorted(d.glob("*.html"), key=lambda p: p.stat().st_mtime)[:-20]
            for p in old:
                p.unlink(missing_ok=True)
                p.with_suffix(".json").unlink(missing_ok=True)
            self.engine.log("info", f"Installation report saved: {self.s['report_file']}")
        except Exception:
            log.exception("install mode: saving the report failed")

    # ------------------------------------------------------------------ UI
    def info(self, full=True):
        s = self.s
        if not s.get("started"):
            return {"active": False, "available": not self.engine.sim and self.engine.admin}
        if not full:   # once a second for the Beginner view and the banner: just the counts
            return {"active": s.get("active", False), "available": not self.engine.sim and self.engine.admin,
                    "started": s.get("started"), "finished": s.get("finished"), "installer": s.get("installer"),
                    "counts": {"programs": len(s.get("programs", {})),
                               "blocked": sum(1 for r in s.get("programs", {}).values() if r.get("blocked")),
                               "high": sum(1 for f in s.get("findings", []) if f["severity"] == "high" and not f.get("reverted")),
                               "outside_high": sum(1 for g in s.get("outside", {}).values() if g["severity"] == "high")}}
        progs = sorted(s.get("programs", {}).values(), key=lambda r: (not r.get("blocked"), -len(r.get("flags", [])), r["first"]))
        outside = sorted(s.get("outside", {}).values(),
                         key=lambda g: ({"high": 0, "medium": 1, "info": 2}[g["severity"]], -g["count"]))
        fnd = sorted(({k: v for k, v in f.items() if k != "_key"} for f in s.get("findings", [])),
                     key=lambda f: ({"high": 0, "medium": 1, "info": 2}[f["severity"]], -f["t"]))
        return {
            "active": s.get("active", False), "available": not self.engine.sim and self.engine.admin,
            "started": s.get("started"), "finished": s.get("finished"), "options": s.get("options", {}),
            "installer": s.get("installer"), "roots": s.get("roots", []), "programs": progs[:300],
            "findings": fnd[:300], "outside": outside[:200], "processes": s.get("processes", [])[-150:][::-1],
            "report_file": s.get("report_file"), "root_why": s.get("root_why", {}), "ended_by": s.get("ended_by"), "ends_at": (s.get("started", 0) + self.max_age()) if s.get("active") else None,
            "snapshot_ok": s.get("snap_ok", False), "error": self.error,
            "watch_overflows": sum(w.overflows for w in self.watchers),
            "counts": {"programs": len(s.get("programs", {})),
                       "blocked": sum(1 for r in s.get("programs", {}).values() if r.get("blocked")),
                       "high": sum(1 for f in s.get("findings", []) if f["severity"] == "high" and not f.get("reverted")),
                       "outside_high": sum(1 for g in s.get("outside", {}).values() if g["severity"] == "high")},
        }
