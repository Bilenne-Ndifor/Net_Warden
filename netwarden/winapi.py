"""Windows back end: Windows Firewall rules, QoS throttling policies, WinDivert sniffing,
TCP connection reset and process metadata. Everything here needs Administrator rights."""
from __future__ import annotations

import ctypes
import os
import socket
import struct
import subprocess
import threading
import time
from collections import deque

import psutil

from .dnsparse import DnsMap, parse_dns_response
from .util import RULE_PREFIX, is_loopback

CREATE_NO_WINDOW = 0x08000000


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _run(cmd, timeout=20):
    """Run a command string (Windows passes it to CreateProcess verbatim, so quoting is exact)."""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           creationflags=CREATE_NO_WINDOW, errors="replace")
        out = (p.stdout or "") + (p.stderr or "")
        return p.returncode == 0, out.strip()
    except Exception as e:  # noqa: BLE001
        return False, str(e)


def _ps(script, timeout=30):
    return _run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                 "-Command", script], timeout=timeout)


def _psq(s: str) -> str:
    return "'" + str(s).replace("'", "''") + "'"


# --------------------------------------------------------------------------- firewall
class WindowsFirewall:
    """Windows Firewall rules, all named NetWarden_<rule>_<n>.

    Uses the firewall's COM interface (HNetCfg.FwPolicy2, via pywin32) when available: adding or removing a
    rule takes milliseconds instead of a netsh process each (~0.2 s), which matters with many rules
    (block-all decisions, watchlist blocks). Falls back to netsh / PowerShell if COM isn't available."""

    COM_DIR = {"in": 1, "out": 2}
    COM_PROTO = {"tcp": 6, "udp": 17}

    def __init__(self):
        self.com_error = None
        try:
            import pythoncom  # noqa: F401
            import win32com.client  # noqa: F401
            self.com_ok = True
        except Exception as e:  # noqa: BLE001
            self.com_ok = False
            self.com_error = f"pywin32 not installed ({e}); using netsh"

    def _policy(self):
        import pythoncom
        import win32com.client
        pythoncom.CoInitialize()          # per thread; harmless if already done
        return win32com.client.Dispatch("HNetCfg.FwPolicy2")

    def _com_add(self, name, spec):
        import win32com.client
        rule = win32com.client.Dispatch("HNetCfg.FWRule")
        rule.Name = name
        rule.Description = "Managed by NetWarden"
        rule.Grouping = "NetWarden"
        rule.Direction = self.COM_DIR[spec["dir"]]
        rule.Action = 1 if spec.get("action") == "allow" else 0
        rule.Profiles = 0x7FFFFFFF
        if spec.get("program"):
            rule.ApplicationName = spec["program"]
        if spec.get("protocol"):
            rule.Protocol = self.COM_PROTO[spec["protocol"].lower()]
            if spec.get("remoteport"):
                rule.RemotePorts = str(spec["remoteport"])
        if spec.get("remoteip"):
            rule.RemoteAddresses = spec["remoteip"]
        rule.Enabled = True
        self._policy().Rules.Add(rule)

    def add(self, name: str, spec: dict):
        if self.com_ok:
            try:
                self._com_add(name, spec)
                return True, "ok"
            except Exception as e:  # noqa: BLE001
                self.com_error = f"COM add failed ({e}); using netsh"
        return self._netsh_add(name, spec)

    def _netsh_add(self, name: str, spec: dict):
        parts = ["netsh advfirewall firewall add rule", f"name={name}", f"dir={spec['dir']}",
                 f"action={spec.get('action', 'block')}", "enable=yes", "profile=any",
                 f'description="Managed by NetWarden"']
        if spec.get("program"):
            parts.append(f'program="{spec["program"]}"')
        if spec.get("remoteip"):
            parts.append(f"remoteip={spec['remoteip']}")
        if spec.get("protocol"):
            parts.append(f"protocol={spec['protocol'].upper()}")
            if spec.get("remoteport"):
                parts.append(f"remoteport={spec['remoteport']}")
        return _run(" ".join(parts))

    def _com_remove(self, name):
        rules = self._policy().Rules
        for _ in range(50):                    # several rules can share a name
            try:
                rules.Item(name)
            except Exception:
                return
            rules.Remove(name)

    def remove(self, name: str):
        if self.com_ok:
            try:
                self._com_remove(name)
                return True, "ok"
            except Exception as e:  # noqa: BLE001
                self.com_error = f"COM remove failed ({e}); using netsh"
        ok, out = _run(f"netsh advfirewall firewall delete rule name={name}")
        if not ok and "No rules match" in out:
            return True, out
        return ok, out

    def _com_names(self):
        return {r.Name for r in self._policy().Rules if (r.Name or "").startswith(RULE_PREFIX)}

    def cleanup(self, keep_prefix: str | None = None):
        if self.com_ok:
            try:
                for n in self._com_names():
                    if not (keep_prefix and n.startswith(keep_prefix)):
                        self._com_remove(n)
                return True, "ok"
            except Exception as e:  # noqa: BLE001
                self.com_error = f"COM cleanup failed ({e}); using PowerShell"
        keep = f" | Where-Object {{ $_.DisplayName -notlike '{keep_prefix}*' }}" if keep_prefix else ""
        return _ps(f"Get-NetFirewallRule -DisplayName '{RULE_PREFIX}*' -ErrorAction SilentlyContinue{keep} "
                   f"| Remove-NetFirewallRule -ErrorAction SilentlyContinue; 'ok'")

    def list_names(self) -> set[str]:
        if self.com_ok:
            try:
                return self._com_names()
            except Exception as e:  # noqa: BLE001
                self.com_error = f"COM list failed ({e}); using PowerShell"
        ok, out = _ps(f"Get-NetFirewallRule -DisplayName '{RULE_PREFIX}*' -ErrorAction SilentlyContinue "
                      f"| ForEach-Object {{ $_.DisplayName }}")
        return {l.strip() for l in out.splitlines() if l.strip().startswith(RULE_PREFIX)} if ok else set()

    # ---- profile policy (block-all mode)
    def get_profiles(self) -> dict:
        """{'Domain': {'enabled': True, 'out': 'NotConfigured'}, 'Private': ..., 'Public': ...}"""
        ok, out = _ps("Get-NetFirewallProfile | ForEach-Object { '{0}|{1}|{2}' -f $_.Name, $_.Enabled, $_.DefaultOutboundAction }")
        res = {}
        for line in out.splitlines():
            parts = line.strip().split("|")
            if len(parts) == 3 and parts[0] in ("Domain", "Private", "Public"):
                res[parts[0]] = {"enabled": parts[1].strip().lower() == "true", "out": parts[2].strip()}
        return res

    def set_outbound(self, actions: dict):
        """actions: {'Domain': 'Block', 'Private': 'Block', 'Public': 'Block'} (or Allow / NotConfigured)."""
        cmds = [f"Set-NetFirewallProfile -Name {n} -DefaultOutboundAction {a}" for n, a in actions.items()
                if a in ("Block", "Allow", "NotConfigured")]
        return _ps("; ".join(cmds) + "; 'ok'") if cmds else (True, "")

    def enable_all(self):
        return _ps("Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True; 'ok'")

    def set_audit(self, enable: bool):
        return set_connection_audit(enable)


    # ---- failsafe: a timed block (pause) must end even if NetWarden is killed or crashes
    def schedule_expiry(self, tag: str, ts: float):
        """Register a one-shot Windows task (as SYSTEM) that deletes NetWarden_<tag>_* rules at ts."""
        import base64
        import datetime as _dt
        task = f"Expire_{tag}"
        inner = (f"Get-NetFirewallRule -DisplayName '{RULE_PREFIX}{tag}_*' -ErrorAction SilentlyContinue | "
                 f"Remove-NetFirewallRule; Unregister-ScheduledTask -TaskName '{task}' -TaskPath '\\NetWarden\\' "
                 f"-Confirm:$false")
        enc = base64.b64encode(inner.encode("utf-16-le")).decode()
        when = _dt.datetime.fromtimestamp(ts + 5).strftime("%Y-%m-%dT%H:%M:%S")
        script = (
            "$sys = (New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18'))"
            ".Translate([System.Security.Principal.NTAccount]).Value; "
            f"$a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -NonInteractive "
            f"-WindowStyle Hidden -EncodedCommand {enc}'; "
            f"$t = New-ScheduledTaskTrigger -Once -At ([datetime]::ParseExact('{when}', 'yyyy-MM-ddTHH:mm:ss', "
            "[Globalization.CultureInfo]::InvariantCulture)); "
            "$p = New-ScheduledTaskPrincipal -UserId $sys -LogonType ServiceAccount -RunLevel Highest; "
            "$s = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries; "
            f"Register-ScheduledTask -TaskName '{task}' -TaskPath '\\NetWarden\\' -Action $a -Trigger $t "
            "-Principal $p -Settings $s -Force | Out-Null; 'ok'")
        return _ps(script)

    def cancel_expiry(self, tag: str):
        return _ps(f"Unregister-ScheduledTask -TaskName 'Expire_{tag}' -TaskPath '\\NetWarden\\' "
                   f"-Confirm:$false -ErrorAction SilentlyContinue; 'ok'")

    def list_expiry(self) -> set[str]:
        ok, out = _ps("Get-ScheduledTask -TaskPath '\\NetWarden\\' -ErrorAction SilentlyContinue | "
                      "ForEach-Object { $_.TaskName }")
        return {l.strip()[7:] for l in out.splitlines() if l.strip().startswith("Expire_")} if ok else set()


def get_critical_ips() -> list[str]:
    """Default gateways + DNS servers: blocking these cuts the whole PC off."""
    ok, out = _ps("Get-NetIPConfiguration -ErrorAction SilentlyContinue | ForEach-Object { "
                  "$_.IPv4DefaultGateway.NextHop; $_.IPv6DefaultGateway.NextHop; $_.DNSServer.ServerAddresses }")
    import ipaddress
    res = []
    for line in out.splitlines():
        v = line.strip().split("%")[0]
        try:
            a = ipaddress.ip_address(v)
            if not a.is_unspecified and not a.is_loopback:
                res.append(str(a))
        except ValueError:
            continue
    return res


AUDIT_GUID = "{0CCE9226-69AE-11D9-BED3-505054503030}"  # Filtering Platform Connection (locale-independent)


def set_connection_audit(enable: bool):
    """Turn on/off logging of blocked connections (Security event 5157)."""
    return _run(f'auditpol /set /subcategory:"{AUDIT_GUID}" /failure:{"enable" if enable else "disable"}')


class WindowsQos:
    """Outbound bandwidth throttling with Windows QoS policies (ActiveStore = not persisted)."""

    def add(self, name: str, spec: dict):
        cond = []
        if spec.get("app"):
            cond.append(f"-AppPathNameMatchCondition {_psq(spec['app'])}")
        if spec.get("dst"):
            cond.append(f"-IPDstPrefixMatchCondition {_psq(spec['dst'])}")
        if spec.get("port_start"):
            cond.append(f"-IPDstPortStartMatchCondition {spec['port_start']} "
                        f"-IPDstPortEndMatchCondition {spec['port_end']}")
        cond.append(f"-IPProtocolMatchCondition {spec.get('proto', 'Both')}")
        script = (f"New-NetQosPolicy -Name {_psq(name)} {' '.join(cond)} "
                  f"-ThrottleRateActionBitsPerSecond {int(spec['bits'])} "
                  f"-PolicyStore ActiveStore -Confirm:$false | Out-Null; 'ok'")
        return _ps(script)

    def remove(self, name: str):
        return _ps(f"Remove-NetQosPolicy -Name {_psq(name)} -PolicyStore ActiveStore "
                   f"-Confirm:$false -ErrorAction SilentlyContinue; 'ok'")

    def cleanup(self):
        return _ps(f"Get-NetQosPolicy -PolicyStore ActiveStore -ErrorAction SilentlyContinue | "
                   f"Where-Object {{ $_.Name -like '{RULE_PREFIX}*' }} | "
                   f"Remove-NetQosPolicy -PolicyStore ActiveStore -Confirm:$false; 'ok'")

    def list_names(self) -> set[str]:
        ok, out = _ps(f"Get-NetQosPolicy -PolicyStore ActiveStore -ErrorAction SilentlyContinue | "
                      f"Where-Object {{ $_.Name -like '{RULE_PREFIX}*' }} | ForEach-Object {{ $_.Name }}")
        return {l.strip() for l in out.splitlines() if l.strip().startswith(RULE_PREFIX)} if ok else set()


# --------------------------------------------------------------------------- tcp reset
class _MIB_TCPROW(ctypes.Structure):
    _fields_ = [("dwState", ctypes.c_ulong), ("dwLocalAddr", ctypes.c_ulong),
                ("dwLocalPort", ctypes.c_ulong), ("dwRemoteAddr", ctypes.c_ulong),
                ("dwRemotePort", ctypes.c_ulong)]


def kill_tcp(laddr: str, lport: int, raddr: str, rport: int) -> bool:
    """Reset an IPv4 TCP connection (MIB_TCP_STATE_DELETE_TCB). IPv6 is not supported by Windows."""
    if ":" in laddr or ":" in raddr:
        return False
    try:
        row = _MIB_TCPROW(12,
                          struct.unpack("<I", socket.inet_aton(laddr))[0], socket.htons(lport),
                          struct.unpack("<I", socket.inet_aton(raddr))[0], socket.htons(rport))
        return ctypes.windll.iphlpapi.SetTcpEntry(ctypes.byref(row)) == 0
    except Exception:
        return False


# --------------------------------------------------------------------------- file description
def file_description(path: str) -> str | None:
    """Read FileDescription from an exe's version resource, e.g. 'Google Chrome'."""
    try:
        from ctypes import wintypes
        ver = ctypes.windll.version
        ver.GetFileVersionInfoSizeW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
        ver.GetFileVersionInfoW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p]
        ver.VerQueryValueW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR,
                                       ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.UINT)]
        size = ver.GetFileVersionInfoSizeW(path, None)
        if not size:
            return None
        buf = ctypes.create_string_buffer(size)
        if not ver.GetFileVersionInfoW(path, 0, size, buf):
            return None
        lp, ln = ctypes.c_void_p(), wintypes.UINT()
        pages = []
        if ver.VerQueryValueW(buf, "\\VarFileInfo\\Translation", ctypes.byref(lp), ctypes.byref(ln)) and ln.value >= 4:
            arr = ctypes.cast(lp, ctypes.POINTER(ctypes.c_ushort * 2)).contents
            pages.append((arr[0], arr[1]))
        pages += [(0x0409, 0x04B0), (0x0409, 0x04E4), (0x0000, 0x04B0)]
        for lang, cp in pages:
            sub = f"\\StringFileInfo\\{lang:04x}{cp:04x}\\FileDescription"
            if ver.VerQueryValueW(buf, sub, ctypes.byref(lp), ctypes.byref(ln)) and ln.value:
                s = ctypes.wstring_at(lp.value, ln.value).rstrip("\x00").strip()
                if s:
                    return s
    except Exception:
        return None
    return None


# --------------------------------------------------------------------------- WinDivert
class Sniffer(threading.Thread):
    """Passive copy of every TCP/UDP packet (WinDivert SNIFF mode) -> per-flow byte counters."""

    def __init__(self, dns: DnsMap):
        super().__init__(daemon=True, name="sniffer")
        import pydivert  # noqa: F401  (raises ImportError if missing)
        self.pydivert = pydivert
        self.dns = dns
        self.cur: dict = {}
        self.running = True
        self.packets = 0
        self.error = None
        # Loopback traffic (incl. NetWarden's own UI) is dropped in the driver, not in Python.
        try:
            self.w = pydivert.WinDivert("(tcp or udp) and not loopback", flags=pydivert.Flag.SNIFF)
            self.w.open()
        except Exception:
            self.w = pydivert.WinDivert("tcp or udp", flags=pydivert.Flag.SNIFF)
            self.w.open()
        for param, val in ((pydivert.Param.QUEUE_LEN, 8192), (pydivert.Param.QUEUE_TIME, 2048)):
            try:
                self.w.set_param(param, val)
            except Exception:
                pass

    def run(self):
        try:
            recv = self._fast_recv()
        except Exception:  # noqa: BLE001  (pydivert internals changed: use its public API)
            recv = None
        if recv is not None:
            self._run_fast(recv)
        else:
            self._run_pydivert()

    # ---- fast path: one reused buffer, header fields read with struct (no Packet objects).
    # A busy download is 50-100k packets/s, so per-packet Python work must be minimal.
    def _fast_recv(self):
        from pydivert import windivert_dll
        from pydivert.windivert_dll.structs import WinDivertAddress
        handle = self.w._handle
        if handle is None:
            return None
        size = 65535
        buf = bytearray(size)
        cbuf = (ctypes.c_char * size).from_buffer(buf)
        addr = WinDivertAddress()
        rlen = ctypes.c_uint(0)
        f = windivert_dll.WinDivertRecv
        ref_len, ref_addr = ctypes.byref(rlen), ctypes.byref(addr)

        def recv():
            f(handle, cbuf, size, ref_len, ref_addr)  # raises OSError on failure / close
            return buf, rlen.value, addr.Outbound
        return recv

    def _run_fast(self, recv):
        unpack = struct.unpack_from
        while self.running:
            try:
                b, n, outbound = recv()
            except Exception as e:  # noqa: BLE001
                if not self.running:
                    break
                self.error = str(e)
                time.sleep(0.05)
                continue
            try:
                self.packets += 1
                v = b[0] >> 4
                if v == 4:
                    off = (b[0] & 15) * 4
                    proto = b[9]
                    src, dst = bytes(b[12:16]), bytes(b[16:20])
                elif v == 6:
                    proto, off = b[6], 40
                    while proto in (0, 43, 60, 44) and off + 8 <= n:  # skip IPv6 extension headers
                        proto, off = b[off], off + (8 if proto == 44 else (b[off + 1] + 1) * 8)
                    src, dst = bytes(b[8:24]), bytes(b[24:40])
                else:
                    continue
                if proto == 6:
                    p = "tcp"
                elif proto == 17:
                    p = "udp"
                else:
                    continue
                sport, dport = unpack(">HH", b, off)
                cur = self.cur
                if outbound:
                    k = (p, sport, dst, dport)
                    c = cur.get(k)
                    if c is None:
                        cur[k] = [n, 0]
                    else:
                        c[0] += n
                else:
                    k = (p, dport, src, sport)
                    c = cur.get(k)
                    if c is None:
                        cur[k] = [0, n]
                    else:
                        c[1] += n
                    if sport == 53 and p == "udp":
                        r = parse_dns_response(bytes(b[off + 8:n]))
                        if r:
                            self.dns.learn(*r)
            except Exception:
                continue

    def _run_pydivert(self):
        while self.running:
            try:
                p = self.w.recv()  # blocking is fastest; stop() closes the handle to unblock
            except Exception as e:  # noqa: BLE001
                if not self.running:
                    break
                self.error = str(e)
                time.sleep(0.05)
                continue
            try:
                self.packets += 1
                proto = "tcp" if p.tcp is not None else "udp"
                size = len(p.raw)
                if p.is_outbound:
                    rip, lport, rport = p.dst_addr, p.src_port, p.dst_port
                    if is_loopback(rip):
                        continue
                    k = (proto, lport, rip, rport)
                    c = self.cur.get(k)
                    if c is None:
                        self.cur[k] = [size, 0]
                    else:
                        c[0] += size
                else:
                    rip, lport, rport = p.src_addr, p.dst_port, p.src_port
                    if is_loopback(rip):
                        continue
                    k = (proto, lport, rip, rport)
                    c = self.cur.get(k)
                    if c is None:
                        self.cur[k] = [0, size]
                    else:
                        c[1] += size
                    if proto == "udp" and rport == 53:
                        r = parse_dns_response(bytes(p.payload or b""))
                        if r:
                            self.dns.learn(*r)
            except Exception:
                continue

    def drain(self) -> dict:
        """{(proto, lport, remote_ip_str, rport): [up, down]}. The fast path keys flows by raw
        address bytes; they are converted to strings here, once per flow instead of per packet."""
        d, self.cur = self.cur, {}
        out = {}
        names: dict[bytes, str] = {}
        for (p, lport, rip, rport), v in d.items():
            if isinstance(rip, bytes):
                s = names.get(rip)
                if s is None:
                    try:
                        s = names[rip] = socket.inet_ntop(socket.AF_INET if len(rip) == 4 else socket.AF_INET6, rip)
                    except (OSError, ValueError):
                        continue
                rip = s
                if is_loopback(rip):
                    continue
            k = (p, lport, rip, rport)
            o = out.get(k)
            if o is None:
                out[k] = v
            else:
                o[0] += v[0]
                o[1] += v[1]
        return out

    def stop(self):
        self.running = False
        try:
            self.w.close()
        except Exception:
            pass


class Dropper:
    """'Pause internet', instant and clean: takes all non-loopback IP traffic and, instead of silently
    dropping it, ends open TCP connections with a reset and refuses DNS lookups at once (see pausefx),
    while DHCP and IPv6 neighbour discovery keep working. Apps see a normal disconnect and reconnect
    by themselves when the pause ends. Everything else, including QUIC/UDP streams, is dropped."""

    FILTER = ("(ip and ip.DstAddr != 127.0.0.1 and ip.SrcAddr != 127.0.0.1) or "
              "(ipv6 and ipv6.DstAddr != ::1 and ipv6.SrcAddr != ::1)")

    def __init__(self, filter=None):
        import pydivert
        self.pydivert = pydivert
        self.w = pydivert.WinDivert(filter or self.FILTER, priority=-500)   # (narrow filter: self-test)
        self.w.open()
        self.running = True
        self.resets = self.refused = 0
        threading.Thread(target=self._run, daemon=True, name="pause").start()

    def _run(self):
        from . import pausefx
        pd = self.pydivert
        while self.running:
            try:
                p = self.w.recv()
            except Exception:  # noqa: BLE001  (handle closed, or a bad packet)
                if not self.running:
                    break
                time.sleep(0.01)
                continue
            try:
                raw = bytes(p.raw)
                if pausefx.keep(raw):
                    self.w.send(p)
                    continue
                if p.is_outbound:
                    reply = pausefx.tcp_reset(raw)
                    if reply:
                        self.resets += 1
                    else:
                        reply = pausefx.dns_refused(raw)
                        self.refused += bool(reply)
                    if reply:
                        self.w.send(pd.Packet(reply, p.interface, pd.Direction.INBOUND))
            except Exception:  # noqa: BLE001  (never let one packet stop the pause)
                pass
            # anything else: dropped (not sent on)

    def close(self):
        self.running = False
        try:
            self.w.close()
        except Exception:
            pass


def flush_dns_cache():
    """Forget cached lookups (including ones that failed during a pause)."""
    try:
        return bool(ctypes.windll.dnsapi.DnsFlushResolverCache())
    except Exception:
        return False


# --------------------------------------------------------------------------- blocked-connection watcher
def device_path_map() -> dict[str, str]:
    """'\\device\\harddiskvolume3' -> 'C:' for every drive letter."""
    m = {}
    buf = ctypes.create_unicode_buffer(1024)
    for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
        try:
            if ctypes.windll.kernel32.QueryDosDeviceW(f"{letter}:", buf, 1024):
                m[buf.value.lower()] = f"{letter}:"
        except Exception:
            continue
    return m


class AuditWatcher:
    """Subscribes to Security event 5157 (connection blocked by WFP) and queues outbound attempts."""

    QUERY_OUT = ("*[System[(EventID=5157)]] and "
                 "*[EventData[Data[@Name='Direction']='%%14593']]")
    QUERY_ANY = "*[System[(EventID=5157)]]"

    def __init__(self):
        from ctypes import wintypes
        self.queue = deque(maxlen=5000)
        self.error = None
        self.events = 0
        self.devmap = device_path_map()
        self._devmap_t = time.time()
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
        self._cb = self.CB(self._callback)  # keep a reference: ctypes callbacks must stay alive
        self.handle = None
        for q in (self.QUERY_OUT, self.QUERY_ANY):
            h = w.EvtSubscribe(None, None, "Security", q, None, None, self._cb, 1)  # 1 = future events
            if h:
                self.handle = h
                break
        if not self.handle:
            raise OSError(f"EvtSubscribe failed ({ctypes.get_last_error()})")

    def _render(self, ev) -> str | None:
        from ctypes import wintypes
        used, count = wintypes.DWORD(), wintypes.DWORD()
        self.w.EvtRender(None, ev, 1, 0, None, ctypes.byref(used), ctypes.byref(count))
        if not used.value:
            return None
        buf = ctypes.create_string_buffer(used.value)
        if not self.w.EvtRender(None, ev, 1, used.value, buf, ctypes.byref(used), ctypes.byref(count)):
            return None
        return buf.raw[:used.value].decode("utf-16-le", "replace").rstrip("\x00")

    def _callback(self, action, ctx, ev):
        try:
            if action != 1:  # EvtSubscribeActionDeliver
                return 0
            xml = self._render(ev)
            if xml:
                self.events += 1
                a = self._parse(xml)
                if a:
                    self.queue.append(a)
        except Exception as e:  # noqa: BLE001
            self.error = str(e)
        return 0

    def _parse(self, xml: str):
        import xml.etree.ElementTree as ET
        root = ET.fromstring(xml)
        data = {}
        for el in root.iter():
            if el.tag.endswith("Data") and el.get("Name"):
                data[el.get("Name").lower()] = (el.text or "").strip()
        if data.get("direction") != "%%14593":
            return None
        app = data.get("application") or ""
        pid = int(data.get("processid") or 0)
        exe = None
        try:
            exe = psutil.Process(pid).exe() if pid > 4 else None
        except Exception:
            exe = None
        if not exe:
            exe = self.to_dos(app)
        proto = {"6": "tcp", "17": "udp"}.get(data.get("protocol", ""), data.get("protocol", ""))
        if proto not in ("tcp", "udp"):
            return None
        try:
            port = int(data.get("destport") or 0)
        except ValueError:
            port = 0
        return {"t": time.time(), "pid": pid, "app": exe, "ip": data.get("destaddress", ""),
                "port": port, "proto": proto}

    def to_dos(self, app: str) -> str | None:
        if not app or app == "-":
            return None
        if app.lower() == "system":
            return "System"
        low = app.lower()
        if time.time() - self._devmap_t > 300:
            self.devmap, self._devmap_t = device_path_map(), time.time()
        for dev, letter in self.devmap.items():
            if low.startswith(dev + "\\"):
                return letter + app[len(dev):]
        return app

    def drain(self):
        out = []
        while self.queue:
            out.append(self.queue.popleft())
        return out

    def close(self):
        if self.handle:
            try:
                self.w.EvtClose(self.handle)
            except Exception:
                pass
            self.handle = None


# --------------------------------------------------------------------------- data source
class RealSource:
    """Feeds the Monitor from the live system."""

    def __init__(self):
        self.dns = DnsMap()
        self.sniffer = None
        self.sniffer_error = None
        try:
            self.sniffer = Sniffer(self.dns)
            self.sniffer.start()
        except ImportError:
            self.sniffer_error = "pydivert is not installed (run run.bat to install dependencies)"
        except Exception as e:  # noqa: BLE001
            self.sniffer_error = f"WinDivert could not start: {e}. Run as Administrator; some antivirus tools block WinDivert."
        self.watcher = None
        self.watcher_error = None
        try:
            self.watcher = AuditWatcher()
        except Exception as e:  # noqa: BLE001
            self.watcher_error = f"Can't watch blocked connections: {e}"
        self._proc: dict[int, tuple[float, dict]] = {}
        self._desc: dict[str, str | None] = {}
        self._services: dict[int, list[str]] = {}
        self._services_t = 0.0

    # psutil-compatible connection list
    def connections(self):
        try:
            return psutil.net_connections(kind="inet")
        except Exception:
            return []

    def _refresh_services(self):
        if time.time() - self._services_t < 30:
            return
        self._services_t = time.time()
        m: dict[int, list[str]] = {}
        try:
            for s in psutil.win_service_iter():
                try:
                    pid = s.pid()
                    if pid:
                        m.setdefault(pid, []).append(s.display_name())
                except Exception:
                    continue
        except Exception:
            pass
        self._services = m
        for _ct, info, _t in list(self._proc.values()):
            info["services"] = m.get(info["pid"], [])

    PROC_RECHECK = 10.0  # seconds before a cached PID is re-validated (guards against PID reuse)

    def proc_info(self, pid: int) -> dict:
        """Called for every connection and flow, every second: must stay cheap. Opening the process
        (psutil.Process + create_time) costs ~0.5 ms, far more for protected processes, so a cached
        PID is only re-validated every PROC_RECHECK seconds."""
        self._refresh_services()
        now = time.monotonic()
        cached = self._proc.get(pid)
        if cached and now - cached[2] < self.PROC_RECHECK:
            return cached[1]
        try:
            p = psutil.Process(pid)
            ct = p.create_time()
        except Exception:
            ct = None
            p = None
        if cached and cached[0] == ct:
            info = cached[1]
            info["services"] = self._services.get(pid, [])
            self._proc[pid] = (ct, info, now)
            return info
        name, exe, user = f"pid {pid}", None, None
        if pid == 4:
            name, exe = "System", "System"
        elif p is not None:
            try:
                name = p.name()
            except Exception:
                pass
            try:
                exe = p.exe() or None
            except Exception:
                exe = None
            try:
                user = p.username()
            except Exception:
                user = None
        friendly = None
        if exe and exe != "System":
            if exe not in self._desc:
                self._desc[exe] = file_description(exe)
            friendly = self._desc[exe]
        info = {"pid": pid, "name": name, "exe": exe, "friendly": friendly or _pretty(name),
                "user": user, "services": self._services.get(pid, [])}
        self._proc[pid] = (ct, info, now)
        if len(self._proc) > 4000:
            self._proc.clear()
        return info

    def drain(self):
        return self.sniffer.drain() if self.sniffer else {}

    def net_io(self):
        up = down = 0
        try:
            for nic, c in psutil.net_io_counters(pernic=True).items():
                if "loopback" in nic.lower():
                    continue
                up += c.bytes_sent
                down += c.bytes_recv
        except Exception:
            pass
        return up, down

    def per_app_bytes(self) -> bool:
        return self.sniffer is not None

    def critical_ips(self):
        return get_critical_ips()

    def drain_attempts(self):
        return self.watcher.drain() if self.watcher else []

    def make_dropper(self):
        return Dropper()

    def after_pause(self):
        """The internet is back: clear lookups that failed during the pause so apps resolve afresh."""
        flush_dns_cache()

    def stop(self):
        if self.sniffer:
            self.sniffer.stop()
        if self.watcher:
            self.watcher.close()


def _pretty(name: str) -> str:
    base = os.path.splitext(name)[0]
    return base[:1].upper() + base[1:] if base else name
