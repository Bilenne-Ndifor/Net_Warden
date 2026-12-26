"""Live self-test: checks NetWarden's Windows features on this PC (run as Administrator).

    python -m netwarden.selftest [result.json]

Every check is narrow and undoes itself; normal internet use isn't interrupted:
- firewall rules through the fast COM path (vs netsh), with a throw-away test rule
- the pause responder on one test connection only (IPv4 + IPv6 reset, DNS refused)
- the site gate holding one made-up name, then letting it through
- DSCP marking (gaming mode) by capturing this test's own packets
- process-creation events with command lines (installation mode)
- ICMP ping (gaming mode) and the power-plan switch, restored at once
"""
from __future__ import annotations

import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time
import traceback

RESULTS = []
CREATE_NO_WINDOW = 0x08000000


def check(name):
    def deco(fn):
        def run():
            t0 = time.perf_counter()
            try:
                ok, detail = fn()
            except Exception as e:  # noqa: BLE001
                ok, detail = False, f"error: {e}\n{traceback.format_exc(limit=2)}"
            RESULTS.append({"check": name, "ok": ok, "detail": detail,
                            "ms": round((time.perf_counter() - t0) * 1000)})
            print(("PASS " if ok else ("SKIP " if ok is None else "FAIL ")) + name + " - " + str(detail).splitlines()[0])
        run.__name__ = fn.__name__
        return run
    return deco


def sh(args, timeout=30):
    p = subprocess.run(args, capture_output=True, text=True, timeout=timeout, creationflags=CREATE_NO_WINDOW,
                       errors="replace")
    return p.returncode, (p.stdout or "") + (p.stderr or "")


# ---------------------------------------------------------------------------- checks
@check("administrator rights")
def admin():
    import ctypes
    return bool(ctypes.windll.shell32.IsUserAnAdmin()), "running elevated" if ctypes.windll.shell32.IsUserAnAdmin() else "not elevated"


@check("firewall: fast COM path")
def firewall():
    from netwarden.winapi import WindowsFirewall
    fw = WindowsFirewall()
    if not fw.com_ok:
        return False, fw.com_error
    name = f"NetWarden_selftest_{os.getpid()}"
    spec = {"dir": "out", "action": "block", "program": r"C:\NetWardenSelfTest\not-a-real-program.exe"}
    t0 = time.perf_counter()
    ok, out = fw.add(name, spec)
    t_add = (time.perf_counter() - t0) * 1000
    present = name in fw.list_names()
    t0 = time.perf_counter()
    fw.remove(name)
    t_rm = (time.perf_counter() - t0) * 1000
    gone = name not in fw.list_names()
    t0 = time.perf_counter()
    fw._netsh_add(name + "_n", spec)
    t_netsh = (time.perf_counter() - t0) * 1000
    sh(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}_n"])
    return (ok and present and gone and fw.com_error is None,
            f"COM add {t_add:.0f} ms + remove {t_rm:.0f} ms vs netsh add {t_netsh:.0f} ms; rule seen={present}, removed={gone}"
            + (f"; {fw.com_error}" if fw.com_error else ""))


def _reset_test(family, addr):
    from netwarden.winapi import Dropper
    try:
        s = socket.create_connection((addr, 80), timeout=5)
    except OSError as e:
        return None, f"no {family} connection to {addr} ({e})"
    flt = (f"outbound and ip.DstAddr == {addr} and tcp.DstPort == 80" if family == "IPv4"
           else f"outbound and ipv6.DstAddr == {addr} and tcp.DstPort == 80")
    d = Dropper(flt)
    try:
        time.sleep(0.3)
        t0 = time.perf_counter()
        s.settimeout(5)
        try:
            s.send(b"GET / HTTP/1.1\r\nHost: one.one.one.one\r\n\r\n")
            data = s.recv(100)
            return False, f"connection was not reset (got {len(data)} bytes)"
        except ConnectionResetError:
            return d.resets > 0, f"open connection reset after {(time.perf_counter() - t0) * 1000:.0f} ms ({d.resets} reset packet(s))"
        except socket.timeout:
            return False, "no reset within 5 s (the app would hang)"
    finally:
        d.close()
        s.close()


@check("pause: open IPv4 connection is reset")
def pause_v4():
    return _reset_test("IPv4", "1.1.1.1")


@check("pause: open IPv6 connection is reset")
def pause_v6():
    return _reset_test("IPv6", "2606:4700:4700::1111")


@check("pause: DNS lookup refused at once")
def pause_dns():
    from netwarden.winapi import Dropper
    d = Dropper("outbound and udp.DstPort == 53 and ip.DstAddr == 1.1.1.1")
    try:
        time.sleep(0.3)
        q = struct.pack("!HHHHHH", 0x4E57, 0x0100, 1, 0, 0, 0) + b"\x07example\x03com\x00" + struct.pack("!HH", 1, 1)
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.settimeout(3)
        t0 = time.perf_counter()
        u.sendto(q, ("1.1.1.1", 53))
        r, _ = u.recvfrom(512)
        ms = (time.perf_counter() - t0) * 1000
        rcode = r[3] & 0x0F
        return (r[:2] == q[:2] and rcode == 5,
                f"answer after {ms:.0f} ms, RCODE {rcode} ({'REFUSED' if rcode == 5 else 'not refused'})")
    except socket.timeout:
        return False, "no answer within 3 s"
    finally:
        d.close()


@check("site gate: holds a site until released")
def gate():
    from netwarden.gate import SiteGate
    name = f"nwtest-{os.getpid()}-{int(time.time())}.example.com"
    held = []

    def decide(kind, value, pkt):
        if kind == "dns" and value[0] == name:
            held.append(pkt)
            return "hold"
        return "pass"
    g = SiteGate(decide)
    g.start()
    try:
        def release():
            time.sleep(1.5)
            for p in held:
                g.send(p)
        threading.Thread(target=release, daemon=True).start()
        t0 = time.perf_counter()
        try:
            socket.getaddrinfo(name, 80)
        except socket.gaierror:
            pass
        ms = (time.perf_counter() - t0) * 1000
        return (bool(held) and ms >= 1300, f"lookup held for {ms:.0f} ms, {len(held)} answer(s) caught and released")
    finally:
        g.stop()


@check("gaming: DSCP marking reaches the network")
def dscp():
    import pydivert
    exe = os.path.basename(sys.executable)
    pol = f"NetWardenSelfTest_{os.getpid()}"
    reg_key = r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\QoS"
    rc, out = sh(["reg", "query", reg_key, "/v", "Do not use NLA"])
    nla = rc == 0 and "1" in out.split("REG_SZ")[-1]

    def measure():
        sh(["powershell", "-NoProfile", "-Command",
            f"New-NetQosPolicy -Name '{pol}' -AppPathNameMatchCondition '{exe}' -DSCPAction 46 "
            f"-IPProtocolMatchCondition UDP -PolicyStore ActiveStore | Out-Null"])
        w = pydivert.WinDivert("outbound and udp.DstPort == 9 and ip.DstAddr == 1.1.1.1", flags=pydivert.Flag.SNIFF)
        w.open()
        seen = []

        def grab():
            try:
                p = w.recv()
                seen.append(bytes(p.raw)[1] >> 2)
            except Exception:
                pass
        t = threading.Thread(target=grab, daemon=True)
        t.start()
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for _ in range(5):
            u.sendto(b"netwarden-dscp-test", ("1.1.1.1", 9))
            time.sleep(0.1)
        t.join(2)
        w.close()
        sh(["powershell", "-NoProfile", "-Command",
            f"Remove-NetQosPolicy -Name '{pol}' -PolicyStore ActiveStore -Confirm:$false"])
        return seen[0] if seen else None
    v = measure()
    note = ""
    if v != 46 and not nla:
        sh(["reg", "add", reg_key, "/v", "Do not use NLA", "/t", "REG_SZ", "/d", "1", "/f"])
        v2 = measure()
        note = f"; after setting 'Do not use NLA': DSCP {v2}"
        v = v2 if v2 is not None else v
    return (v == 46, f"packets left with DSCP {v} (46 = marked){note}" + ("" if v == 46 else
            ". Windows may need a restart before home PCs apply DSCP"))


@check("installation mode: process events with command lines")
def proc_events():
    from netwarden.installmode import ProcessEvents, PROC_CREATE_AUDIT, CMDLINE_KEY
    rc, out = sh(["auditpol", "/get", f"/subcategory:{PROC_CREATE_AUDIT}", "/r"])
    was_on = "success" in out.strip().splitlines()[-1].lower() if out.strip() else False
    rc2, out2 = sh(["reg", "query", CMDLINE_KEY, "/v", "ProcessCreationIncludeCmdLine_Enabled"])
    had_cmd = rc2 == 0
    sh(["auditpol", "/set", f"/subcategory:{PROC_CREATE_AUDIT}", "/success:enable"])
    sh(["reg", "add", CMDLINE_KEY, "/v", "ProcessCreationIncludeCmdLine_Enabled", "/t", "REG_DWORD", "/d", "1", "/f"])
    seen = []
    pe = ProcessEvents(lambda ev: seen.append(ev))
    try:
        time.sleep(0.5)
        sh(["cmd", "/c", "echo", "netwarden-selftest-marker"])
        for _ in range(30):
            if any("netwarden-selftest-marker" in (e.get("cmd") or "") for e in seen):
                break
            time.sleep(0.2)
        hit = next((e for e in seen if "netwarden-selftest-marker" in (e.get("cmd") or "")), None)
        return (hit is not None and not hit["exe"].lower().startswith("\\device\\"),
                f"{len(seen)} event(s); test process seen: {bool(hit)}" + (f" ({hit['exe']})" if hit else ""))
    finally:
        pe.close()
        if not was_on:
            sh(["auditpol", "/set", f"/subcategory:{PROC_CREATE_AUDIT}", "/success:disable"])
        if not had_cmd:
            sh(["reg", "delete", CMDLINE_KEY, "/v", "ProcessCreationIncludeCmdLine_Enabled", "/f"])


@check("gaming: ping meter")
def ping():
    from netwarden.gaming import Pinger, default_gateway
    p = Pinger()
    try:
        net = [p.ping("1.1.1.1") for _ in range(3)]
        gw = default_gateway()
        router = p.ping(gw) if gw else None
    finally:
        p.close()
    ok_net = [x for x in net if x is not None]
    return (bool(ok_net), f"internet {ok_net} ms, router {gw} {router} ms")


@check("gaming: power plan switch and restore")
def power():
    from netwarden.gaming import Gaming, HIGH_PERF, ULTIMATE
    rc, out = sh(["powercfg", "/getactivescheme"])
    cur = next((w for w in out.split() if w.count("-") == 4), None)
    plugged = Gaming.plugged_in()
    if not cur:
        return False, "couldn't read the active power plan"
    switched = None
    for scheme in (ULTIMATE, HIGH_PERF):
        if sh(["powercfg", "/setactive", scheme])[0] == 0:
            switched = scheme
            break
    sh(["powercfg", "/setactive", cur])
    rc, out2 = sh(["powercfg", "/getactivescheme"])
    restored = cur in out2
    return (switched is not None and restored,
            f"plugged in: {plugged}; switch to high performance: {'ok' if switched else 'not available'}; restored: {restored}")


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "selftest.json"
    for fn in (admin, firewall, pause_v4, pause_v6, pause_dns, gate, dscp, proc_events, ping, power):
        fn()
    with open(out, "w", encoding="utf-8") as f:
        json.dump({"t": time.time(), "results": RESULTS}, f, indent=1)
    bad = [r for r in RESULTS if r["ok"] is False]
    print(f"\n{len(RESULTS) - len(bad)} of {len(RESULTS)} checks passed (or skipped)." + (" FAILED: " + ", ".join(r["check"] for r in bad) if bad else ""))


if __name__ == "__main__":
    main()
