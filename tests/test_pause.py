"""Tests for how 'Pause internet' answers traffic (netwarden/pausefx.py). No admin rights needed.

    python tests/test_pause.py          (from the repository root)
"""
import ipaddress
import pathlib
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from netwarden import pausefx as P  # noqa: E402

ok = lambda c, m: print(("PASS " if c else "FAIL ") + m) or (c or sys.exit(1))  # noqa: E731


def ip4(a):
    return ipaddress.ip_address(a).packed


def tcp_packet(v, src, dst, sport, dport, seq, ack, flags, data=b""):
    seg = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 64240, 0, 0) + data
    seg = seg[:16] + struct.pack("!H", P._l4_checksum(v, src, dst, P.TCP, seg)) + seg[18:]
    return P._ip_header(v, src, dst, P.TCP, len(seg)) + seg


def udp_packet(v, src, dst, sport, dport, data):
    seg = struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data
    seg = seg[:6] + struct.pack("!H", P._l4_checksum(v, src, dst, P.UDP, seg)) + seg[8:]
    return P._ip_header(v, src, dst, P.UDP, len(seg)) + seg


def valid_checksums(raw):
    v, src, dst, proto, off = P.parse(raw)
    if v == 4 and P._csum(raw[:20]) != 0:
        return False
    seg = raw[off:]
    if v == 4:
        pseudo = struct.pack("!4s4sBBH", src, dst, 0, proto, len(seg))
    else:
        pseudo = struct.pack("!16s16sIxxxB", src, dst, len(seg), proto)
    return P._csum(pseudo + seg) == 0


LOCAL4, REMOTE4 = ip4("192.168.1.20"), ip4("142.250.1.1")
LOCAL6, REMOTE6 = ip4("2a02:1:2::20"), ip4("2a00:1450:4001::64")

# 1. an open IPv4 connection (outgoing data segment with ACK) gets an incoming RST with seq = its ack
out = tcp_packet(4, LOCAL4, REMOTE4, 51000, 443, 1000, 777777, P.ACK | P.PSH, b"hello")
r = P.tcp_reset(out)
v, src, dst, proto, off = P.parse(r)
sport, dport, seq, ack, offflags = struct.unpack("!HHIIH", r[off:off + 14])
ok(src == REMOTE4 and dst == LOCAL4 and sport == 443 and dport == 51000, "IPv4 reset comes from the remote side")
ok(offflags & 0x3F == P.RST and seq == 777777, "reset uses seq = the connection's acknowledged number (accepted by Windows)")
ok(valid_checksums(r), "IPv4 + TCP checksums are valid")

# 2. IPv6 too (Windows has no API to reset IPv6 connections: this is what used to leave apps stuck)
out6 = tcp_packet(6, LOCAL6, REMOTE6, 52000, 443, 5, 424242, P.ACK)
r6 = P.tcp_reset(out6)
v, src, dst, proto, off = P.parse(r6)
ok(v == 6 and src == REMOTE6 and dst == LOCAL6 and valid_checksums(r6), "IPv6 connections are reset too, valid checksum")

# 3. a new connection attempt (SYN) is refused immediately (RST+ACK acknowledging the SYN)
syn = tcp_packet(4, LOCAL4, REMOTE4, 53000, 443, 99, 0, P.SYN)
r = P.tcp_reset(syn)
_, _, _, _, off = P.parse(r)
_, _, seq, ack, offflags = struct.unpack("!HHIIH", r[off:off + 14])
ok(offflags & 0x3F == P.RST | P.ACK and ack == 100, "a new connection gets connection-refused at once")
ok(P.tcp_reset(tcp_packet(4, LOCAL4, REMOTE4, 1, 2, 3, 4, P.RST)) is None, "no reset in reply to a reset")

# 4. DNS lookups are refused at once (same id + question, RCODE 5), IPv4 and IPv6
q = struct.pack("!HHHHHH", 0xBEEF, 0x0100, 1, 0, 0, 0) + b"\x07example\x03com\x00" + struct.pack("!HH", 1, 1)
for v, a, b in ((4, LOCAL4, ip4("192.168.1.1")), (6, LOCAL6, ip4("2a02:1:2::1"))):
    r = P.dns_refused(udp_packet(v, a, b, 61000, 53, q))
    _, src, dst, _, off = P.parse(r)
    sport, dport = struct.unpack("!HH", r[off:off + 4])
    msg = r[off + 8:]
    ok(src == b and dst == a and sport == 53 and dport == 61000, f"IPv{v} DNS answer comes from the DNS server")
    ok(msg[:2] == b"\xbe\xef" and msg[2] & 0x80 and msg[3] & 0x0F == 5 and msg[12:] == q[12:],
       f"IPv{v} answer: same id, response, REFUSED, question kept")
    ok(valid_checksums(r), f"IPv{v} DNS answer checksums are valid")
ok(P.dns_refused(udp_packet(4, LOCAL4, REMOTE4, 61000, 443, b"\x00" * 20)) is None, "other UDP (e.g. QUIC) is not answered")

# 5. what keeps working during a pause
dhcp = udp_packet(4, ip4("0.0.0.0"), ip4("255.255.255.255"), 68, 67, b"\x01" * 240)
ok(P.keep(dhcp), "DHCP keeps working (the PC keeps its address)")
ns = P._ip_header(6, LOCAL6, ip4("ff02::1:ff00:1"), P.ICMPV6, 24) + bytes([135]) + b"\0" * 23
ok(P.keep(ns), "IPv6 neighbour discovery keeps working")
ok(not P.keep(out) and not P.keep(udp_packet(4, LOCAL4, REMOTE4, 5000, 443, b"x")), "other traffic is not kept")
print("all pause tests passed")
