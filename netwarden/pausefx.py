"""How 'Pause internet' answers traffic, so apps recover by themselves when the pause ends.

Silently dropping packets (the old behaviour) leaves apps waiting on connections that will never
answer: after the pause they stay stuck until they are restarted. Instead, during a pause:
- an app's open TCP connection (IPv4 or IPv6) gets an immediate "connection reset", exactly what a
  real network drop looks like, so the app notices and its normal reconnect logic takes over;
- DNS lookups get an immediate "refused" answer instead of timing out (Windows would otherwise mark
  the DNS server as unresponsive for a while);
- DHCP and IPv6 router / neighbour discovery keep working, so the PC keeps its address and routes;
- everything else is dropped.
The functions here only build packets (bytes in, bytes out) so they can be tested without WinDivert.
"""
from __future__ import annotations

import struct

TCP, UDP, ICMPV6 = 6, 17, 58
FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10
DHCP_PORTS = {67, 68, 546, 547}
NDP_TYPES = {133, 134, 135, 136, 137}     # router / neighbour solicitation + advertisement, redirect


def _csum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def parse(raw: bytes):
    """-> (version, src, dst, proto, l4_offset) or None (IPv6 with extension headers is not parsed)."""
    if len(raw) < 20:
        return None
    v = raw[0] >> 4
    if v == 4:
        ihl = (raw[0] & 0x0F) * 4
        if len(raw) < ihl:
            return None
        return 4, raw[12:16], raw[16:20], raw[9], ihl
    if v == 6 and len(raw) >= 40:
        return 6, raw[8:24], raw[24:40], raw[6], 40
    return None


def _ip_header(v, src, dst, proto, l4_len):
    if v == 4:
        h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + l4_len, 0, 0x4000, 64, proto, 0, src, dst)
        return h[:10] + struct.pack("!H", _csum(h)) + h[12:]
    return struct.pack("!IHBB16s16s", 6 << 28, l4_len, proto, 64, src, dst)


def _l4_checksum(v, src, dst, proto, seg):
    if v == 4:
        pseudo = struct.pack("!4s4sBBH", src, dst, 0, proto, len(seg))
    else:
        pseudo = struct.pack("!16s16sIxxxB", src, dst, len(seg), proto)
    c = _csum(pseudo + seg)
    return c or 0xFFFF


def keep(raw: bytes) -> bool:
    """Traffic a pause must not break: DHCP and IPv6 neighbour / router discovery."""
    p = parse(raw)
    if not p:
        return False
    v, _src, _dst, proto, off = p
    if proto == UDP and len(raw) >= off + 4:
        sport, dport = struct.unpack("!HH", raw[off:off + 4])
        return sport in DHCP_PORTS or dport in DHCP_PORTS
    if v == 6 and proto == ICMPV6 and len(raw) > off:
        return raw[off] in NDP_TYPES
    return False


def tcp_reset(raw: bytes):
    """For an outgoing TCP segment, the incoming RST that ends its connection at once (or None)."""
    p = parse(raw)
    if not p or p[3] != TCP or len(raw) < p[4] + 20:
        return None
    v, src, dst, _proto, off = p
    sport, dport, seq, ack, offflags = struct.unpack("!HHIIH", raw[off:off + 14])
    flags = offflags & 0x3F
    if flags & RST:
        return None
    data_len = len(raw) - off - (offflags >> 12) * 4
    if flags & ACK:                          # RFC 793: a reset for a segment with ACK uses seq = its ack
        r_seq, r_ack, r_flags = ack, 0, RST
    else:                                    # e.g. a SYN: acknowledge it so the stack accepts the reset
        r_seq, r_ack = 0, (seq + data_len + (1 if flags & SYN else 0) + (1 if flags & FIN else 0)) & 0xFFFFFFFF
        r_flags = RST | ACK
    seg = struct.pack("!HHIIBBHHH", dport, sport, r_seq, r_ack, 5 << 4, r_flags, 0, 0, 0)
    c = _l4_checksum(v, dst, src, TCP, seg)
    seg = seg[:16] + struct.pack("!H", c) + seg[18:]
    return _ip_header(v, dst, src, TCP, len(seg)) + seg


def dns_refused(raw: bytes):
    """For an outgoing DNS query, an immediate incoming 'refused' answer (or None)."""
    p = parse(raw)
    if not p or p[3] != UDP or len(raw) < p[4] + 8 + 12:
        return None
    v, src, dst, _proto, off = p
    sport, dport = struct.unpack("!HH", raw[off:off + 4])
    if dport != 53:
        return None
    q = raw[off + 8:]
    if q[2] & 0x80:                          # already a response
        return None
    end = 12                                 # keep the question so the resolver matches the answer
    qd = struct.unpack("!H", q[4:6])[0]
    try:
        for _ in range(qd):
            while q[end] != 0:
                if q[end] & 0xC0:
                    raise ValueError
                end += q[end] + 1
            end += 5
        if end > len(q):
            raise ValueError
    except (IndexError, ValueError):
        end, qd = 12, 0
    flags = 0x8000 | (q[2] & 0x79) << 8 | 0x0080 | 5          # QR, opcode+RD kept, RA, RCODE=REFUSED
    msg = q[:2] + struct.pack("!HHHHH", flags, qd, 0, 0, 0) + q[12:end]
    seg = struct.pack("!HHHH", 53, sport, 8 + len(msg), 0) + msg
    c = _l4_checksum(v, dst, src, UDP, seg)
    seg = seg[:6] + struct.pack("!H", c) + seg[8:]
    return _ip_header(v, dst, src, UDP, len(seg)) + seg
