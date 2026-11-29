#!/usr/bin/env python3
"""Sanity test for the DNS sinkhole algorithm (Python port of the Kotlin/Swift logic).
It checks packet layout, flags and checksums against an independent parser. It does NOT test the
Kotlin or Swift code itself, so still test on real devices (see TESTING.md)."""
import struct

def build_query(name, qtype=1, edns=False):
    hdr = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 1 if edns else 0)
    q = b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0" + struct.pack(">HH", qtype, 1)
    return hdr + q + (b"\0\0\x29\x10\0\0\0\0\0\0\0" if edns else b"")

def qname(q):
    if len(q) < 17: return None
    i, parts = 12, []
    while i < len(q):
        l = q[i]
        if l == 0: break
        if l & 0xC0 or i + 1 + l > len(q): return None
        parts.append(q[i+1:i+1+l].decode("ascii")); i += l + 1
    return ".".join(parts).lower()

def nxdomain(q):
    i = 12
    while i < len(q) and q[i] != 0: i += q[i] + 1
    end = i + 1 + 4
    if end > len(q): return None
    r = bytearray(q[:end])
    r[2] = 0x80 | (q[2] & 0x79); r[3] = 0x83
    for k in range(6, 12): r[k] = 0
    return bytes(r)

def checksum(a):
    s = sum((a[i] << 8) | a[i+1] for i in range(0, len(a), 2))
    while s >> 16: s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF

def ip_udp_packet(src, dst, sport, dport, payload):
    total = 28 + len(payload)
    ip = bytearray(struct.pack(">BBHHHBBH4s4s", 0x45, 0, total, 0, 0x4000, 64, 17, 0, src, dst))
    ip[10:12] = struct.pack(">H", checksum(bytes(ip)))
    return bytes(ip) + struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload

def reply(req, ihl, dns):  # same layout as the Kotlin/Swift code
    total = 28 + len(dns)
    p = bytearray(total)
    p[0] = 0x45; p[2:4] = struct.pack(">H", total); p[6] = 0x40; p[8] = 64; p[9] = 17
    p[12:16] = req[16:20]; p[16:20] = req[12:16]
    p[20:22] = req[ihl+2:ihl+4]; p[22:24] = req[ihl:ihl+2]
    p[24:26] = struct.pack(">H", 8 + len(dns)); p[28:] = dns
    p[10:12] = struct.pack(">H", checksum(bytes(p[:20])))
    return bytes(p)

def test(name, edns):
    dns = build_query(name, edns=edns)
    pkt = ip_udp_packet(bytes([10,111,0,2]), bytes([10,111,0,1]), 53124, 53, dns)
    ihl = (pkt[0] & 0x0F) * 4
    assert pkt[9] == 17 and struct.unpack(">H", pkt[ihl+2:ihl+4])[0] == 53
    q = pkt[ihl+8:]
    assert qname(q) == name.lower()
    r = reply(pkt, ihl, nxdomain(q))
    assert checksum(r[:20]) == 0, "IP checksum must verify to 0"
    assert r[12:16] == bytes([10,111,0,1]) and r[16:20] == bytes([10,111,0,2])
    assert struct.unpack(">HH", r[20:24]) == (53, 53124)
    d = r[28:]
    tid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", d[:12])
    assert tid == 0x1234 and flags & 0x8000 and flags & 0x0100 and flags & 0x0080
    assert flags & 0xF == 3 and (flags >> 11) & 0xF == 0
    assert (qd, an, ns, ar) == (1, 0, 0, 0)
    assert d[12:] == q[12:12 + len(d) - 12]
    assert struct.unpack(">H", r[24:26])[0] == 8 + len(d)

for n in ["bet365.com", "WWW.Example-Casino.COM", "a.b.c.d.e.example.org"]:
    for e in (False, True):
        test(n, e)
assert qname(b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\xc0\x0c\x00\x01\x00\x01") is None
print("DNS self test: PASS")
