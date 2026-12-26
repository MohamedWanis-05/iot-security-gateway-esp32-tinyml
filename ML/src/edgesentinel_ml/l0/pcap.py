"""Minimal pcap / pcapng reader -> L0 Packet stream (no extra dependencies).

Reads what Wireshark/dumpcap/tcpdump write: classic pcap (both byte orders, micro- or nanosecond) and
pcapng (Section Header, Interface Description with if_tsresol, Enhanced and Simple Packet blocks).
Link types: Ethernet (1, with 802.1Q/802.1ad VLAN tags) and Linux cooked capture SLL (113) / SLL2 (276).
Only IPv4 is turned into packets; everything else is counted in `stats` and skipped.

Field meanings match the firmware packet hook (l0_spec.yaml packet_hook):
  ts_ms   capture time in ms (integer)
  ip_len  IPv4 total length (header + payload), as the firmware reads it
  dport   TCP/UDP destination port; 0 for ICMP and for non-first IP fragments
  flags   TCP flags byte (FIN 0x01 ... URG 0x20, ECE/CWR kept); 0 for non-TCP
"""
from __future__ import annotations

import struct
from collections import Counter
from pathlib import Path
from typing import Iterator

from edgesentinel_ml.l0.engine import Packet

ETH, SLL, SLL2 = 1, 113, 276


def _ipv4(buf: bytes, off: int, ts_ms: int, stats: Counter) -> Packet | None:
    if len(buf) < off + 20 or buf[off] >> 4 != 4:
        stats["bad_ipv4"] += 1; return None
    ihl = (buf[off] & 0x0F) * 4
    ip_len, frag, proto = struct.unpack_from("!H", buf, off + 2)[0], struct.unpack_from("!H", buf, off + 6)[0], buf[off + 9]
    src, dst = struct.unpack_from("!II", buf, off + 12)
    l4, dport, flags = off + ihl, 0, 0
    first_fragment = (frag & 0x1FFF) == 0
    if first_fragment and proto in (6, 17) and len(buf) >= l4 + 4:
        dport = struct.unpack_from("!H", buf, l4 + 2)[0]
        if proto == 6:
            if len(buf) >= l4 + 14:
                flags = buf[l4 + 13]
            else:
                stats["tcp_header_cut"] += 1      # snaplen too small: flags unknown
    stats[f"ipv4_proto_{proto}"] += 1
    return Packet(ts_ms, src, dst, proto, dport, flags, ip_len)


def _frame(link: int, buf: bytes, ts_ms: int, stats: Counter) -> Packet | None:
    stats["frames"] += 1
    if link == ETH:
        if len(buf) < 14:
            stats["short"] += 1; return None
        off, et = 14, struct.unpack_from("!H", buf, 12)[0]
        while et in (0x8100, 0x88A8) and len(buf) >= off + 4:     # VLAN tags (mirror ports often keep them)
            et = struct.unpack_from("!H", buf, off + 2)[0]; off += 4
    elif link == SLL:
        if len(buf) < 16:
            stats["short"] += 1; return None
        off, et = 16, struct.unpack_from("!H", buf, 14)[0]
    elif link == SLL2:
        if len(buf) < 20:
            stats["short"] += 1; return None
        off, et = 20, struct.unpack_from("!H", buf, 0)[0]
    else:
        stats[f"linktype_{link}_unsupported"] += 1; return None
    if et != 0x0800:
        stats["non_ipv4" if et != 0x86DD else "ipv6"] += 1; return None
    return _ipv4(buf, off, ts_ms, stats)


def _read_pcap(f, head: bytes, stats: Counter) -> Iterator[Packet]:
    magic = struct.unpack("<I", head)[0]
    e, ns = {0xA1B2C3D4: ("<", False), 0xD4C3B2A1: (">", False),
             0xA1B23C4D: ("<", True), 0x4D3CB2A1: (">", True)}[magic]
    _, _, _, _, _, link = struct.unpack(e + "HHiIII", f.read(20))
    div = 1_000_000 if ns else 1_000
    rec = struct.Struct(e + "IIII")
    while (h := f.read(16)) and len(h) == 16:
        sec, frac, incl, _ = rec.unpack(h)
        buf = f.read(incl)
        p = _frame(link, buf, sec * 1000 + frac // div, stats)
        if p:
            yield p


def _read_pcapng(f, stats: Counter) -> Iterator[Packet]:
    f.seek(0)
    e, ifaces = "<", []                        # ifaces: list of (linktype, ticks_per_second)
    while True:
        h = f.read(8)
        if len(h) < 8:
            return
        btype = struct.unpack("<I", h[:4])[0]
        if btype == 0x0A0D0D0A:                # Section Header: byte order from the byte-order magic
            bom = f.read(4)
            e = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            blen = struct.unpack(e + "I", h[4:])[0]
            f.read(blen - 12); ifaces = []
            continue
        btype, blen = struct.unpack(e + "II", h)
        body = f.read(blen - 8)[:-4]
        if btype == 1:                         # Interface Description
            link = struct.unpack_from(e + "H", body, 0)[0]
            tps, o = 1_000_000, 8
            while o + 4 <= len(body):          # options: look for if_tsresol (code 9)
                code, ln = struct.unpack_from(e + "HH", body, o)
                if code == 0:
                    break
                if code == 9 and ln >= 1:
                    r = body[o + 4]
                    tps = 2 ** (r & 0x7F) if r & 0x80 else 10 ** r
                o += 4 + ((ln + 3) & ~3)
            ifaces.append((link, tps))
        elif btype == 6:                       # Enhanced Packet
            iid, hi, lo, cap, _ = struct.unpack_from(e + "IIIII", body, 0)
            link, tps = ifaces[iid]
            ticks = (hi << 32) | lo
            p = _frame(link, body[20:20 + cap], ticks * 1000 // tps, stats)
            if p:
                yield p
        elif btype == 3:                       # Simple Packet: no timestamp -> cannot be used for rates
            stats["simple_packet_no_ts"] += 1
        # other blocks (name resolution, statistics, ...) are ignored


def read_packets(path: str | Path, stats: Counter | None = None) -> Iterator[Packet]:
    """Yield L0 Packets from a .pcap or .pcapng file, in file order. Pass a Counter to get parse stats."""
    stats = Counter() if stats is None else stats
    with open(path, "rb") as f:
        head = f.read(4)
        if head == b"\x0a\x0d\x0d\x0a":
            yield from _read_pcapng(f, stats)
        elif struct.unpack("<I", head)[0] in (0xA1B2C3D4, 0xD4C3B2A1, 0xA1B23C4D, 0x4D3CB2A1):
            yield from _read_pcap(f, head, stats)
        else:
            raise ValueError(f"{path}: not a pcap or pcapng file")
