"""L0 reference engine - mirrors configs/l0_spec.yaml v0.2.4 so the firmware can be checked against it.

Per packet: update a per-source table (64 entries, LRU) and, for packets to a protected device, a
per-destination table (16 entries). Counters live in fixed windows (window_ms); the rate a rule sees is a
sliding estimate: current + previous * (1 - elapsed / window), exactly what the firmware can compute from
`prev_window`. Distinct ports / hosts are estimated with small bitmaps (popcount).

Everything here is integer-only and ports 1:1 to C (ML/c/l0/l0_engine.c is checked against it packet by
packet): uint16 counters saturate at 65535, eviction ties are broken by the lower IP. Thresholds are PROVISIONAL (tuned after captures).
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import NamedTuple

SYN, RST, ACK = 0x02, 0x04, 0x10
TCP, UDP, ICMP = 6, 17, 1
KNUTH = 2654435761


def h(x: int, bits: int) -> int:
    """Bucket index for a bitmap of 2**bits: Knuth multiplicative hash, top `bits` bits of a uint32."""
    return ((x * KNUTH) & 0xFFFFFFFF) >> (32 - bits)


class Packet(NamedTuple):
    ts_ms: int
    src: int          # IPv4 as uint32
    dst: int
    proto: int
    dport: int
    flags: int        # TCP flags byte, 0 for non-TCP
    ip_len: int


class Alert(NamedTuple):
    ts_ms: int
    rule: str
    src: int
    dst: int
    value: int
    threshold: int


@dataclass
class L0Config:
    """Runtime thresholds (firmware: one config struct). Values per window are PROVISIONAL."""
    protected_subnet: str = "192.168.50.0/24"
    window_ms: int = 1000
    cooldown_ms: int = 5000
    src_entries: int = 64
    dst_entries: int = 16
    # per source
    scan_distinct_ports: int = 20      # R1 port scan: distinct dst ports (of 256 buckets)
    sweep_distinct_hosts: int = 16     # R2 host sweep: distinct dst hosts (of 64 buckets)
    src_syn_rate: int = 300            # R3 SYN flood from one source
    src_udp_rate: int = 500            # R8 UDP flood SENT BY a protected device (infected device, e.g. Mirai)
    # per protected destination
    dst_syn_rate: int = 300            # R4 SYN flood on a device (any sources, incl. spoofed)
    dst_udp_rate: int = 500            # R5 UDP flood on a device
    dst_icmp_rate: int = 100           # R6 ICMP flood on a device
    dst_distinct_srcs: int = 48        # R7 distributed: distinct sources (of 128 buckets) ...
    dst_distinct_min_pkts: int = 300   # ... together with at least this many packets
    dst_idle_evict_ms: int = 60_000    # a full device table may drop a device silent for this long
    protected_devices: tuple = ()      # device IPs tracked from boot, never evicted (silent devices too)


U16 = 65535


def popcount(x: int) -> int:
    return bin(x).count("1")


@dataclass
class SrcEntry:
    src: int
    last_seen: int
    win_start: int
    pkts: int = 0
    syn: int = 0
    rst: int = 0
    udp: int = 0
    icmp: int = 0
    prev: tuple = (0, 0, 0, 0)       # pkts, syn, udp, icmp of the previous window
    ports: int = 0                   # 256-bit bitmap
    hosts: int = 0                   # 64-bit bitmap
    alert_until: int = 0


@dataclass
class DstEntry:
    dst: int
    win_start: int
    pkts: int = 0
    syn: int = 0
    synack_out: int = 0
    udp: int = 0
    icmp: int = 0
    prev: tuple = (0, 0, 0, 0)       # pkts, syn, udp, icmp
    srcs: int = 0                    # 128-bit bitmap
    alert_until: int = 0
    last_seen: int = 0               # last packet FROM the device (it is alive)
    pinned: bool = False             # from protected_devices: tracked from boot, never evicted


@dataclass
class L0Engine:
    cfg: L0Config = field(default_factory=L0Config)

    def __post_init__(self):
        net = ipaddress.ip_network(self.cfg.protected_subnet)
        self.net, self.mask = int(net.network_address), int(net.netmask)
        self.src_tab: dict[int, SrcEntry] = {}
        self.dst_tab: dict[int, DstEntry] = {}
        self.evictions = 0
        self.peaks: dict[tuple[str, int], int] = {}   # (rule, ip) -> highest value seen (threshold tuning)
        for ip_ in self.cfg.protected_devices[: self.cfg.dst_entries]:
            a = int(ipaddress.ip_address(ip_))
            self.dst_tab[a] = DstEntry(a, 0, pinned=True)

    def local(self, ip: int) -> bool:
        return (ip & self.mask) == self.net

    def _rate(self, cur: int, prev: int, now: int, start: int) -> int:
        w = self.cfg.window_ms
        return cur + (prev * max(0, w - (now - start))) // w          # integer sliding estimate

    def _roll_src(self, e: SrcEntry, now: int):
        w = self.cfg.window_ms
        if now - e.win_start >= w:
            e.prev = (e.pkts, e.syn, e.udp, e.icmp) if now - e.win_start < 2 * w else (0, 0, 0, 0)
            e.pkts = e.syn = e.rst = e.udp = e.icmp = 0
            e.ports = e.hosts = 0
            e.win_start = now - (now - e.win_start) % w

    def _roll_dst(self, e: DstEntry, now: int):
        w = self.cfg.window_ms
        if now - e.win_start >= w:
            e.prev = (e.pkts, e.syn, e.udp, e.icmp) if now - e.win_start < 2 * w else (0, 0, 0, 0)
            e.pkts = e.syn = e.synack_out = e.udp = e.icmp = 0
            e.srcs = 0
            e.win_start = now - (now - e.win_start) % w

    def _peak(self, rule: str, ip: int, v: int):
        k = (rule, ip)
        if v > self.peaks.get(k, -1):
            self.peaks[k] = v

    def process(self, p: Packet) -> list[Alert]:
        c, now, alerts = self.cfg, p.ts_ms, []
        is_syn = p.proto == TCP and (p.flags & SYN) and not (p.flags & ACK)

        # ---- per-source table (LRU)
        e = self.src_tab.get(p.src)
        if e is None:
            if len(self.src_tab) >= c.src_entries:
                old = min(self.src_tab.values(), key=lambda x: (x.last_seen, x.src))
                del self.src_tab[old.src]; self.evictions += 1
            e = self.src_tab[p.src] = SrcEntry(p.src, now, now)
        self._roll_src(e, now)
        e.last_seen = now
        e.pkts = min(U16, e.pkts + 1)
        e.syn = min(U16, e.syn + bool(is_syn))
        e.rst = min(U16, e.rst + bool(p.proto == TCP and p.flags & RST))
        e.udp = min(U16, e.udp + (p.proto == UDP))
        e.icmp = min(U16, e.icmp + (p.proto == ICMP))
        if p.proto in (TCP, UDP) and (is_syn or p.proto == UDP):       # count probes, not replies
            e.ports |= 1 << h(p.dport, 8)
        if (is_syn or p.proto in (UDP, ICMP)) and self.local(p.dst):    # sweeps of the protected subnet only:
            e.hosts |= 1 << h(p.dst, 6)                                  # browsing many internet hosts is normal
        checks = [("R1_port_scan", popcount(e.ports), c.scan_distinct_ports),
                  ("R2_host_sweep", popcount(e.hosts), c.sweep_distinct_hosts),
                  ("R3_src_syn_flood", self._rate(e.syn, e.prev[1], now, e.win_start), c.src_syn_rate)]
        if self.local(p.src) and not self.local(p.dst):   # our device flooding OUTWARD (inside the subnet: R5)
            checks.append(("R8_src_udp_flood", self._rate(e.udp, e.prev[2], now, e.win_start), c.src_udp_rate))
        for rule, v, _ in checks:
            self._peak(rule, p.src, v)
        if now >= e.alert_until:
            for rule, v, t in checks:
                if v >= t:
                    alerts.append(Alert(now, rule, p.src, p.dst, v, t)); e.alert_until = now + c.cooldown_ms
                    # one incident -> one alert: the targeted device is marked as already reported, so an
                    # nmap scan is not also reported as a SYN flood on the device (R4-R7 stay quiet for it)
                    if p.dst in self.dst_tab:
                        dd = self.dst_tab[p.dst]
                        dd.alert_until = max(dd.alert_until, e.alert_until)
                    break

        # ---- per-destination table (protected devices only)
        # A device gets an entry when it SENDS a packet (it is alive). Packets to a local address with no
        # entry are not tracked: a ping sweep of 254 empty addresses must not fill the 16-entry table.
        if self.local(p.src):
            d = self.dst_tab.get(p.src)
            if d is None:
                free = [x for x in self.dst_tab.values() if not x.pinned]
                if len(self.dst_tab) >= c.dst_entries and free:
                    idle = min(free, key=lambda x: (x.last_seen, x.dst))
                    if now - idle.last_seen >= c.dst_idle_evict_ms:
                        del self.dst_tab[idle.dst]
                if len(self.dst_tab) < c.dst_entries:
                    d = self.dst_tab[p.src] = DstEntry(p.src, now)
            if d is not None:
                d.last_seen = now
        dev = p.dst if self.local(p.dst) and p.dst in self.dst_tab else (
            p.src if self.local(p.src) and p.src in self.dst_tab and p.proto == TCP
            and p.flags & SYN and p.flags & ACK else None)
        if dev is not None:
            d = self.dst_tab[dev]
            self._roll_dst(d, now)
            if dev == p.dst:
                d.pkts = min(U16, d.pkts + 1)
                d.syn = min(U16, d.syn + bool(is_syn))
                d.udp = min(U16, d.udp + (p.proto == UDP))
                d.icmp = min(U16, d.icmp + (p.proto == ICMP))
                d.srcs |= 1 << h(p.src, 7)
            else:
                d.synack_out = min(U16, d.synack_out + 1)
            checks = [("R4_dst_syn_flood", self._rate(d.syn, d.prev[1], now, d.win_start), c.dst_syn_rate),
                      ("R5_dst_udp_flood", self._rate(d.udp, d.prev[2], now, d.win_start), c.dst_udp_rate),
                      ("R6_dst_icmp_flood", self._rate(d.icmp, d.prev[3], now, d.win_start), c.dst_icmp_rate)]
            ns, np_ = popcount(d.srcs), self._rate(d.pkts, d.prev[0], now, d.win_start)
            for rule, v, _ in checks:
                self._peak(rule, dev, v)
            self._peak("R7_distributed", dev, ns if np_ >= c.dst_distinct_min_pkts else 0)
            if ns >= c.dst_distinct_srcs and np_ >= c.dst_distinct_min_pkts:
                checks.append(("R7_distributed", ns, c.dst_distinct_srcs))
            if now >= d.alert_until:      # spoofed floods raise no per-source alert, so R4/R7 still fire
                for rule, v, t in checks:
                    if v >= t:
                        alerts.append(Alert(now, rule, p.src, dev, v, t)); d.alert_until = now + c.cooldown_ms
                        break
        return alerts
