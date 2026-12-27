"""Synthetic packet streams for testing L0 before real captures exist.

Each scenario returns a time-sorted list of Packet. Addresses follow the lab plan: protected subnet
192.168.50.0/24, IoT device .10, gateway .1, attacker .66, internet servers outside the subnet.
`max_pps` caps what the gateway can observe (SPI/W5500 limit): excess packets are dropped uniformly.
These are approximations of the tools' behaviour, to be replaced by captured traffic.
"""
from __future__ import annotations

import ipaddress

import numpy as np

from edgesentinel_ml.l0.engine import ACK, ICMP, RST, SYN, TCP, UDP, Packet

IP = lambda s: int(ipaddress.ip_address(s))
DEV, GW, ATT, LAPTOP = IP("192.168.50.10"), IP("192.168.50.1"), IP("192.168.50.66"), IP("192.168.50.20")
DNS, BROKER = IP("8.8.8.8"), IP("18.194.169.124")


def _tcp_session(t, cli, srv, port, rng, data_pkts=4):
    """Handshake + a few data packets + FIN, both directions."""
    pk = [Packet(t, cli, srv, TCP, port, SYN, 60), Packet(t + 1, srv, cli, TCP, 0, SYN | ACK, 60),
          Packet(t + 2, cli, srv, TCP, port, ACK, 52)]
    for i in range(data_pkts):
        pk += [Packet(t + 3 + 2 * i, cli, srv, TCP, port, 0x18, int(rng.integers(80, 600))),
               Packet(t + 4 + 2 * i, srv, cli, TCP, 0, ACK, 52)]
    tf = t + 4 + 2 * data_pkts
    return pk + [Packet(tf, cli, srv, TCP, port, 0x11, 52), Packet(tf + 1, srv, cli, TCP, 0, 0x11, 52)]


def normal_iot(seconds=120, seed=0):
    """Test device: UDP sensor every 5 s to the gateway, MQTT/HTTP session every 10 s, DNS every 30 s, NTP."""
    rng, pk = np.random.default_rng(seed), []
    for t in range(0, seconds * 1000, 5000):
        pk.append(Packet(t, DEV, GW, UDP, 5005, 0, 60))
    for t in range(1000, seconds * 1000, 10000):
        pk += _tcp_session(t, DEV, BROKER, 1883, rng)
    for t in range(2000, seconds * 1000, 30000):
        pk += [Packet(t, DEV, DNS, UDP, 53, 0, 71), Packet(t + 20, DNS, DEV, UDP, 0, 0, 87)]
    pk.append(Packet(500, DEV, IP("162.159.200.1"), UDP, 123, 0, 76))
    return sorted(pk)


def normal_laptop(seconds=60, seed=1):
    """A laptop in the subnet browsing: bursts of HTTPS connections to many servers (false-positive check)."""
    rng, pk = np.random.default_rng(seed), []
    for t in range(0, seconds * 1000, 3000):                      # a page load every 3 s
        for k in range(int(rng.integers(5, 25))):                 # 5-25 parallel connections
            srv = IP("104.16.0.0") + int(rng.integers(0, 4096))
            pk += _tcp_session(t + k * 7, LAPTOP, srv, 443, rng, data_pkts=6)
        pk += [Packet(t, LAPTOP, DNS, UDP, 53, 0, 70), Packet(t + 15, DNS, LAPTOP, UDP, 0, 0, 120)]
    return sorted(pk)


def nmap_syn_scan(ports=1000, duration_ms=3000, open_ports=(80, 5006), start=10_000, seed=2):
    """nmap -sS: SYN to `ports` ports of the device; closed -> RST/ACK, open -> SYN/ACK then attacker RST."""
    rng, pk = np.random.default_rng(seed), []
    plist = rng.permutation(np.arange(1, 65536))[:ports]
    for i, p in enumerate(plist):
        t = start + int(i * duration_ms / ports)
        pk.append(Packet(t, ATT, DEV, TCP, int(p), SYN, 44))
        if int(p) in open_ports:
            pk += [Packet(t + 1, DEV, ATT, TCP, 0, SYN | ACK, 44), Packet(t + 2, ATT, DEV, TCP, int(p), RST, 40)]
        else:
            pk.append(Packet(t + 1, DEV, ATT, TCP, 0, RST | ACK, 40))
    return sorted(pk)


def nmap_slow_scan(ports=100, interval_ms=400, start=10_000):
    """nmap -T2-like: one probe every 400 ms (evasion check: may stay under a 1 s window)."""
    return nmap_syn_scan(ports=ports, duration_ms=ports * interval_ms, start=start, seed=3)


def ping_sweep(hosts=254, duration_ms=2000, start=10_000):
    """nmap -sn style: ICMP echo + TCP SYN 443 to every host of the subnet."""
    pk = []
    for i in range(1, hosts + 1):
        t, dst = start + int(i * duration_ms / hosts), IP("192.168.50.0") + i
        pk += [Packet(t, ATT, dst, ICMP, 0, 0, 28), Packet(t, ATT, dst, TCP, 443, SYN, 44)]
    return sorted(pk)


def syn_flood(pps=20000, seconds=10, port=5006, rand_source=False, start=10_000, seed=4, max_pps=3000,
              victim=DEV, replies=True):
    """hping3 -S --flood [-p port] [--rand-source] against the device (open port -> SYN/ACK replies)."""
    rng, pk = np.random.default_rng(seed), []
    seen = min(pps, max_pps)                                      # what the gateway can observe
    n = seen * seconds
    ts = start + np.sort(rng.integers(0, seconds * 1000, n))
    srcs = (IP("10.0.0.0") + rng.integers(0, 1 << 24, n)) if rand_source else np.full(n, ATT)
    for t, s in zip(ts, srcs):
        pk.append(Packet(int(t), int(s), victim, TCP, port, SYN, 40))
        if replies:                                               # filtered port / firewalled device: none
            pk.append(Packet(int(t) + 1, victim, int(s), TCP, 0, SYN | ACK, 44))
    return sorted(pk)


def device_udp_flood_out(pps=2300, seconds=10, start=10_000, seed=6, max_pps=3000):
    """Infected device floods an internet host with UDP (like Mirai in IoT-23 capture 34-1: ~2,300/s to one
    host, almost all to one port). A flood with RANDOM ports would be reported as R1 port scan instead."""
    rng = np.random.default_rng(seed)
    n = min(pps, max_pps) * seconds
    ts = start + np.sort(rng.integers(0, seconds * 1000, n))
    victim = IP("203.0.113.7")
    return [Packet(int(t), DEV, victim, UDP, 5376, 0, 540) for t in ts]


def udp_flood(pps=20000, seconds=10, port=5005, start=10_000, seed=5, max_pps=3000):
    """hping3 --udp --flood -p 5005 against the device."""
    rng = np.random.default_rng(seed)
    n = min(pps, max_pps) * seconds
    ts = start + np.sort(rng.integers(0, seconds * 1000, n))
    return [Packet(int(t), ATT, DEV, UDP, port, 0, 28) for t in ts]


def _mix(*parts):
    """Merge streams in time order (the gateway sees one interleaved, time-ordered packet stream)."""
    return sorted(pk for part in parts for pk in part)


SILENT = IP("192.168.50.11")       # a device that has sent nothing since the gateway booted


def silent_flood():
    return _mix(normal_iot(), syn_flood(rand_source=True, victim=SILENT, port=9999, replies=False))


SCENARIOS = {
    # name: (generator, is_attack[, L0Config overrides])
    "normal_iot_device": (lambda: normal_iot(), False),
    "normal_laptop_browsing": (lambda: normal_laptop(), False),
    "nmap_sS_1000_ports": (lambda: _mix(normal_iot(), nmap_syn_scan()), True),
    "nmap_slow_T2": (lambda: _mix(normal_iot(), nmap_slow_scan()), True),
    "ping_sweep_subnet": (lambda: _mix(normal_iot(), ping_sweep()), True),
    "hping3_syn_flood_5006": (lambda: _mix(normal_iot(), syn_flood()), True),
    "hping3_syn_flood_rand_source": (lambda: _mix(normal_iot(), syn_flood(rand_source=True)), True),
    "hping3_udp_flood_5005": (lambda: _mix(normal_iot(), udp_flood()), True),
    "device_udp_flood_outbound": (lambda: _mix(normal_iot(), device_udp_flood_out()), True),
    # spoofed flood on a device that never sends (filtered port): only device rules could see it
    "silent_device_rand_flood": (silent_flood, True),
    "silent_device_rand_flood_pinned": (silent_flood, True, {"protected_devices": ("192.168.50.11",)}),
}
