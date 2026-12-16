"""Build a small synthetic pcap covering the flow types in the ML cross-team report.

Flows (all timestamps fixed, so the expected values can be checked by hand):
  1. single-packet TCP SYN (scan-like, no reply)
  2. UDP request/response 0.5 ms apart (flow shorter than 1 ms)
  3. UDP flow lasting 5 s, both directions
  4. complete TCP session: handshake, data both ways, FIN close
  5. ICMP echo request/reply            -> one flow, ports 0
  8. UDP with a 45 s silence            -> one flow (idle timeout 60 s)
  9. UDP with a 70 s silence            -> two flows (idle timeout 60 s)
  6. IPv6 UDP packet                    -> rejected by the current parser
  7. fragmented IPv4 UDP datagram       -> rejected by the current parser

This is a known-answer test for flow_replay, not a replacement for a real
Wireshark capture. Usage: python make_test_pcap.py test_flows.pcap
"""
import sys

from scapy.all import ICMP, IP, IPv6, TCP, UDP, Ether, Raw, fragment, wrpcap

T0 = 1_765_000_000.0          # fixed epoch second
A, B, C = "192.168.1.10", "192.168.1.20", "192.168.1.30"
SRV = "10.0.0.5"


def eth(pkt):
    return Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / pkt


def at(pkt, t):
    pkt.time = T0 + t
    return pkt


pkts = []

# 1. single SYN, no reply
pkts.append(at(eth(IP(src=A, dst=SRV) / TCP(sport=40001, dport=22, flags="S", window=1024)), 0.000))

# 2. UDP 0.5 ms flow
pkts.append(at(eth(IP(src=B, dst=SRV) / UDP(sport=50001, dport=53) / Raw(b"q" * 30)), 0.100))
pkts.append(at(eth(IP(src=SRV, dst=B) / UDP(sport=53, dport=50001) / Raw(b"r" * 80)), 0.1005))

# 3. UDP flow lasting 5 s (one packet each way per second)
for i in range(6):
    pkts.append(at(eth(IP(src=C, dst=SRV) / UDP(sport=50002, dport=1883) / Raw(b"x" * 100)), 1.0 + i))
    pkts.append(at(eth(IP(src=SRV, dst=C) / UDP(sport=1883, dport=50002) / Raw(b"y" * 20)), 1.010 + i))

# 4. complete TCP session
s, d = dict(src=A, dst=SRV), dict(src=SRV, dst=A, ttl=128)   # server TTL differs: MIN_TTL 64, MAX_TTL 128
cp, sp = 40002, 80
tcp = [
    (s, "S", 64240, b"", 2.000),
    (d, "SA", 65160, b"", 2.002),
    (s, "A", 64240, b"", 2.004),
    (s, "PA", 64240, b"G" * 200, 2.010),
    (d, "PA", 65160, b"H" * 1000, 2.050),
    (s, "A", 64240, b"", 2.052),
    (s, "FA", 64240, b"", 2.100),
    (d, "FA", 65160, b"", 2.102),
    (s, "A", 64240, b"", 2.104),
]
for ends, flags, win, payload, t in tcp:
    fwd = ends is s
    seg = TCP(sport=cp if fwd else sp, dport=sp if fwd else cp, flags=flags, window=win)
    pkts.append(at(eth(IP(**ends) / seg / Raw(payload) if payload else IP(**ends) / seg), t))

# 5. ICMP echo
pkts.append(at(eth(IP(src=B, dst=SRV) / ICMP(type=8) / Raw(b"p" * 56)), 3.000))
pkts.append(at(eth(IP(src=SRV, dst=B) / ICMP(type=0) / Raw(b"p" * 56)), 3.001))

# 6. IPv6 UDP
pkts.append(at(Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") /
               IPv6(src="fd00::10", dst="fd00::5") / UDP(sport=50003, dport=53) / Raw(b"v6"), 3.500))

# 7. fragmented UDP (2000-byte payload, 3 fragments)
for i, frag in enumerate(fragment(IP(src=C, dst=SRV) / UDP(sport=50004, dport=9999) / Raw(b"f" * 2000),
                                  fragsize=800)):
    pkts.append(at(eth(frag), 4.000 + i * 0.0001))

# 8. UDP, 45 s gap: stays one flow
pkts.append(at(eth(IP(src=A, dst=SRV) / UDP(sport=50005, dport=5005) / Raw(b"a" * 10)), 10.0))
pkts.append(at(eth(IP(src=A, dst=SRV) / UDP(sport=50005, dport=5005) / Raw(b"a" * 10)), 55.0))

# 9. UDP, 70 s gap: split into two flows
pkts.append(at(eth(IP(src=B, dst=SRV) / UDP(sport=50006, dport=5005) / Raw(b"b" * 10)), 10.0))
pkts.append(at(eth(IP(src=B, dst=SRV) / UDP(sport=50006, dport=5005) / Raw(b"b" * 10)), 80.0))

pkts.sort(key=lambda p: p.time)
wrpcap(sys.argv[1] if len(sys.argv) > 1 else "test_flows.pcap", pkts)
print(f"wrote {len(pkts)} packets")
