"""Step 6.2: replay a Wireshark capture (.pcap / .pcapng from the mirror port) through the L0 engine.

Answers, per capture:
  - which alerts fire, when (seconds from capture start), from whom, against which device;
  - for every rule, the PEAK value each IP reached and its margin to the threshold. This is what we tune
    thresholds from: normal captures must stay well below, attack captures well above;
  - the peak packets/s in the capture (can the W5500 path observe it? compare with frames_dropped).

Run from the repo root with the venv active:
    python ML\\scripts\\l0_replay_pcap.py <capture.pcapng> [more captures ...] [--subnet 192.168.50.0/24]
Writes ML/reports/17_l0_pcap/<capture name>/{alerts.csv, peaks.csv, summary.txt}.
"""
from __future__ import annotations

import argparse
import ipaddress
import sys
from collections import Counter
from pathlib import Path

import pandas as pd

from edgesentinel_ml.config import load_paths
from edgesentinel_ml.l0.engine import L0Config, L0Engine
from edgesentinel_ml.l0.pcap import read_packets

THRESH = {"R1_port_scan": "scan_distinct_ports", "R2_host_sweep": "sweep_distinct_hosts",
          "R3_src_syn_flood": "src_syn_rate", "R4_dst_syn_flood": "dst_syn_rate",
          "R5_dst_udp_flood": "dst_udp_rate", "R6_dst_icmp_flood": "dst_icmp_rate",
          "R7_distributed": "dst_distinct_srcs", "R8_src_udp_flood": "src_udp_rate"}
ip = lambda x: str(ipaddress.ip_address(int(x)))


def replay(path: Path, cfg: L0Config, out_root: Path) -> dict:
    stats, eng, alerts, per_sec = Counter(), L0Engine(cfg), [], Counter()
    t0 = last = None
    out_of_order = 0
    for p in read_packets(path, stats):
        if t0 is None:
            t0 = p.ts_ms
        if last is not None and p.ts_ms < last:
            out_of_order += 1
            p = p._replace(ts_ms=last)          # engine needs non-decreasing time
        last = p.ts_ms
        per_sec[(p.ts_ms - t0) // 1000] += 1
        alerts += eng.process(p)
    if t0 is None:
        print(f"\n== {path.name}: no IPv4 packets. Parse stats: {dict(stats)}")
        return {"capture": path.name, "ipv4_packets": 0}

    out = out_root / path.stem
    out.mkdir(parents=True, exist_ok=True)
    a = pd.DataFrame([{"t_s": round((x.ts_ms - t0) / 1000, 3), "rule": x.rule, "src": ip(x.src),
                       "dst": ip(x.dst), "value": x.value, "threshold": x.threshold} for x in alerts],
                     columns=["t_s", "rule", "src", "dst", "value", "threshold"])
    pk = pd.DataFrame([{"rule": r, "ip": ip(i), "peak": v, "threshold": getattr(cfg, THRESH[r]),
                        "peak_over_threshold": round(v / getattr(cfg, THRESH[r]), 2)}
                       for (r, i), v in eng.peaks.items()])
    pk = pk.sort_values(["rule", "peak"], ascending=[True, False])
    top = pk.groupby("rule", sort=True).head(3)
    n = sum(per_sec.values())
    dur = (last - t0) / 1000
    lines = [
        f"capture: {path}",
        f"IPv4 packets: {n:,}   duration: {dur:.1f} s   peak packets/s: {max(per_sec.values()):,}",
        f"parse stats: {dict(sorted(stats.items()))}",
        f"out-of-order timestamps clamped: {out_of_order}   source-table evictions: {eng.evictions}",
        f"devices tracked (protected subnet {cfg.protected_subnet}): {len(eng.dst_tab)}",
        "",
        f"ALERTS: {len(a)}" + (f"  ({', '.join(f'{r} x{c}' for r, c in a.rule.value_counts().sort_index().items())})" if len(a) else ""),
        a.to_string(index=False) if len(a) else "  (none)",
        "",
        "PEAKS (top 3 IPs per rule; peak_over_threshold >= 1.0 means the rule would fire):",
        top.to_string(index=False),
    ]
    txt = "\n".join(lines)
    print(f"\n== {path.name}\n{txt}")
    (out / "summary.txt").write_text(txt, encoding="utf-8")
    a.to_csv(out / "alerts.csv", index=False)
    pk.to_csv(out / "peaks.csv", index=False)
    return {"capture": path.name, "ipv4_packets": n, "duration_s": round(dur, 1),
            "peak_pps": max(per_sec.values()), "alerts": len(a),
            "rules": ", ".join(sorted(set(a.rule))) or "-", "evictions": eng.evictions}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("captures", nargs="+", type=Path)
    ap.add_argument("--subnet", default=L0Config.protected_subnet, help="protected subnet (the IoT devices)")
    args = ap.parse_args()
    pd.set_option("display.width", 200, "display.max_columns", 20)
    cfg = L0Config(protected_subnet=args.subnet)
    out_root = load_paths()["reports"] / "17_l0_pcap"
    rows = [replay(p, cfg, out_root) for p in args.captures]
    print("\n== SUMMARY\n" + pd.DataFrame(rows).to_string(index=False))
    print(f"\nReports in {out_root}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
