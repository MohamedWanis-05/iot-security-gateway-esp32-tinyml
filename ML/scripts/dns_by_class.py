"""Step 3.8: does the UDP/53 traffic inside each attack class look like ordinary DNS or like an attack?

Read-only. For every class with UDP flows to port 53 it reports:
  - rows, distinct source IPs, share sent to the gateway resolver 192.168.1.1
  - share of rows whose (IN_PKTS, OUT_PKTS, IN_BYTES, OUT_BYTES) pattern also occurs in BENIGN DNS
  - packets per flow and bytes (median / p99), and the top 5 patterns
A DNS flood (dos/ddos) shows many packets or bytes per flow, or patterns never seen in benign DNS.
DNS spoofing (mitm) shows odd response sizes or a resolver other than the gateway.

Run from the repo root with the venv active:
    python ML\\scripts\\dns_by_class.py
Writes ML/reports/09_dns_audit/dns_by_class.csv.
"""
from __future__ import annotations

import sys

import pandas as pd
import pyarrow.compute as pc
import pyarrow.parquet as pq

from edgesentinel_ml.config import load_paths

COLS = ["IPV4_SRC_ADDR", "IPV4_DST_ADDR", "PROTOCOL", "L4_DST_PORT", "IN_PKTS", "OUT_PKTS",
        "IN_BYTES", "OUT_BYTES", "attack_v1"]
PAT = ["IN_PKTS", "OUT_PKTS", "IN_BYTES", "OUT_BYTES"]


def main() -> int:
    paths = load_paths()
    out = paths["reports"] / "09_dns_audit"
    out.mkdir(parents=True, exist_ok=True)
    pd.set_option("display.width", 240, "display.max_columns", 30)
    parts = []
    for b in pq.ParquetFile(paths["processed_data"] / "flows_v1.parquet").iter_batches(
            batch_size=2_000_000, columns=COLS):
        m = pc.and_(pc.equal(b.column("L4_DST_PORT"), 53), pc.equal(b.column("PROTOCOL"), 17))
        parts.append(b.filter(m).to_pandas())
    d = pd.concat(parts, ignore_index=True)
    benign_patterns = d.loc[d["attack_v1"] == "benign", PAT].drop_duplicates()
    d = d.merge(benign_patterns.assign(in_benign=True), on=PAT, how="left")
    d["in_benign"] = d["in_benign"].fillna(False).astype(bool)

    rows = []
    for cls, g in d.groupby("attack_v1"):
        rows.append({
            "class": cls, "udp53_rows": len(g), "src_ips": g["IPV4_SRC_ADDR"].nunique(),
            "to_gateway_share": round((g["IPV4_DST_ADDR"] == "192.168.1.1").mean(), 4),
            "pattern_in_benign_share": round(g["in_benign"].mean(), 4),
            "in_pkts_med": g["IN_PKTS"].median(), "in_pkts_p99": g["IN_PKTS"].quantile(0.99),
            "in_bytes_med": g["IN_BYTES"].median(), "in_bytes_p99": g["IN_BYTES"].quantile(0.99),
            "out_bytes_med": g["OUT_BYTES"].median(), "out_bytes_p99": g["OUT_BYTES"].quantile(0.99),
        })
    t = pd.DataFrame(rows).sort_values("udp53_rows", ascending=False)
    print("UDP/53 flows per class:")
    print(t.to_string(index=False))
    t.to_csv(out / "dns_by_class.csv", index=False)

    for cls in ["dos", "mitm", "ddos", "injection"]:
        g = d[d["attack_v1"] == cls]
        if g.empty:
            continue
        top = g.groupby(PAT + ["in_benign"]).size().rename("rows").sort_values(ascending=False).head(5)
        print(f"\n{cls}: top patterns (dst IPs: {g['IPV4_DST_ADDR'].value_counts().head(3).to_dict()})")
        print(top.reset_index().to_string(index=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
