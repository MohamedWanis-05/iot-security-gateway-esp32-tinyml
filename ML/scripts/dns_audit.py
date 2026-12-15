"""Step 3.7: are the "xss" flows on port 53 really XSS, or DNS lookups by attacker hosts?

Read-only. Scans flows_v1.parquet for every flow to destination port 53 and reports:
  1. port-53 flows per class and protocol, and the share of each class that is port 53
  2. for xss port-53 flows: source IPs (and whether they are attacker IPs), destination IPs,
     the most common (IN_BYTES, OUT_BYTES) pairs, and counts per split
  3. for benign port-53 flows: the same byte pairs and source IPs, for comparison

Run from the repo root with the venv active:
    python ML\\scripts\\dns_audit.py
Writes ML/reports/09_dns_audit/.
"""
from __future__ import annotations

import sys
import time

import pandas as pd
import pyarrow.compute as pc
import pyarrow.parquet as pq

from edgesentinel_ml.config import load_paths

COLS = ["IPV4_SRC_ADDR", "IPV4_DST_ADDR", "PROTOCOL", "L4_DST_PORT", "IN_BYTES", "OUT_BYTES",
        "IN_PKTS", "OUT_PKTS", "CLIENT_TCP_FLAGS", "attack_v1", "label_v1", "split"]


def main() -> int:
    paths = load_paths()
    data = paths["processed_data"] / "flows_v1.parquet"
    out = paths["reports"] / "09_dns_audit"
    out.mkdir(parents=True, exist_ok=True)
    pd.set_option("display.width", 240, "display.max_columns", 30, "display.max_rows", 80)
    t0 = time.time()

    totals: list[pd.Series] = []
    attacker_ips: set[str] = set()
    parts: list[pd.DataFrame] = []
    for b in pq.ParquetFile(data).iter_batches(batch_size=2_000_000, columns=COLS):
        cls = b.column("attack_v1").to_pandas()
        totals.append(cls.value_counts())
        src = b.column("IPV4_SRC_ADDR").to_pandas()
        attacker_ips.update(src[b.column("label_v1").to_pandas().to_numpy() == 1].unique())
        mask = pc.equal(b.column("L4_DST_PORT"), 53)
        parts.append(b.filter(mask).to_pandas())
    total = pd.concat(totals, axis=1).sum(axis=1).astype("int64")
    d = pd.concat(parts, ignore_index=True)
    d["src_is_attacker_ip"] = d["IPV4_SRC_ADDR"].isin(attacker_ips)
    print(f"port-53 flows: {len(d):,} of {int(total.sum()):,}; attacker src IPs: {len(attacker_ips)}")

    # 1. per class and protocol
    by_cls = d.groupby(["attack_v1", "PROTOCOL"]).size().unstack(fill_value=0)
    by_cls["port53_total"] = by_cls.sum(axis=1)
    by_cls["class_rows"] = total.reindex(by_cls.index)
    by_cls["port53_share_of_class"] = (by_cls["port53_total"] / by_cls["class_rows"]).round(4)
    by_cls = by_cls.sort_values("port53_total", ascending=False)
    print("\n[1] Port-53 flows per class (columns = PROTOCOL):")
    print(by_cls)
    by_cls.to_csv(out / "port53_by_class.csv")

    def profile(name: str, g: pd.DataFrame) -> None:
        print(f"\n[{name}] {len(g):,} flows; from attacker IPs: {g['src_is_attacker_ip'].mean():.1%}")
        src = g["IPV4_SRC_ADDR"].value_counts().head(10).rename("rows").to_frame()
        src["attacker_ip"] = src.index.isin(attacker_ips)
        print("Top source IPs:"); print(src)
        print("Top destination IPs:"); print(g["IPV4_DST_ADDR"].value_counts().head(5))
        pairs = (g.groupby(["PROTOCOL", "IN_PKTS", "OUT_PKTS", "IN_BYTES", "OUT_BYTES"]).size()
                 .rename("rows").sort_values(ascending=False).head(10).reset_index())
        print("Top (protocol, pkts, bytes) patterns:"); print(pairs.to_string(index=False))
        src.to_csv(out / f"{name}_top_src.csv")
        pairs.to_csv(out / f"{name}_top_patterns.csv", index=False)

    xss = d[d["attack_v1"] == "xss"]
    profile("xss_port53", xss)
    print("xss port-53 flows per split vs all xss flows:")
    print(pd.DataFrame({"port53": xss["split"].value_counts()}).assign(
        share_of_all_xss=lambda t: (t["port53"] / total.get("xss", 1)).round(4)))
    profile("benign_port53", d[d["attack_v1"] == "benign"])

    # do the xss DNS byte sizes ever appear in benign DNS?
    ben = d[d["attack_v1"] == "benign"]
    shared = ben.merge(xss[["IN_BYTES", "OUT_BYTES"]].drop_duplicates(), on=["IN_BYTES", "OUT_BYTES"])
    print(f"\nBenign port-53 flows whose (IN_BYTES, OUT_BYTES) pair also occurs in xss DNS: "
          f"{len(shared):,} of {len(ben):,}")
    print(f"\nDone in {time.time() - t0:.0f} s. Reports in {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
