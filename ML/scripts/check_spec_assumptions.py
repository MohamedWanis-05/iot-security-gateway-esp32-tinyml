"""Step 2.4: verify the assumptions written into feature_spec_v0.yaml, and that the YAML loads.

Run from the repo root with the venv active:
    python ML\\scripts\\check_spec_assumptions.py
"""
from __future__ import annotations

import sys

import numpy as np
import pyarrow.parquet as pq
import yaml

from edgesentinel_ml.config import ML_ROOT, load_paths

COLS = ["TCP_FLAGS", "CLIENT_TCP_FLAGS", "SERVER_TCP_FLAGS", "LONGEST_FLOW_PKT", "MAX_IP_PKT_LEN",
        "SHORTEST_FLOW_PKT", "MIN_IP_PKT_LEN", "OUT_PKTS", "PROTOCOL", "DURATION_IN", "DURATION_OUT",
        "FLOW_DURATION_MILLISECONDS"]


def main() -> int:
    spec = yaml.safe_load((ML_ROOT / "configs" / "feature_spec_v0.yaml").read_text(encoding="utf-8-sig"))
    names = [f["name"] for f in spec["features"]]
    parquet = load_paths()["processed_data"] / "flows_v1.parquet"
    available = set(pq.ParquetFile(parquet).schema_arrow.names)
    missing = [n for n in names if n not in available]
    print(f"Spec {spec['spec_version']}: {len(names)} features; missing from dataset: {missing or 'none'}")

    n = 0
    stats = {k: 0 for k in ("tcp_flags_eq_client_or_server", "longest_eq_max_ip_len",
                            "min_ip_len_zero", "min_ip_len_zero_and_no_reply",
                            "min_ip_len_eq_shortest", "durations_sum_le_total")}
    protocols: dict[int, int] = {}
    for b in pq.ParquetFile(parquet).iter_batches(batch_size=2_000_000, columns=COLS):
        d = {c: b.column(c).to_numpy() for c in COLS}
        n += len(d["TCP_FLAGS"])
        stats["tcp_flags_eq_client_or_server"] += int((d["TCP_FLAGS"] == (d["CLIENT_TCP_FLAGS"] | d["SERVER_TCP_FLAGS"])).sum())
        stats["longest_eq_max_ip_len"] += int((d["LONGEST_FLOW_PKT"] == d["MAX_IP_PKT_LEN"]).sum())
        z = d["MIN_IP_PKT_LEN"] == 0
        stats["min_ip_len_zero"] += int(z.sum())
        stats["min_ip_len_zero_and_no_reply"] += int((z & (d["OUT_PKTS"] == 0)).sum())
        stats["min_ip_len_eq_shortest"] += int((d["MIN_IP_PKT_LEN"] == d["SHORTEST_FLOW_PKT"]).sum())
        stats["durations_sum_le_total"] += int((d["DURATION_IN"] + d["DURATION_OUT"] <= d["FLOW_DURATION_MILLISECONDS"] + 1).sum())
        for p, c in zip(*np.unique(d["PROTOCOL"], return_counts=True)):
            protocols[int(p)] = protocols.get(int(p), 0) + int(c)

    print(f"\nRows: {n:,}")
    for k, v in stats.items():
        print(f"  {k:32s} {v:>12,}  ({100 * v / n:6.2f}%)")
    print(f"  PROTOCOL values: {dict(sorted(protocols.items()))}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
