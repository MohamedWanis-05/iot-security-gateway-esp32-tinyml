"""Step 3.9a: add the dns_noise flag column to data/processed/flows_v1.parquet.

Run from the repo root with the venv active:
    python ML\\scripts\\add_dns_flag.py
"""
from __future__ import annotations

import sys
import time

import pandas as pd
import pyarrow.parquet as pq

from edgesentinel_ml.config import load_paths
from edgesentinel_ml.data.dns_flag import RULE, add_dns_noise_flag


def main() -> int:
    paths = load_paths()
    data = paths["processed_data"] / "flows_v1.parquet"
    t0 = time.time()
    print(f"Rule: {RULE}", flush=True)
    backup = add_dns_noise_flag(data)
    df = pq.read_table(data, columns=["attack_v1", "split", "dns_noise"]).to_pandas()
    t = df.groupby("attack_v1")["dns_noise"].agg(rows="size", dns_noise="sum")
    t["share"] = (t["dns_noise"] / t["rows"]).round(4)
    t["rows_left"] = t["rows"] - t["dns_noise"]
    print(t.sort_values("dns_noise", ascending=False).to_string())
    print("\nFlagged rows per split:")
    print(df[df["dns_noise"]].groupby("split").size().to_string())
    print(f"\nTotal flagged {int(df['dns_noise'].sum()):,} of {len(df):,}. Original kept as {backup.name}.")
    t.to_csv(paths["reports"] / "09_dns_audit" / "dns_noise_flag_counts.csv")
    print(f"Done in {time.time() - t0:.0f} s.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
