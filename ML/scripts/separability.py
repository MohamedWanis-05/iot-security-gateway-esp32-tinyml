"""Step 2.1: per-flow separability ceiling for each candidate feature set.

Run from the repo root with the venv active:
    python ML\\scripts\\separability.py
Writes to ML/reports/03_spec_analysis/:
    ceilings.csv                one row per feature set
    top_conflicts_spec_v0.csv   the biggest Benign/Attack collisions for the brief's v0 spec
"""
from __future__ import annotations

import sys
import time

import pandas as pd
import pyarrow.parquet as pq

from edgesentinel_ml.config import load_paths
from edgesentinel_ml.data.separability import ATTACK, FEATURE_SETS, LABEL, ceiling, top_conflicts


def main() -> int:
    paths = load_paths()
    parquet = paths["interim_data"] / "nf_ton_iot_v3.parquet"
    out = paths["reports"] / "03_spec_analysis"
    out.mkdir(parents=True, exist_ok=True)
    pd.set_option("display.width", 250, "display.max_columns", 60)
    t0 = time.time()

    labels = pq.read_table(parquet, columns=[LABEL]).column(0).to_numpy()
    attacks = pd.Categorical(pq.read_table(parquet, columns=[ATTACK]).column(0).to_pandas())

    rows = []
    for i, (name, cols) in enumerate(FEATURE_SETS.items(), 1):
        print(f"[{i}/{len(FEATURE_SETS) + 1}] {name} ({len(cols)} features)...", flush=True)
        r = {"feature_set": name, **ceiling(parquet, cols, labels, attacks)}
        rows.append(r)
        print("   ", {k: v for k, v in r.items() if k != "feature_set"}, flush=True)
    table = pd.DataFrame(rows)
    table.to_csv(out / "ceilings.csv", index=False)

    print(f"[{len(FEATURE_SETS) + 1}/{len(FEATURE_SETS) + 1}] Top conflicts for B_spec_v0_no_iat...", flush=True)
    top = top_conflicts(parquet, FEATURE_SETS["B_spec_v0_no_iat"], labels, attacks)
    top.to_csv(out / "top_conflicts_spec_v0.csv", index=False)

    print("\n=== Ceilings ===")
    print(table.T.to_string(header=False))
    print("\n=== Top conflicting vectors (spec v0) ===")
    print(top.to_string(index=False))
    print(f"\nDone in {time.time() - t0:.0f} s. Reports in {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
