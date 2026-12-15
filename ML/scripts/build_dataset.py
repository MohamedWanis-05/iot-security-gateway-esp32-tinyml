"""Step 2.3: build flows_v1 (corrected labels + time-ordered split).

Run from the repo root with the venv active:
    python ML\\scripts\\build_dataset.py
Writes:
    ML/data/processed/flows_v1.parquet
    ML/reports/04_dataset_v1/{relabel_summary.json, split_counts.csv, split_times.csv, split_overlap.csv}
"""
from __future__ import annotations

import json
import sys
import time

import pandas as pd

from edgesentinel_ml.config import load_paths
from edgesentinel_ml.data.build_dataset import (compute_labels_and_split, overlap_with_train,
                                                split_report, write_dataset)
from edgesentinel_ml.data.separability import FEATURE_SETS


def main() -> int:
    paths = load_paths()
    src = paths["interim_data"] / "nf_ton_iot_v3.parquet"
    dst = paths["processed_data"] / "flows_v1.parquet"
    out = paths["reports"] / "04_dataset_v1"
    out.mkdir(parents=True, exist_ok=True)
    pd.set_option("display.width", 200, "display.max_columns", 20)
    t0 = time.time()

    print("[1/4] Relabel rule and split assignment...", flush=True)
    f = compute_labels_and_split(src)
    relab = {
        "rows": int(len(f)),
        "relabelled_rows": int(f["relabelled"].sum()),
        "label_counts_original": {"benign": int((f["label_v1"] == 0).sum() + f["relabelled"].sum()),
                                  "attack": int((f["label_v1"] == 1).sum() - f["relabelled"].sum())},
        "label_counts_v1": {"benign": int((f["label_v1"] == 0).sum()), "attack": int((f["label_v1"] == 1).sum())},
    }
    (out / "relabel_summary.json").write_text(json.dumps(relab, indent=2), encoding="utf-8")
    print(" ", relab)

    print("[2/4] Split report...", flush=True)
    counts, times = split_report(f)
    counts.to_csv(out / "split_counts.csv")
    times.to_csv(out / "split_times.csv")
    print(counts.to_string())
    print(times.to_string())

    print("[3/4] Writing flows_v1.parquet (about 2-4 minutes)...", flush=True)
    write_dataset(src, dst, f)
    print(f"  {dst}  {dst.stat().st_size / 2**20:,.0f} MB")

    print("[4/4] Train overlap for the v0+IAT feature set...", flush=True)
    ov = overlap_with_train(dst, FEATURE_SETS["C_spec_v0_plus_iat"], f)
    ov.to_csv(out / "split_overlap.csv", index=False)
    print(ov.to_string(index=False))
    print(f"\nDone in {time.time() - t0:.0f} s. Reports in {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
