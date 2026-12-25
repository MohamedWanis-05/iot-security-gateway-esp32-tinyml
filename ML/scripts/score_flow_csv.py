"""Step 4.4: score flows exported by the ESP32 (FLOW_CSV) with the final float model.

Input: one or more CSV files with a header row that contains at least the 12 feature_spec_v1 columns
(extra columns such as ports, IPs or timestamps are kept for display and otherwise ignored).
Lines may start with a "FLOW_CSV" tag column; it is dropped. Name each file after what it contains,
e.g. normal_10min.csv, nmap_sS.csv, hping3_syn_flood.csv.

For each file: number of flows, share flagged as Attack at the 1% FPR threshold, score quantiles,
values outside the training range (a sign of a definition/unit mismatch with the dataset), and the
most common flow patterns with their scores.

Run from the repo root with the venv active:
    python ML\\scripts\\score_flow_csv.py ML\\data\\lab\\normal_10min.csv ML\\data\\lab\\nmap_sS.csv
Writes ML/reports/13_lab_flows/<file>_scored.csv.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")

import numpy as np
import pandas as pd
import pyarrow.parquet as pq
import yaml

from edgesentinel_ml.config import ML_ROOT, load_paths
from edgesentinel_ml.features.spec import load_spec, raw_columns, transform
from edgesentinel_ml.models.mlp import predict


def main(files: list[str]) -> int:
    import keras

    if not files:
        print(__doc__)
        return 1
    paths = load_paths()
    src = paths["models"] / "mlp_v1_float"
    out = paths["reports"] / "13_lab_flows"
    out.mkdir(parents=True, exist_ok=True)
    pd.set_option("display.width", 240, "display.max_columns", 30)

    io = yaml.safe_load((src / "model_io.yaml").read_text(encoding="utf-8"))
    spec = load_spec(ML_ROOT / io["spec_file"])
    raw = raw_columns(spec)
    mean = np.array([d["mean"] for d in io["inputs"]], dtype=np.float32)
    std = np.array([d["std"] for d in io["inputs"]], dtype=np.float32)
    thr = float(io["thresholds"]["fpr_0.01"])
    model = keras.models.load_model(src / "model.keras")

    # training value ranges (clean train) for the mismatch check
    t = pq.read_table(paths["processed_data"] / "flows_v1.parquet", columns=raw,
                      filters=[("split", "=", "train"), ("dns_noise", "=", False)])
    lo = {c: t.column(c).to_numpy().min() for c in raw}
    hi = {c: t.column(c).to_numpy().max() for c in raw}
    del t

    for f in files:
        df = pd.read_csv(f, skipinitialspace=True)
        df.columns = [c.strip() for c in df.columns]
        if df.columns[0].upper() == "FLOW_CSV" or (df.iloc[:, 0].astype(str) == "FLOW_CSV").all():
            df = df.iloc[:, 1:]
        missing = [c for c in raw if c not in df.columns]
        if missing:
            print(f"\n{f}: missing columns {missing}; found {list(df.columns)}")
            continue
        df[raw] = df[raw].apply(pd.to_numeric, errors="coerce")
        bad = df[raw].isna().any(axis=1)
        if bad.any():
            print(f"{f}: dropping {int(bad.sum())} rows with non-numeric values")
            df = df[~bad].copy()
        X = transform(df[raw].astype("int64"), spec)[0]
        df["score"] = predict(model, ((X - mean) / std).astype(np.float32))
        df["attack"] = df["score"] > thr

        name = Path(f).stem
        print(f"\n=== {name}: {len(df):,} flows; flagged as Attack {df['attack'].mean():.1%} "
              f"(threshold {thr:.3f})")
        print("score quantiles:", df["score"].quantile([0.05, 0.25, 0.5, 0.75, 0.95]).round(3).to_dict())
        oor = {c: round(float(((df[c] < lo[c]) | (df[c] > hi[c])).mean()), 4) for c in raw}
        oor = {c: v for c, v in oor.items() if v > 0}
        print("share of flows outside the training range:", oor or "none")
        show = [c for c in ["PROTOCOL", "L4_DST_PORT"] if c in df.columns] + \
               ["IN_PKTS", "OUT_PKTS", "IN_BYTES", "OUT_BYTES", "CLIENT_TCP_FLAGS", "SERVER_TCP_FLAGS",
                "TCP_WIN_MAX_IN", "TCP_WIN_MAX_OUT"]
        pat = (df.groupby(show)["score"].agg(flows="size", mean_score="mean")
               .sort_values("flows", ascending=False).head(10).round(3))
        print("most common flow patterns:"); print(pat.to_string())
        df.to_csv(out / f"{name}_scored.csv", index=False)
    print(f"\nScored files in {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
