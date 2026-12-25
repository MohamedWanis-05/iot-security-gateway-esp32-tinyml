"""Step 4.5: score the final float model on another NetFlow v3 dataset (e.g. NF-BoT-IoT-v3).

The v3 datasets share the same 53 NetFlow columns, so the 12 feature_spec_v1 columns are read directly.
No retraining, no relabelling, no dns_noise exclusion: the dataset is taken as published.
Reads the CSV in chunks (only the needed columns), so multi-GB files are fine.

Reports:
  - at OUR threshold (1% FPR on ToN-IoT clean val): recall per class and benign false-positive rate
  - AUC (threshold-free ranking quality)
  - recall at a threshold re-chosen for 1% FPR on THIS dataset's benign rows (optimistic: uses its labels)
  - the same split by protocol, and the share of values outside the ToN-IoT training range

Run from the repo root with the venv active:
    python ML\\scripts\\cross_dataset.py ML\\data\\external\\NF-BoT-IoT-v3.csv
Writes ML/reports/14_cross_dataset/<file>/.
"""
from __future__ import annotations

import os
import sys
import time
from pathlib import Path

os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")

import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.csv as pacsv
import pyarrow.parquet as pq
import yaml
from sklearn.metrics import roc_auc_score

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
    pd.set_option("display.width", 240, "display.max_columns", 30)
    io = yaml.safe_load((src / "model_io.yaml").read_text(encoding="utf-8"))
    spec = load_spec(ML_ROOT / io["spec_file"])
    raw = raw_columns(spec)
    mean = np.array([d["mean"] for d in io["inputs"]], dtype=np.float32)
    std = np.array([d["std"] for d in io["inputs"]], dtype=np.float32)
    thr = float(io["thresholds"]["fpr_0.01"])
    model = keras.models.load_model(src / "model.keras")

    t = pq.read_table(paths["processed_data"] / "flows_v1.parquet", columns=raw,
                      filters=[("split", "=", "train"), ("dns_noise", "=", False)])
    lo = np.array([t.column(c).to_numpy().min() for c in raw])
    hi = np.array([t.column(c).to_numpy().max() for c in raw])
    del t

    for f in files:
        t0 = time.time()
        name = Path(f).stem
        out = paths["reports"] / "14_cross_dataset" / name
        out.mkdir(parents=True, exist_ok=True)
        cols = raw + ["PROTOCOL", "Label", "Attack"]
        types = {c: pa.int64() for c in raw + ["PROTOCOL", "Label"]}
        types["Attack"] = pa.string()
        reader = pacsv.open_csv(f, read_options=pacsv.ReadOptions(block_size=64 << 20),
                                convert_options=pacsv.ConvertOptions(include_columns=cols, column_types=types))
        parts, n_oor = [], np.zeros(len(raw))
        for batch in reader:
            d = batch.to_pandas()
            X = transform(d, spec)[0]
            v = d[raw].to_numpy()
            n_oor += ((v < lo) | (v > hi)).sum(axis=0)
            parts.append(pd.DataFrame({
                "score": predict(model, ((X - mean) / std).astype(np.float32)),
                "y": d["Label"].to_numpy().astype(np.int8),
                "cls": d["Attack"].str.lower().astype("category"),
                "proto": d["PROTOCOL"].map({6: "tcp", 17: "udp", 1: "icmp"}).fillna("other").astype("category"),
            }))
            print(f"  {sum(len(p) for p in parts):,} rows scored", end="\r", flush=True)
        r = pd.concat(parts, ignore_index=True)
        r["cls"] = r["cls"].astype(str)
        y, s = r["y"].to_numpy(), r["score"].to_numpy()
        n_b, n_a = int((y == 0).sum()), int((y == 1).sum())
        print(f"\n=== {name}: {len(r):,} flows ({n_b:,} benign, {n_a:,} attack)")
        if n_b == 0 or n_a == 0:
            print("need both benign and attack rows for these metrics"); continue
        thr_local = float(np.quantile(s[y == 0], 0.99))
        r["pred_ours"], r["pred_local"] = s > thr, s > thr_local
        auc = roc_auc_score(y, s)
        summary = pd.DataFrame([
            {"threshold": "ours (ToN-IoT 1% FPR)", "value": round(thr, 4),
             "recall": round(r.loc[y == 1, "pred_ours"].mean(), 4), "fpr": round(r.loc[y == 0, "pred_ours"].mean(), 4)},
            {"threshold": "re-chosen 1% FPR here", "value": round(thr_local, 4),
             "recall": round(r.loc[y == 1, "pred_local"].mean(), 4), "fpr": round(r.loc[y == 0, "pred_local"].mean(), 4)},
        ])
        print(f"AUC {auc:.4f}"); print(summary.to_string(index=False))
        per = r.groupby("cls").agg(rows=("y", "size"), flagged_ours=("pred_ours", "mean"),
                                   flagged_rechosen=("pred_local", "mean"), median_score=("score", "median")).round(4)
        print("\nShare flagged per class (benign row = false-positive rate):"); print(per.to_string())
        pp = r.groupby(["proto", "y"], observed=True).agg(rows=("y", "size"), flagged_ours=("pred_ours", "mean")).round(4)
        print("\nBy protocol (y=1 attack, y=0 benign):"); print(pp.to_string())
        oor = pd.Series(n_oor / len(r), index=raw).round(4)
        print("\nShare outside the ToN-IoT training range:", oor[oor > 0].to_dict() or "none")
        summary.assign(auc=round(auc, 4)).to_csv(out / "summary.csv", index=False)
        per.to_csv(out / "per_class.csv"); pp.to_csv(out / "per_protocol.csv")
        print(f"Done in {time.time() - t0:.0f} s. Reports in {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
