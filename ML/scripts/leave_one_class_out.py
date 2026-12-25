"""Step 4.3: can the model catch an attack TYPE it has never seen?

For each attack class C: train the same 32-16 MLP on v1 features WITHOUT any C rows, set the threshold
at 1% FPR on clean validation benign, and measure recall on C in validation. Compared with a reference
model trained on all classes (same sample, same seed). Clean labels (dns_noise excluded); no test split.

High recall on a held-out class = the model learned general "attack-like" flow behaviour.
Low recall = it only knows the attack types it was shown (expected for some; L0 covers scans/floods).

Run from the repo root with the venv active (about 6-10 minutes):
    python ML\\scripts\\leave_one_class_out.py
Writes ML/reports/12_leave_one_class_out/.
"""
from __future__ import annotations

import os
import sys
import time

os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")

import numpy as np
import pandas as pd

from edgesentinel_ml.config import ML_ROOT, load_paths
from edgesentinel_ml.data.load import load_split
from edgesentinel_ml.evaluation.operating_points import threshold_at_fpr
from edgesentinel_ml.features.spec import Standardizer, load_spec, raw_columns, transform
from edgesentinel_ml.models.mlp import predict, train_mlp

FPR = 0.01
TRAIN_ROWS = 3_000_000


def main() -> int:
    paths = load_paths()
    data = paths["processed_data"] / "flows_v1.parquet"
    out = paths["reports"] / "12_leave_one_class_out"
    out.mkdir(parents=True, exist_ok=True)
    pd.set_option("display.width", 240, "display.max_columns", 30)
    t0 = time.time()

    spec = load_spec(ML_ROOT / "configs" / "feature_spec_v1.yaml")
    raw = raw_columns(spec)
    tr = load_split(data, "train", raw, max_rows=TRAIN_ROWS, seed=42)
    va = load_split(data, "val", raw)
    Xtr_all = transform(tr, spec)[0]
    Xva_raw = transform(va, spec)[0]
    ytr_all = tr["label_v1"].to_numpy().astype(np.float32)
    ctr = tr["attack_v1"].astype(str).to_numpy()
    yva = va["label_v1"].to_numpy()
    cva = va["attack_v1"].astype(str).to_numpy()
    ho_all = np.random.default_rng(0).random(len(tr)) < 0.10
    classes = [c for c in pd.Series(cva[yva == 1]).value_counts().index]
    print(f"train sample {len(tr):,}; val clean {len(va):,}; classes {classes}", flush=True)

    def run(keep: np.ndarray):
        X, y, ho = Xtr_all[keep], ytr_all[keep], ho_all[keep]
        sc = Standardizer().fit(X[~ho])
        model, ep, _ = train_mlp(sc.transform(X[~ho]), y[~ho], sc.transform(X[ho]), y[ho], seed=0)
        s = predict(model, sc.transform(Xva_raw))
        pred = s > threshold_at_fpr(yva, s, FPR)
        return pred, ep

    ref, ep = run(np.ones(len(tr), dtype=bool))
    ref_recall = {c: ref[cva == c].mean() for c in classes}
    print(f"reference (all classes): recall {ref[yva == 1].mean():.4f}, {ep} epochs ({time.time() - t0:.0f}s)", flush=True)

    rows = []
    for c in classes:
        t = time.time()
        pred, ep = run(ctr != c)
        others = (yva == 1) & (cva != c)
        rows.append({"held_out_class": c, "train_rows_removed": int((ctr == c).sum()),
                     "val_rows": int((cva == c).sum()),
                     "recall_when_seen": round(ref_recall[c], 4),
                     "recall_when_unseen": round(pred[cva == c].mean(), 4),
                     "other_attacks_recall": round(pred[others].mean(), 4), "epochs": ep})
        print(f"  without {c:<10} unseen recall {rows[-1]['recall_when_unseen']:.4f} "
              f"(seen {ref_recall[c]:.4f})  ({time.time() - t:.0f}s)", flush=True)
    res = pd.DataFrame(rows)
    res.to_csv(out / "leave_one_class_out.csv", index=False)
    print("\nRecall at 1% FPR on clean validation, class seen vs never seen in training:")
    print(res.to_string(index=False))
    print(f"\nDone in {time.time() - t0:.0f} s. Reports in {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
