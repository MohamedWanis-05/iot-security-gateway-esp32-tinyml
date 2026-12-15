"""Step 3.9b: HGB vs MLP (32-16, core features) after excluding dns_noise flows.

Trains both models on the same 3 M clean train sample, then on validation reports, at 1% FPR:
  - headline recall on clean val (dns_noise rows excluded)
  - recall with dns_noise rows kept (what an evaluator using the original labels would see)
  - per-class recall, HGB vs MLP, and how the flagged DNS rows are scored

Run from the repo root with the venv active:
    python ML\\scripts\\compare_clean.py
Writes ML/reports/10_clean_compare/.
"""
from __future__ import annotations

import os
import sys
import time

os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier

from edgesentinel_ml.config import load_paths
from edgesentinel_ml.data.load import load_split
from edgesentinel_ml.evaluation.operating_points import threshold_at_fpr
from edgesentinel_ml.features.groups import CORE, keep_groups
from edgesentinel_ml.features.spec import Standardizer, load_spec, raw_columns, transform
from edgesentinel_ml.models.mlp import predict, train_mlp

FPR = 0.01


def main() -> int:
    paths = load_paths()
    data = paths["processed_data"] / "flows_v1.parquet"
    out = paths["reports"] / "10_clean_compare"
    out.mkdir(parents=True, exist_ok=True)
    pd.set_option("display.width", 240, "display.max_columns", 30)
    t0 = time.time()

    spec = keep_groups(load_spec(), CORE)
    raw = raw_columns(spec)
    tr = load_split(data, "train", raw, max_rows=3_000_000, seed=42)          # clean
    va = load_split(data, "val", raw, exclude_dns_noise=False)                 # all, split below
    Xtr, inputs = transform(tr, spec)
    Xva, _ = transform(va, spec)
    ho = np.random.default_rng(0).random(len(tr)) < 0.10
    sc = Standardizer().fit(Xtr[~ho])
    Xtr, Xva = sc.transform(Xtr), sc.transform(Xva)
    ytr, yva = tr["label_v1"].to_numpy(), va["label_v1"].to_numpy()
    dns = va["dns_noise"].to_numpy()
    print(f"core: {len(raw)} raw, {len(inputs)} inputs; clean train {(~ho).sum():,}; "
          f"val {len(yva):,} ({dns.sum():,} dns_noise)", flush=True)

    print("[1/2] HGB...", flush=True)
    hgb = HistGradientBoostingClassifier(max_iter=200, early_stopping=True, class_weight="balanced", random_state=42)
    hgb.fit(Xtr[~ho], ytr[~ho])
    scores = {"hgb": hgb.predict_proba(Xva)[:, 1]}
    print("[2/2] MLP 32-16...", flush=True)
    mlp, ep, _ = train_mlp(Xtr[~ho], ytr[~ho], Xtr[ho], ytr[ho], seed=0)
    scores["mlp"] = predict(mlp, Xva)

    # Benign rows are never flagged, so the threshold (1% FPR on benign) is the same either way.
    pred = {k: s > threshold_at_fpr(yva, s, FPR) for k, s in scores.items()}
    att = yva == 1
    summary = pd.DataFrame([{
        "model": k,
        "recall_clean": round(p[att & ~dns].mean(), 4),
        "recall_with_dns": round(p[att].mean(), 4),
        "dns_noise_flagged_as_attack": round(p[dns].mean(), 4),
        "fpr": round(p[~att].mean(), 4),
    } for k, p in pred.items()])
    print(f"\nAt {FPR:.0%} FPR (MLP ran {ep} epochs):")
    print(summary.to_string(index=False))
    summary.to_csv(out / "summary.csv", index=False)

    cls = va["attack_v1"].astype(str).to_numpy()
    n_att = int((att & ~dns).sum())
    rows = []
    for c in sorted(set(cls)):
        m = (cls == c) & ~dns
        rh, rm = pred["hgb"][m].mean(), pred["mlp"][m].mean()
        rows.append({"class": c, "clean_val_rows": int(m.sum()), "hgb": round(rh, 4), "mlp": round(rm, 4),
                     "gap": round(rh - rm, 4),
                     "gap_share_pts": round(100 * (rh - rm) * m.sum() / n_att, 3) if c != "benign" else None})
    per = pd.DataFrame(rows).sort_values("gap_share_pts", ascending=False, na_position="last")
    print("\nPer class on clean val:")
    print(per.to_string(index=False))
    per.to_csv(out / "per_class_clean.csv", index=False)
    print(f"\nDone in {time.time() - t0:.0f} s. Reports in {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
