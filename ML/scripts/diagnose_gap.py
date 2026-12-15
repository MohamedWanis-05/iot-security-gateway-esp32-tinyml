"""Step 3.6: where exactly is the MLP-vs-HGB gap, and what do the missed flows look like?

Trains HGB and the 32-16 MLP on the SAME core feature set and train sample, compares them at
the same FPR (1%) per class, splits the recall gap into per-class contributions, and profiles
the xss flows the MLP misses but HGB catches.

Run from the repo root with the venv active:
    python ML\\scripts\\diagnose_gap.py
Writes ML/reports/08_gap_diagnosis/.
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
    out = paths["reports"] / "08_gap_diagnosis"
    out.mkdir(parents=True, exist_ok=True)
    pd.set_option("display.width", 240, "display.max_columns", 40, "display.max_rows", 60)
    t0 = time.time()

    spec = keep_groups(load_spec(), CORE)
    raw = raw_columns(spec)
    tr = load_split(data, "train", raw, max_rows=3_000_000, seed=42)
    va = load_split(data, "val", raw)
    Xtr, inputs = transform(tr, spec)
    Xva, _ = transform(va, spec)
    ho = np.random.default_rng(0).random(len(tr)) < 0.10
    sc = Standardizer().fit(Xtr[~ho])
    Xtr, Xva = sc.transform(Xtr), sc.transform(Xva)
    ytr, yva = tr["label_v1"].to_numpy(), va["label_v1"].to_numpy()
    print(f"core: {len(raw)} raw features, {len(inputs)} inputs; train {(~ho).sum():,}; val {len(yva):,}", flush=True)

    print("[1/3] HGB...", flush=True)
    hgb = HistGradientBoostingClassifier(max_iter=200, early_stopping=True, class_weight="balanced", random_state=42)
    hgb.fit(Xtr[~ho], ytr[~ho])
    s_hgb = hgb.predict_proba(Xva)[:, 1]
    print("[2/3] MLP 32-16...", flush=True)
    mlp, ep, _ = train_mlp(Xtr[~ho], ytr[~ho], Xtr[ho], ytr[ho], seed=0)
    s_mlp = predict(mlp, Xva)

    p_hgb = s_hgb > threshold_at_fpr(yva, s_hgb, FPR)
    p_mlp = s_mlp > threshold_at_fpr(yva, s_mlp, FPR)
    cls = va["attack_v1"].astype(str).to_numpy()
    n_attack = int((yva == 1).sum())
    rows = []
    for c in sorted(set(cls)):
        m = cls == c
        rh, rm = p_hgb[m].mean(), p_mlp[m].mean()
        rows.append({"class": c, "val_rows": int(m.sum()), "hgb": round(rh, 4), "mlp": round(rm, 4),
                     "gap": round(rh - rm, 4),
                     "share_of_total_recall_gap_pts": round(100 * (rh - rm) * m.sum() / n_attack, 3) if c != "benign" else None})
    per_class = pd.DataFrame(rows).sort_values("share_of_total_recall_gap_pts", ascending=False, na_position="last")
    per_class.to_csv(out / "per_class_hgb_vs_mlp.csv", index=False)
    tot_h, tot_m = p_hgb[yva == 1].mean(), p_mlp[yva == 1].mean()
    print(f"\nAttack recall at FPR {FPR:.0%}: HGB {tot_h:.4f}  MLP {tot_m:.4f}  gap {100 * (tot_h - tot_m):.2f} pts (MLP ran {ep} epochs)")
    print(per_class.to_string(index=False))

    print("\n[3/3] xss flows missed by the MLP but caught by HGB...", flush=True)
    xss = cls == "xss"
    missed = xss & p_hgb & ~p_mlp
    caught = xss & p_mlp
    benign = yva == 0
    prof = pd.DataFrame({
        "group": np.select([missed, caught, benign], ["xss_missed_by_mlp", "xss_caught_by_mlp", "benign"], "other"),
    })
    for c in raw:
        prof[c] = va[c].to_numpy()
    prof = prof[prof["group"] != "other"]
    summary = prof.groupby("group")[raw].median().T
    summary.to_csv(out / "xss_profile_median.csv")
    print(f"xss val rows {xss.sum():,}; missed by MLP but caught by HGB {missed.sum():,}")
    print("Median raw values per group:\n" + summary.to_string())

    top = (prof[prof["group"] == "xss_missed_by_mlp"].groupby(raw).size()
           .sort_values(ascending=False).head(10).rename("rows").reset_index())
    # How often does each of these exact vectors appear as Benign in validation?
    benign_counts = prof[prof["group"] == "benign"].groupby(raw).size().rename("benign_rows_same_vector")
    top = top.merge(benign_counts, left_on=raw, right_index=True, how="left").fillna({"benign_rows_same_vector": 0})
    top.to_csv(out / "xss_missed_top_vectors.csv", index=False)
    print("\nTop 10 exact feature vectors among missed xss flows:\n" + top.to_string(index=False))
    print(f"\nDone in {time.time() - t0:.0f} s. Reports in {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
