"""Step 3.1: baseline models on the draft feature spec.

Run from the repo root with the venv active:
    python ML\\scripts\\train_baselines.py                 (3 M training rows, default)
    python ML\\scripts\\train_baselines.py --train-rows 1000000   (faster)
Trains on a random sample of the train split, evaluates on the FULL validation split.
The test split is not touched. Writes ML/reports/05_baselines/ and appends to ML/experiments/log.csv.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone

import numpy as np
import pandas as pd
from sklearn.dummy import DummyClassifier
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier

from edgesentinel_ml.config import load_paths
from edgesentinel_ml.data.load import load_split, row_hashes, train_vector_hashes
from edgesentinel_ml.evaluation.metrics import binary_report, per_class_recall
from edgesentinel_ml.features.spec import Standardizer, load_spec, raw_columns, transform

SEED = 42


def models() -> dict:
    return {
        "majority": DummyClassifier(strategy="most_frequent"),
        "logreg": LogisticRegression(max_iter=300, class_weight="balanced"),
        "tree_d10": DecisionTreeClassifier(max_depth=10, class_weight="balanced", random_state=SEED),
        "hgb": HistGradientBoostingClassifier(max_iter=200, early_stopping=True, class_weight="balanced",
                                              random_state=SEED),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--train-rows", type=int, default=3_000_000)
    args = ap.parse_args()

    paths = load_paths()
    data = paths["processed_data"] / "flows_v1.parquet"
    out = paths["reports"] / "05_baselines"
    out.mkdir(parents=True, exist_ok=True)
    paths["experiments"].mkdir(parents=True, exist_ok=True)
    pd.set_option("display.width", 220, "display.max_columns", 30)
    t0 = time.time()

    spec = load_spec()
    raw = raw_columns(spec)
    print(f"[1/4] Loading train sample ({args.train_rows:,}) and full validation split...", flush=True)
    tr = load_split(data, "train", raw, max_rows=args.train_rows, seed=SEED)
    va = load_split(data, "val", raw)
    Xtr, names = transform(tr, spec)
    Xva, _ = transform(va, spec)
    scaler = Standardizer().fit(Xtr)
    Xtr, Xva = scaler.transform(Xtr), scaler.transform(Xva)
    ytr, yva = tr["label_v1"].to_numpy(), va["label_v1"].to_numpy()
    print(f"  model inputs: {len(names)}   train {len(ytr):,} ({ytr.mean():.1%} attack)   val {len(yva):,}")

    print("[2/4] Marking validation rows whose feature vector appears in train ('seen')...", flush=True)
    seen = np.isin(row_hashes(va, raw), train_vector_hashes(data, raw))
    print(f"  seen {seen.mean():.1%}   novel {(~seen).mean():.1%} ({(~seen).sum():,} rows)")

    print("[3/4] Training and evaluating...", flush=True)
    rows, per_class = [], {}
    for name, model in models().items():
        t = time.time()
        model.fit(Xtr, ytr)
        fit_s = time.time() - t
        score = model.predict_proba(Xva)[:, 1]
        for subset, mask in (("all", np.ones_like(seen)), ("novel", ~seen)):
            r = binary_report(yva[mask], score[mask])
            rows.append({"model": name, "val_subset": subset, "fit_s": round(fit_s, 1), **r})
        per_class[name] = per_class_recall(va["attack_v1"], score >= 0.5)
        print(f"  {name:9s} fit {fit_s:6.1f}s  F1 {rows[-2]['f1']:.4f}  recall {rows[-2]['recall']:.4f}  "
              f"FPR {rows[-2]['fpr']:.4f}  | novel F1 {rows[-1]['f1']:.4f}", flush=True)

    print("[4/4] Writing reports...", flush=True)
    res = pd.DataFrame(rows)
    res.to_csv(out / "results.csv", index=False)
    pc = pd.DataFrame(per_class)
    pc.to_csv(out / "per_class_detection_rate.csv")
    (out / "inputs.json").write_text(json.dumps({"inputs": names, "train_rows": len(ytr)}, indent=2), encoding="utf-8")
    log = paths["experiments"] / "log.csv"
    stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    res.assign(timestamp=stamp, step="3.1_baselines", spec=spec["spec_version"], train_rows=len(ytr)).to_csv(
        log, mode="a", header=not log.exists(), index=False)

    print("\n=== Validation results (threshold 0.5) ===")
    print(res[["model", "val_subset", "accuracy", "precision", "recall", "f1", "fpr", "pr_auc",
               "recall_at_fpr_1pct", "fit_s"]].to_string(index=False))
    print("\n=== Share of each class flagged as Attack (benign row = false-positive rate) ===")
    print(pc.to_string())
    print(f"\nDone in {time.time() - t0:.0f} s.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
