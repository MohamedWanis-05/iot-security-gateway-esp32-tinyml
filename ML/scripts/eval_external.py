"""External (cross-dataset) test of the frozen float MLP. Nothing is fitted or tuned here.

Run from the repo root:
    python ML\\scripts\\eval_external.py --csv D:\\datasets\\NF-UNSW-NB15-v3.csv
"""
from __future__ import annotations

import argparse

import numpy as np
import pandas as pd
import yaml

from edgesentinel_ml.config import ML_ROOT, load_paths
from edgesentinel_ml.evaluation.metrics import recall_at_fpr
from edgesentinel_ml.evaluation.operating_points import at_threshold, class_recall
from edgesentinel_ml.features.spec import load_spec, raw_columns, transform


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", required=True)
    ap.add_argument("--name", default="NF-UNSW-NB15-v3")
    args = ap.parse_args()

    import keras
    from sklearn.metrics import average_precision_score, roc_auc_score

    model_dir = load_paths()["models"] / "mlp_v1_float"
    model = keras.models.load_model(model_dir / "model.keras")
    io = yaml.safe_load((model_dir / "model_io.yaml").read_text(encoding="utf-8"))
    mean = np.array([i["mean"] for i in io["inputs"]], np.float32)   # ToN-IoT train stats
    std = np.array([i["std"] for i in io["inputs"]], np.float32)
    spec = load_spec(ML_ROOT / "configs" / "feature_spec_v1.yaml")
    raw = raw_columns(spec)

    scores, labels, attacks = [], [], []
    total = np.zeros(len(mean))
    for chunk in pd.read_csv(args.csv, usecols=raw + ["Label", "Attack"], chunksize=500_000):
        X, names = transform(chunk, spec)
        assert names == [i["name"] for i in io["inputs"]], "input order differs from model_io.yaml"
        assert np.isfinite(X).all(), "NaN/inf in inputs (missing or negative values in the CSV)"
        X = ((X - mean) / std).astype(np.float32)
        total += X.sum(axis=0, dtype=np.float64)
        scores.append(model.predict(X, batch_size=65536, verbose=0).ravel())
        labels.append(chunk["Label"].to_numpy())
        attacks.append(chunk["Attack"].astype(str))

    s, y = np.concatenate(scores), np.concatenate(labels)
    attack = pd.concat(attacks, ignore_index=True)
    out = load_paths()["reports"] / "12_external" / args.name
    out.mkdir(parents=True, exist_ok=True)

    rows = {}
    for key, thr in io["thresholds"].items():                        # frozen thresholds
        r = at_threshold(y, s, thr)
        r["balanced_accuracy"] = round((r["recall"] + 1 - r["fpr"]) / 2, 5)
        rows[key] = r
    summary = pd.DataFrame(rows).T
    summary["roc_auc"] = roc_auc_score(y, s)
    summary["pr_auc"] = average_precision_score(y, s)
    summary["attack_share"] = y.mean()                               # PR-AUC of a random guesser
    # Diagnostic only: uses the external labels to pick the threshold.
    summary["diag_recall_at_1pct_fpr"] = recall_at_fpr(y, s, 0.01)

    per_class = pd.DataFrame({k: class_recall(attack, s, t) for k, t in io["thresholds"].items()})
    per_class["rows"] = attack.value_counts()
    shift = pd.DataFrame({"input": names, "mean_in_train_std_units": total / len(y)})

    summary.to_csv(out / "summary.csv")
    per_class.to_csv(out / "per_class.csv")                          # Benign row = false-positive rate
    shift.to_csv(out / "input_shift.csv", index=False)
    print(f"{len(y):,} flows\n\n{summary.T.to_string()}\n\n{per_class.to_string()}\n\n"
          f"{shift.to_string(index=False)}\n\nSaved to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
