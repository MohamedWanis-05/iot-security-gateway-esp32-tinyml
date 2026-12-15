"""Compare models at the SAME false-positive rate instead of at threshold 0.5."""
from __future__ import annotations

import numpy as np
import pandas as pd


def threshold_at_fpr(y: np.ndarray, score: np.ndarray, fpr: float) -> float:
    """Smallest threshold whose FPR on these rows is <= fpr (score > threshold = Attack)."""
    return float(np.quantile(score[y == 0], 1 - fpr))


def at_threshold(y: np.ndarray, score: np.ndarray, thr: float) -> dict:
    pred = score > thr
    tp = int((pred & (y == 1)).sum()); fp = int((pred & (y == 0)).sum())
    fn = int((~pred & (y == 1)).sum()); tn = int((~pred & (y == 0)).sum())
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    return {"recall": round(rec, 5), "precision": round(prec, 5),
            "f1": round(2 * prec * rec / (prec + rec), 5) if prec + rec else 0.0,
            "fpr": round(fp / (fp + tn), 5) if fp + tn else 0.0}


def class_recall(attack: pd.Series, score: np.ndarray, thr: float) -> dict:
    s = pd.DataFrame({"c": attack.astype(str).to_numpy(), "p": score > thr})
    return s.groupby("c")["p"].mean().round(4).to_dict()
