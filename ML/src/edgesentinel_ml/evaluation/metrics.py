"""Binary-detection metrics. Attack = positive class (1)."""
from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, roc_auc_score, roc_curve


def binary_report(y: np.ndarray, score: np.ndarray, threshold: float = 0.5) -> dict:
    pred = score >= threshold
    tp = int((pred & (y == 1)).sum()); fp = int((pred & (y == 0)).sum())
    fn = int((~pred & (y == 1)).sum()); tn = int((~pred & (y == 0)).sum())
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    out = {
        "accuracy": (tp + tn) / len(y),
        "precision": precision,
        "recall": recall,
        "f1": 2 * precision * recall / (precision + recall) if precision + recall else 0.0,
        "fpr": fp / (fp + tn) if fp + tn else 0.0,
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
    }
    if len(np.unique(y)) == 2 and len(np.unique(score)) > 1:
        out["roc_auc"] = roc_auc_score(y, score)
        out["pr_auc"] = average_precision_score(y, score)
        out["recall_at_fpr_1pct"] = recall_at_fpr(y, score, 0.01)
    return {k: (round(v, 5) if isinstance(v, float) else v) for k, v in out.items()}


def recall_at_fpr(y: np.ndarray, score: np.ndarray, max_fpr: float) -> float:
    fpr, tpr, _ = roc_curve(y, score)
    ok = fpr <= max_fpr
    return float(tpr[ok].max()) if ok.any() else 0.0


def per_class_recall(attack: pd.Series, pred: np.ndarray) -> dict:
    """Share of each class predicted Attack (for benign this is the FPR)."""
    s = pd.DataFrame({"c": attack.astype(str).to_numpy(), "p": pred})
    return s.groupby("c")["p"].mean().round(4).to_dict()
