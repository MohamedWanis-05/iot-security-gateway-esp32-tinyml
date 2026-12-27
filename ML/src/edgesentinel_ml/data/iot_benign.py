"""Benign flows from real IoT devices (step 7.4 / 7.5).

One CSV per device, made by the firmware flow code (tools/flow_replay), so the features are exactly what the
ESP32 computes. Every flow in these files is treated as benign. Files whose name contains one of `mixed`
(e.g. "Malware") are returned separately and never used for training.
"""
from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd


def read_devices(paths: list[Path], raw: list[str], mixed: tuple[str, ...] = ("Malware",)):
    dev, mix = {}, {}
    for p in paths:
        p = Path(p)
        for f in sorted(p.glob("*.csv")) if p.is_dir() else [p]:
            df = pd.read_csv(f, skipinitialspace=True, low_memory=False)
            df.columns = [c.strip() for c in df.columns]
            if df.columns[0].upper() == "FLOW_CSV":
                df = df.iloc[:, 1:]
            if any(c not in df.columns for c in raw):
                print(f"skipped {f.name}: missing spec v1 columns")
                continue
            df = df[raw].apply(pd.to_numeric, errors="coerce").dropna().astype("int64")
            if len(df):
                (mix if any(m.lower() in f.stem.lower() for m in mixed) else dev)[f.stem] = df
    return dev, mix


def resample_equal(dev_X: dict[str, np.ndarray], n_total: int, seed: int = 0) -> np.ndarray:
    """n_total rows drawn with replacement, the same number from every device (no device dominates)."""
    rng = np.random.default_rng(seed)
    per = max(1, n_total // len(dev_X))
    return np.concatenate([x[rng.integers(0, len(x), per)] for x in dev_X.values()])
