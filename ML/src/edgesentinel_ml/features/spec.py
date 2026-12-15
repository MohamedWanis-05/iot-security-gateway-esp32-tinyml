"""Reference implementation of the feature-spec transforms (Python side).

The firmware must reproduce exactly these operations, in this order, from the same YAML.
Input: a DataFrame with the raw spec columns. Output: float32 matrix + input names.
Standardisation (mean/std) is NOT applied here; see `Standardizer`.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import numpy as np
import pandas as pd
import yaml

from edgesentinel_ml.config import ML_ROOT

TCP_BITS = {"FIN": 0x01, "SYN": 0x02, "RST": 0x04, "PSH": 0x08, "ACK": 0x10, "URG": 0x20, "ECE": 0x40, "CWR": 0x80}


def load_spec(path: Path | None = None) -> dict:
    path = path or ML_ROOT / "configs" / "feature_spec_v0.yaml"
    return yaml.safe_load(Path(path).read_text(encoding="utf-8-sig"))


def raw_columns(spec: dict) -> list[str]:
    return [f["name"] for f in spec["features"]]


def transform(df: pd.DataFrame, spec: dict) -> tuple[np.ndarray, list[str]]:
    cols: list[np.ndarray] = []
    names: list[str] = []
    for f in spec["features"]:
        name, t = f["name"], f["transform"]
        x = df[name].to_numpy()
        if t == "log1p":
            cols.append(np.log1p(x.astype(np.float32))); names.append(f"log1p_{name}")
        elif t == "scale_max_65535":
            cols.append((x / 65535.0).astype(np.float32)); names.append(f"{name}_scaled")
        elif isinstance(t, dict) and "clip" in t:
            lo, hi = t["clip"]
            cols.append(np.clip(x, lo, hi).astype(np.float32)); names.append(f"{name}_clipped")
        elif isinstance(t, dict) and "bits" in t:
            for bit in t["bits"]:
                cols.append(((x & TCP_BITS[bit]) != 0).astype(np.float32)); names.append(f"{name}_{bit}")
        elif isinstance(t, dict) and "bucket" in t:
            for label, (lo, hi) in t["bucket"].items():
                cols.append(((x >= lo) & (x <= hi)).astype(np.float32)); names.append(f"{name}_{label}")
        elif isinstance(t, dict) and "one_hot" in t:
            values = t["one_hot"]
            for v in values:
                cols.append((x == v).astype(np.float32)); names.append(f"{name}_{v}")
            if t.get("other_bucket"):
                cols.append((~np.isin(x, values)).astype(np.float32)); names.append(f"{name}_other")
        else:
            raise ValueError(f"Unknown transform for {name}: {t!r}")
    return np.column_stack(cols).astype(np.float32), names


@dataclass
class Standardizer:
    """x' = (x - mean) / std, fitted on training data only. Binary columns are left unscaled."""
    mean: np.ndarray | None = None
    std: np.ndarray | None = None

    def fit(self, X: np.ndarray) -> "Standardizer":
        binary = np.all((X == 0) | (X == 1), axis=0)
        self.mean = np.where(binary, 0.0, X.mean(axis=0)).astype(np.float32)
        std = X.std(axis=0)
        self.std = np.where(binary | (std == 0), 1.0, std).astype(np.float32)
        return self

    def transform(self, X: np.ndarray) -> np.ndarray:
        return ((X - self.mean) / self.std).astype(np.float32)
