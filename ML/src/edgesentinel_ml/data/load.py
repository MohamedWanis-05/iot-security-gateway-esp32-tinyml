"""Load splits of flows_v1.parquet with only the columns needed."""
from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd
import pyarrow.parquet as pq

META = ["label_v1", "attack_v1", "relabelled", "dns_noise"]


def load_split(parquet_path: Path, split: str, columns: list[str], max_rows: int | None = None,
               seed: int = 42, exclude_dns_noise: bool = True) -> pd.DataFrame:
    """Rows of one split. If max_rows is set, a uniform random sample (keeps class proportions).

    exclude_dns_noise=True (default, decided 2026-12-14) drops background DNS flows labelled as
    attacks (see data/dns_flag.py). Pass False to keep them, e.g. for the "with DNS" report.
    """
    filters = [("split", "=", split)]
    if exclude_dns_noise:
        filters.append(("dns_noise", "=", False))
    t = pq.read_table(parquet_path, columns=columns + META, filters=filters)
    if max_rows is not None and t.num_rows > max_rows:
        idx = np.sort(np.random.default_rng(seed).choice(t.num_rows, size=max_rows, replace=False))
        t = t.take(idx)
    df = t.to_pandas()
    df["attack_v1"] = df["attack_v1"].astype("category")
    return df


def row_hashes(df: pd.DataFrame, columns: list[str]) -> np.ndarray:
    return pd.util.hash_pandas_object(df[columns], index=False).to_numpy()


def train_vector_hashes(parquet_path: Path, columns: list[str]) -> np.ndarray:
    """Distinct feature-vector hashes of the full train split, read in batches."""
    parts = []
    for b in pq.ParquetFile(parquet_path).iter_batches(batch_size=1_000_000, columns=columns + ["split"]):
        df = b.to_pandas()
        df = df[df["split"] == "train"]
        parts.append(np.unique(row_hashes(df, columns)))
    return np.unique(np.concatenate(parts))
