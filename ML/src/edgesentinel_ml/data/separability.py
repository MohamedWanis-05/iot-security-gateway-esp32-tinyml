"""How separable are Benign and Attack flows, given only a chosen set of features?

If two flows have exactly the same feature values but different labels, no model
that sees only those features can get both right. Counting such collisions over the
full 27.5 M rows gives an upper bound ("ceiling") on per-flow performance for each
candidate feature set. That is what the feature-spec decision needs.
"""
from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd
import pyarrow.parquet as pq

LABEL, ATTACK = "Label", "Attack"
BATCH_ROWS = 1_000_000

VOLUME = ["IN_BYTES", "IN_PKTS", "OUT_BYTES", "OUT_PKTS"]
TIME = ["FLOW_DURATION_MILLISECONDS", "DURATION_IN", "DURATION_OUT"]
PROTO = ["PROTOCOL"]
TCP = ["TCP_FLAGS", "CLIENT_TCP_FLAGS", "SERVER_TCP_FLAGS", "TCP_WIN_MAX_IN", "TCP_WIN_MAX_OUT"]
SIZE = ["LONGEST_FLOW_PKT", "SHORTEST_FLOW_PKT", "MIN_IP_PKT_LEN", "MAX_IP_PKT_LEN",
        "NUM_PKTS_UP_TO_128_BYTES", "NUM_PKTS_128_TO_256_BYTES", "NUM_PKTS_256_TO_512_BYTES",
        "NUM_PKTS_512_TO_1024_BYTES", "NUM_PKTS_1024_TO_1514_BYTES"]
RATES = ["SRC_TO_DST_SECOND_BYTES", "DST_TO_SRC_SECOND_BYTES",
         "SRC_TO_DST_AVG_THROUGHPUT", "DST_TO_SRC_AVG_THROUGHPUT"]
IAT = [f"{d}_IAT_{s}" for d in ("SRC_TO_DST", "DST_TO_SRC") for s in ("MIN", "MAX", "AVG", "STDDEV")]
ICMP = ["ICMP_TYPE"]
PORT_BUCKET = "DST_PORT_BUCKET"  # derived: 0 well-known (<1024), 1 registered (<49152), 2 ephemeral

SPEC_V0 = VOLUME + TIME + PROTO + [PORT_BUCKET] + TCP + SIZE + RATES

FEATURE_SETS: dict[str, list[str]] = {
    "A_counts_only": VOLUME + PROTO,
    "B_spec_v0_no_iat": SPEC_V0,
    "C_spec_v0_plus_iat": SPEC_V0 + IAT,
    "D_spec_v0_plus_iat_icmp": SPEC_V0 + IAT + ICMP,
    "E_D_with_raw_dst_port": [c for c in SPEC_V0 if c != PORT_BUCKET] + ["L4_DST_PORT"] + IAT + ICMP,
}


def _batches(parquet_path: Path, columns: list[str]):
    """Yield pandas batches with the derived port bucket added when asked for."""
    raw = sorted({c for c in columns if c != PORT_BUCKET} | ({"L4_DST_PORT"} if PORT_BUCKET in columns else set()))
    for b in pq.ParquetFile(parquet_path).iter_batches(batch_size=BATCH_ROWS, columns=raw):
        df = b.to_pandas()
        if PORT_BUCKET in columns:
            p = df["L4_DST_PORT"].to_numpy()
            df[PORT_BUCKET] = np.where(p < 1024, 0, np.where(p < 49152, 1, 2)).astype(np.int8)
        yield df[columns]


def _hashes(parquet_path: Path, columns: list[str]) -> np.ndarray:
    return np.concatenate([pd.util.hash_pandas_object(df, index=False).to_numpy()
                           for df in _batches(parquet_path, columns)])


def ceiling(parquet_path: Path, columns: list[str], labels: np.ndarray, attacks: pd.Categorical) -> dict:
    """Best achievable per-flow results if each distinct feature vector gets its majority label."""
    h = _hashes(parquet_path, columns)
    _, inv = np.unique(h, return_inverse=True)
    del h
    is_attack = labels != 0
    a = np.bincount(inv, weights=is_attack).astype(np.int64)
    b = np.bincount(inv, weights=~is_attack).astype(np.int64)
    flag = a > b  # vector predicted Attack
    row_flag = flag[inv]
    conflict_rows = ((a > 0) & (b > 0))[inv]
    out = {
        "n_features": len(columns),
        "distinct_vectors": int(a.size),
        "rows_in_conflicting_vectors_pct": round(100 * float(conflict_rows.mean()), 2),
        "max_accuracy_pct": round(100 * float(np.maximum(a, b).sum()) / labels.size, 3),
        "max_attack_recall_pct": round(100 * float(a[flag].sum() / a.sum()), 3),
        "fpr_at_that_recall_pct": round(100 * float(b[flag].sum() / b.sum()), 3),
    }
    for cls in attacks.categories:
        if cls.lower() == "benign":
            continue
        m = np.asarray(attacks == cls)
        out[f"recall_{cls.lower()}_pct"] = round(100 * float(row_flag[m].mean()), 2)
    return out


def top_conflicts(parquet_path: Path, columns: list[str], labels: np.ndarray,
                  attacks: pd.Categorical, k: int = 15) -> pd.DataFrame:
    """The k conflicting feature vectors covering the most rows, with their values and label mix."""
    h = _hashes(parquet_path, columns)
    uniq, inv = np.unique(h, return_inverse=True)
    is_attack = labels != 0
    a = np.bincount(inv, weights=is_attack).astype(np.int64)
    b = np.bincount(inv, weights=~is_attack).astype(np.int64)
    conflicting = np.flatnonzero((a > 0) & (b > 0))
    if conflicting.size == 0:
        return pd.DataFrame(columns=["vector_id", "rows", "benign", "attack", "main_attack_class", *columns])
    top = conflicting[np.argsort(-(a + b)[conflicting])[:k]]
    first_row = {}
    order = np.argsort(inv, kind="stable")
    starts = np.searchsorted(inv[order], top)
    for vid, s in zip(top, starts):
        first_row[int(vid)] = int(order[s])
    # Main attack class inside each vector.
    codes = attacks.codes
    rows = []
    for vid in top:
        members = np.flatnonzero(inv == vid)
        att = codes[members][is_attack[members]]
        main = attacks.categories[np.bincount(att).argmax()] if att.size else ""
        rows.append({"vector_id": int(vid), "rows": int(a[vid] + b[vid]), "benign": int(b[vid]),
                     "attack": int(a[vid]), "main_attack_class": main, "_row": first_row[int(vid)]})
    table = pd.DataFrame(rows)
    # Fetch the feature values of one representative row per vector.
    wanted = set(table["_row"])
    values, offset = {}, 0
    for df in _batches(parquet_path, columns):
        hit = [r for r in wanted if offset <= r < offset + len(df)]
        for r in hit:
            values[r] = df.iloc[r - offset].to_dict()
        offset += len(df)
    feat = pd.DataFrame([values[r] for r in table["_row"]])
    return pd.concat([table.drop(columns="_row"), feat], axis=1)
