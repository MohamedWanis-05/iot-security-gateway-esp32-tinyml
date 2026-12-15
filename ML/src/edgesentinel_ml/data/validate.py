"""Stage 2: dataset validation for NF-ToN-IoT-v3.

Works on the Parquet file one column, or one batch of rows, at a time, so it fits
in 16 GB of RAM. Every function returns plain tables; the script writes them out.
"""
from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.compute as pc
import pyarrow.parquet as pq

LABEL = "Label"
ATTACK = "Attack"
START = "FLOW_START_MILLISECONDS"
END = "FLOW_END_MILLISECONDS"
# Identify a flow's endpoints or time, not its behaviour. Excluded from "feature" duplicates.
ID_TIME_COLUMNS = (START, END, "IPV4_SRC_ADDR", "IPV4_DST_ADDR", "L4_SRC_PORT")
BATCH_ROWS = 1_000_000
# Values that usually mean "overflow" or "not set" rather than a real measurement.
SENTINELS = {65535: "2^16-1", 2**31 - 1: "2^31-1", 2**32 - 1: "2^32-1", 2**63 - 1: "2^63-1"}
MS_PER_DAY = 86_400_000


# ---------------------------------------------------------------- 1. per-column profile
def column_profile(parquet_path: Path) -> pd.DataFrame:
    """One row per column: type, nulls, range, zeros, negatives, distinct values, percentiles."""
    names = pq.ParquetFile(parquet_path).schema_arrow.names
    rows = []
    for name in names:
        col = pq.read_table(parquet_path, columns=[name]).column(0)
        info = {"column": name, "dtype": str(col.type), "rows": len(col), "nulls": col.null_count,
                "distinct": pc.count_distinct(col).as_py()}
        if pa.types.is_integer(col.type) or pa.types.is_floating(col.type):
            arr = col.to_numpy()
            finite = arr[np.isfinite(arr)] if arr.dtype.kind == "f" else arr
            p50, p99, p999 = np.percentile(finite, [50, 99, 99.9])
            mx = finite.max()
            info.update({
                "nan_or_inf": int(arr.size - finite.size),
                "min": finite.min(), "max": mx, "mean": float(finite.mean()), "std": float(finite.std()),
                "p50": p50, "p99": p99, "p99_9": p999,
                "zeros_pct": round(100 * float((finite == 0).mean()), 3),
                "negatives": int((finite < 0).sum()),
                "max_is_sentinel": SENTINELS.get(int(mx), "") if arr.dtype.kind in "iu" else "",
            })
            del arr, finite
        else:
            info["empty_strings"] = int(pc.sum(pc.equal(col, "")).as_py() or 0)
        info["constant"] = info["distinct"] <= 1
        rows.append(info)
    return pd.DataFrame(rows)


# ---------------------------------------------------------------- 2. consistency rules
def _rules(d: dict[str, np.ndarray]) -> dict[str, np.ndarray]:
    """Each rule returns True where a row breaks a physical or logical expectation."""
    buckets = sum(d[c] for c in (
        "NUM_PKTS_UP_TO_128_BYTES", "NUM_PKTS_128_TO_256_BYTES", "NUM_PKTS_256_TO_512_BYTES",
        "NUM_PKTS_512_TO_1024_BYTES", "NUM_PKTS_1024_TO_1514_BYTES"))
    total_pkts = d["IN_PKTS"] + d["OUT_PKTS"]
    return {
        "end_before_start": d[END] < d[START],
        "duration_ne_end_minus_start_gt1ms": np.abs((d[END] - d[START]) - d["FLOW_DURATION_MILLISECONDS"]) > 1,
        "duration_in_gt_flow_duration": d["DURATION_IN"] > d["FLOW_DURATION_MILLISECONDS"] + 1,
        "duration_out_gt_flow_duration": d["DURATION_OUT"] > d["FLOW_DURATION_MILLISECONDS"] + 1,
        "zero_in_pkts": d["IN_PKTS"] == 0,
        "zero_out_pkts": d["OUT_PKTS"] == 0,
        "in_bytes_lt_20_per_pkt": d["IN_BYTES"] < 20 * d["IN_PKTS"],
        "out_bytes_lt_20_per_pkt": d["OUT_BYTES"] < 20 * d["OUT_PKTS"],
        "longest_pkt_lt_shortest": d["LONGEST_FLOW_PKT"] < d["SHORTEST_FLOW_PKT"],
        "min_ip_len_gt_max": d["MIN_IP_PKT_LEN"] > d["MAX_IP_PKT_LEN"],
        "size_buckets_ne_in_plus_out_pkts": buckets != total_pkts,
        "size_buckets_eq_in_pkts_only": (buckets == d["IN_PKTS"]) & (d["OUT_PKTS"] > 0),
        "tcp_flags_on_non_tcp": (d["PROTOCOL"] != 6) & (d["TCP_FLAGS"] != 0),
        "src_iat_max_lt_min": d["SRC_TO_DST_IAT_MAX"] < d["SRC_TO_DST_IAT_MIN"],
        "dst_iat_max_lt_min": d["DST_TO_SRC_IAT_MAX"] < d["DST_TO_SRC_IAT_MIN"],
        "src_iat_avg_outside_min_max": (d["SRC_TO_DST_IAT_AVG"] < d["SRC_TO_DST_IAT_MIN"])
                                       | (d["SRC_TO_DST_IAT_AVG"] > d["SRC_TO_DST_IAT_MAX"]),
        "label_attack_mismatch": (d[LABEL] == 0) != d["_is_benign"],
    }


RULE_COLUMNS = (
    START, END, "FLOW_DURATION_MILLISECONDS", "DURATION_IN", "DURATION_OUT",
    "IN_PKTS", "OUT_PKTS", "IN_BYTES", "OUT_BYTES", "LONGEST_FLOW_PKT", "SHORTEST_FLOW_PKT",
    "MIN_IP_PKT_LEN", "MAX_IP_PKT_LEN", "NUM_PKTS_UP_TO_128_BYTES", "NUM_PKTS_128_TO_256_BYTES",
    "NUM_PKTS_256_TO_512_BYTES", "NUM_PKTS_512_TO_1024_BYTES", "NUM_PKTS_1024_TO_1514_BYTES",
    "PROTOCOL", "TCP_FLAGS", "SRC_TO_DST_IAT_MIN", "SRC_TO_DST_IAT_MAX", "SRC_TO_DST_IAT_AVG",
    "DST_TO_SRC_IAT_MIN", "DST_TO_SRC_IAT_MAX", LABEL, ATTACK,
)


def consistency_and_time(parquet_path: Path) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Rule violations (total / benign / attack), per-class time ranges, and daily counts per class."""
    pf = pq.ParquetFile(parquet_path)
    totals: dict[str, np.ndarray] = {}
    n_rows = np.zeros(2, dtype=np.int64)  # benign, attack
    time_parts, day_parts = [], []

    for batch in pf.iter_batches(batch_size=BATCH_ROWS, columns=list(RULE_COLUMNS)):
        attack_col = batch.column(ATTACK)
        d = {c: batch.column(c).to_numpy() for c in RULE_COLUMNS if c != ATTACK}
        d["_is_benign"] = pc.equal(pc.utf8_lower(attack_col), "benign").to_numpy(zero_copy_only=False)
        is_attack = d[LABEL] != 0
        n_rows += [int((~is_attack).sum()), int(is_attack.sum())]
        for name, mask in _rules(d).items():
            counts = np.array([int((mask & ~is_attack).sum()), int((mask & is_attack).sum())])
            totals[name] = totals.get(name, 0) + counts

        frame = pd.DataFrame({"attack": attack_col.to_pandas(), "start": d[START]})
        time_parts.append(frame.groupby("attack")["start"].agg(["count", "min", "max"]))
        frame["day"] = frame["start"] // MS_PER_DAY
        day_parts.append(frame.groupby(["day", "attack"]).size())

    checks = pd.DataFrame(
        [{"rule": k, "benign_rows": v[0], "attack_rows": v[1], "total_rows": v[0] + v[1],
          "pct_of_all": round(100 * (v[0] + v[1]) / n_rows.sum(), 4)} for k, v in totals.items()]
    ).sort_values("total_rows", ascending=False)

    tr = pd.concat(time_parts).groupby(level=0).agg({"count": "sum", "min": "min", "max": "max"})
    tr["first_utc"] = pd.to_datetime(tr["min"], unit="ms", utc=True)
    tr["last_utc"] = pd.to_datetime(tr["max"], unit="ms", utc=True)
    tr = tr.drop(columns=["min", "max"]).sort_values("first_utc")

    daily = pd.concat(day_parts).groupby(level=[0, 1]).sum().unstack(fill_value=0)
    daily.index = pd.to_datetime(daily.index * MS_PER_DAY, unit="ms", utc=True).date
    daily.index.name = "day_utc"
    return checks, tr, daily


# ---------------------------------------------------------------- 3. duplicates
def _row_hashes(parquet_path: Path, columns: list[str]) -> np.ndarray:
    pf = pq.ParquetFile(parquet_path)
    parts = [pd.util.hash_pandas_object(b.to_pandas(), index=False).to_numpy()
             for b in pf.iter_batches(batch_size=BATCH_ROWS, columns=columns)]
    return np.concatenate(parts)


def duplicates(parquet_path: Path) -> tuple[dict, pd.DataFrame]:
    """Exact-row duplicates, feature-vector duplicates, and feature vectors seen with both labels."""
    names = pq.ParquetFile(parquet_path).schema_arrow.names
    features = [c for c in names if c not in ID_TIME_COLUMNS and c not in (LABEL, ATTACK)]
    labels = pq.read_table(parquet_path, columns=[LABEL]).column(0).to_numpy()
    attacks = pq.read_table(parquet_path, columns=[ATTACK]).column(0).to_pandas().astype("category")
    n = labels.size

    full = _row_hashes(parquet_path, names)
    _, full_counts = np.unique(full, return_counts=True)
    exact_extra = int(n - full_counts.size)  # rows that are a repeat of an earlier row
    del full

    feat = _row_hashes(parquet_path, features)
    uniq, inverse, counts = np.unique(feat, return_inverse=True, return_counts=True)
    del feat
    in_dup_group = counts[inverse] > 1
    # A feature vector is "conflicting" if it appears with both labels.
    lab_min = np.full(uniq.size, 1, dtype=np.int8)
    lab_max = np.zeros(uniq.size, dtype=np.int8)
    lab = (labels != 0).astype(np.int8)
    np.minimum.at(lab_min, inverse, lab)
    np.maximum.at(lab_max, inverse, lab)
    conflict_group = lab_min != lab_max
    conflicting_rows = conflict_group[inverse]

    summary = {
        "rows": int(n),
        "feature_columns_used": features,
        "exact_duplicate_rows_extra_copies": exact_extra,
        "exact_duplicate_pct": round(100 * exact_extra / n, 3),
        "distinct_feature_vectors": int(uniq.size),
        "feature_duplicate_rows_extra_copies": int(n - uniq.size),
        "feature_duplicate_pct": round(100 * (n - uniq.size) / n, 3),
        "conflicting_feature_vectors": int(conflict_group.sum()),
        "rows_in_conflicting_vectors": int(conflicting_rows.sum()),
        "rows_in_conflicting_vectors_pct": round(100 * float(conflicting_rows.mean()), 3),
    }
    per_class = pd.DataFrame({"attack": attacks, "in_dup_group": in_dup_group, "conflicting": conflicting_rows})
    per_class = per_class.groupby("attack", observed=True).agg(
        rows=("in_dup_group", "size"),
        pct_rows_sharing_feature_vector=("in_dup_group", lambda s: round(100 * s.mean(), 2)),
        pct_rows_conflicting=("conflicting", lambda s: round(100 * s.mean(), 3)),
    ).sort_values("rows", ascending=False)
    return summary, per_class
