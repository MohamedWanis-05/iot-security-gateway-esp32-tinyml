"""Build the working dataset (flows_v1): corrected labels + time-ordered train/val/test split.

Label correction (decision 2026-12-14): nmap-signature SYN probes labelled Benign but sent
by scanning hosts are relabelled Attack / scanning. The original columns are kept unchanged;
new columns are added: label_v1, attack_v1, relabelled, split.

Split: rows are ordered by FLOW_START_MILLISECONDS inside each group and cut 70/15/15.
- Attack rows: one group per attack class (each class has its own time window).
- Benign rows: one group per class and UTC day, so Benign appears in every period.
This keeps time order (no future leaking into training) without leaving any attack class
out of training.
"""
from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.compute as pc
import pyarrow.parquet as pq

LABEL, ATTACK, START, SRC = "Label", "Attack", "FLOW_START_MILLISECONDS", "IPV4_SRC_ADDR"
MS_PER_DAY = 86_400_000
SPLIT_FRACTIONS = (0.70, 0.15, 0.15)
SPLIT_NAMES = np.array(["train", "val", "test"])

# Relabel rule. (window, bytes) pairs are nmap's SYN-probe signatures seen in step 2.2.
PROBE_SIGNATURES = {(1024, 44), (2048, 40), (4096, 48)}
SCANNER_IPS = {"192.168.1.30", "192.168.1.31", "192.168.1.32"}
RULE_COLUMNS = [LABEL, ATTACK, START, SRC, "PROTOCOL", "IN_PKTS", "OUT_PKTS",
                "CLIENT_TCP_FLAGS", "TCP_WIN_MAX_IN", "IN_BYTES"]


def _probe_mask(d: pd.DataFrame) -> np.ndarray:
    sig = np.zeros(len(d), dtype=bool)
    for win, size in PROBE_SIGNATURES:
        sig |= (d["TCP_WIN_MAX_IN"].to_numpy() == win) & (d["IN_BYTES"].to_numpy() == size)
    return (
        (d[LABEL].to_numpy() == 0)
        & (d["PROTOCOL"].to_numpy() == 6)
        & (d["IN_PKTS"].to_numpy() == 1)
        & (d["OUT_PKTS"].to_numpy() <= 1)
        & (d["CLIENT_TCP_FLAGS"].to_numpy() == 2)
        & sig
        & d[SRC].isin(SCANNER_IPS).to_numpy()
    )


def compute_labels_and_split(parquet_path: Path) -> pd.DataFrame:
    """Pass 1: one small row per flow with the new label, class and split (same row order as the file)."""
    names = pq.read_table(parquet_path, columns=[ATTACK]).column(0).unique().to_pylist()
    categories = sorted({str(n).lower() for n in names})
    parts = []
    for b in pq.ParquetFile(parquet_path).iter_batches(batch_size=1_000_000, columns=RULE_COLUMNS):
        d = b.to_pandas()
        relab = _probe_mask(d)
        attack = d[ATTACK].str.lower().to_numpy(dtype=object)
        attack[relab] = "scanning"
        label = d[LABEL].to_numpy().astype(np.int8)
        label[relab] = 1
        parts.append(pd.DataFrame({"start": d[START].to_numpy(), "label_v1": label,
                                   "attack_v1": pd.Categorical(attack, categories=categories),
                                   "relabelled": relab}))
    f = pd.concat(parts, ignore_index=True)

    # Integer group key (no strings, to save memory): attack class code, or 1000 + day for Benign.
    day = (f["start"].to_numpy() // MS_PER_DAY).astype(np.int64)
    f["group"] = np.where(f["label_v1"].to_numpy() == 0, 1000 + day - day.min(),
                          f["attack_v1"].cat.codes.to_numpy().astype(np.int64))
    # Rank inside each group by time -> fraction in [0, 1).
    rank = f.groupby("group")["start"].rank(method="first") - 1
    size = f.groupby("group")["start"].transform("size")
    frac = (rank / size).to_numpy()
    cut1, cut2 = SPLIT_FRACTIONS[0], SPLIT_FRACTIONS[0] + SPLIT_FRACTIONS[1]
    f["split"] = pd.Categorical(SPLIT_NAMES[np.searchsorted([cut1, cut2], frac, side="right")],
                                categories=list(SPLIT_NAMES))
    return f.drop(columns=["group"])


def write_dataset(src: Path, dst: Path, extra: pd.DataFrame) -> None:
    """Pass 2: copy every original column and append the new ones, batch by batch."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    partial = dst.with_name(dst.name + ".partial")
    pf = pq.ParquetFile(src)
    offset, writer = 0, None
    try:
        for b in pf.iter_batches(batch_size=1_000_000):
            n = b.num_rows
            e = extra.iloc[offset:offset + n]
            t = pa.Table.from_batches([b])
            t = t.append_column("label_v1", pa.array(e["label_v1"].to_numpy()))
            t = t.append_column("attack_v1", pa.array(e["attack_v1"].astype(str).to_numpy()))
            t = t.append_column("relabelled", pa.array(e["relabelled"].to_numpy()))
            t = t.append_column("split", pa.array(e["split"].astype(str).to_numpy()))
            if writer is None:
                writer = pq.ParquetWriter(partial, t.schema, compression="zstd")
            writer.write_table(t)
            offset += n
    finally:
        if writer is not None:
            writer.close()
    if offset != len(extra):
        partial.unlink(missing_ok=True)
        raise RuntimeError(f"Row count mismatch: wrote {offset}, expected {len(extra)}")
    partial.replace(dst)


def split_report(f: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame]:
    counts = f.groupby(["attack_v1", "split"], observed=True).size().unstack(fill_value=0)
    counts["total"] = counts.sum(axis=1)
    times = f.groupby(["split", "label_v1"], observed=True)["start"].agg(["size", "min", "max"])
    times["first_utc"] = pd.to_datetime(times["min"], unit="ms", utc=True)
    times["last_utc"] = pd.to_datetime(times["max"], unit="ms", utc=True)
    return counts, times.drop(columns=["min", "max"])


def overlap_with_train(parquet_path: Path, columns: list[str], f: pd.DataFrame) -> pd.DataFrame:
    """Share of val/test rows whose exact feature vector also occurs in train (memorisable rows)."""
    from edgesentinel_ml.data.separability import _hashes
    h = _hashes(parquet_path, columns)
    split = f["split"].to_numpy()
    train_vecs = np.unique(h[split == "train"])
    rows = []
    for s in ("val", "test"):
        m = split == s
        seen = np.isin(h[m], train_vecs)
        lab = f["label_v1"].to_numpy()[m]
        rows.append({"split": s, "rows": int(m.sum()),
                     "pct_vector_seen_in_train": round(100 * seen.mean(), 2),
                     "pct_benign_seen": round(100 * seen[lab == 0].mean(), 2),
                     "pct_attack_seen": round(100 * seen[lab == 1].mean(), 2)})
    return pd.DataFrame(rows)
