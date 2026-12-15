"""Label audit: are scan-like flows labelled Benign real benign traffic, or mislabelled scans?

A "probe" here is a single-packet TCP SYN from the client (CLIENT_TCP_FLAGS == 2), with
at most one reply packet, a small TCP window typical of nmap (1024 to 4096), and a
packet of 40 to 60 bytes. Step 2.1 showed millions of such flows labelled Benign.
"""
from __future__ import annotations

from pathlib import Path

import pandas as pd
import pyarrow as pa
import pyarrow.compute as pc
import pyarrow.parquet as pq

LABEL, ATTACK = "Label", "Attack"
SRC, DST, DPORT, START = "IPV4_SRC_ADDR", "IPV4_DST_ADDR", "L4_DST_PORT", "FLOW_START_MILLISECONDS"
NMAP_WINDOWS = [1024, 2048, 3072, 4096]

PROBE_FILTER = [
    ("PROTOCOL", "=", 6),
    ("IN_PKTS", "=", 1),
    ("OUT_PKTS", "<=", 1),
    ("CLIENT_TCP_FLAGS", "=", 2),
    ("TCP_WIN_MAX_IN", "in", NMAP_WINDOWS),
    ("IN_BYTES", ">=", 40),
    ("IN_BYTES", "<=", 60),
]


def attacker_ips(parquet_path: Path) -> pd.DataFrame:
    """Every source IP that appears in an attack row, with its row count per attack class."""
    t = pq.read_table(parquet_path, columns=[SRC, ATTACK], filters=[(LABEL, "=", 1)])
    g = t.group_by([SRC, ATTACK]).aggregate([([], "count_all")]).to_pandas()
    wide = g.pivot_table(index=SRC, columns=ATTACK, values="count_all", fill_value=0)
    wide.columns = [f"attack_rows_{c.lower()}" for c in wide.columns]
    return wide


def benign_rows_from_attacker_ips(parquet_path: Path, attackers: pd.DataFrame) -> dict:
    """How many Benign-labelled rows come from IPs that also launch attacks."""
    t = pq.read_table(parquet_path, columns=[SRC], filters=[(LABEL, "=", 0)])
    total = t.num_rows
    g = t.group_by([SRC]).aggregate([([], "count_all")]).to_pandas().set_index(SRC)["count_all"]
    from_attackers = int(g[g.index.isin(attackers.index)].sum())
    return {"benign_rows": total, "benign_rows_from_attacker_ips": from_attackers,
            "pct": round(100 * from_attackers / total, 2)}


def probes(parquet_path: Path) -> pd.DataFrame:
    cols = [SRC, DST, DPORT, START, "TCP_WIN_MAX_IN", "IN_BYTES", "OUT_PKTS", LABEL, ATTACK]
    df = pq.read_table(parquet_path, columns=cols, filters=PROBE_FILTER).to_pandas()
    df["hour_utc"] = pd.to_datetime(df[START], unit="ms", utc=True).dt.floor("h")
    return df


def probe_summary(df: pd.DataFrame, attackers: pd.DataFrame) -> dict[str, pd.DataFrame]:
    df = df.assign(src_is_attacker=df[SRC].isin(attackers.index))
    by_label = (df.groupby([ATTACK, "src_is_attacker"]).size().unstack(fill_value=0)
                  .rename(columns={True: "from_attacker_ip", False: "from_other_ip"}))
    by_label["total"] = by_label.sum(axis=1)

    by_hour = df.groupby(["hour_utc", ATTACK]).size().unstack(fill_value=0)

    benign = df[df[LABEL] == 0]
    top_src = (benign.groupby(SRC)
                     .agg(benign_probes=(DPORT, "size"),
                          distinct_dst_ports=(DPORT, "nunique"),
                          distinct_dst_ips=(DST, "nunique"),
                          first_utc=("hour_utc", "min"),
                          last_utc=("hour_utc", "max"))
                     .sort_values("benign_probes", ascending=False).head(20))
    top_src = top_src.join(attackers, how="left").fillna(0)

    window = (df.assign(window=df["TCP_WIN_MAX_IN"], size=df["IN_BYTES"])
                .groupby(["window", "size", ATTACK]).size().unstack(fill_value=0))
    return {"by_label": by_label, "by_hour": by_hour, "top_benign_src": top_src, "by_window_size": window}
