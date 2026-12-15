"""dns_noise flag (decided by Zahraa 2026-12-14): background DNS lookups labelled as attacks.

Evidence (steps 3.6-3.8): in every attack class except mitm, 99.7-99.99% of UDP/53 flows match
ordinary benign DNS patterns (1 packet each way, to the gateway resolver 192.168.1.1) and their
label only reflects the attack time window. mitm DNS looks like real spoofing and keeps its label.
No row is deleted or relabelled; the flag lets us exclude these rows or report them separately.
"""
from __future__ import annotations

import os
from pathlib import Path

import pyarrow as pa
import pyarrow.compute as pc
import pyarrow.parquet as pq

RULE = "label_v1 = 1 AND PROTOCOL = 17 AND L4_DST_PORT = 53 AND attack_v1 != 'mitm'"


def dns_noise_mask(b: pa.RecordBatch | pa.Table) -> pa.Array:
    m = pc.and_(pc.equal(b.column("label_v1"), 1), pc.equal(b.column("PROTOCOL"), 17))
    m = pc.and_(m, pc.equal(b.column("L4_DST_PORT"), 53))
    return pc.and_(m, pc.not_equal(b.column("attack_v1"), "mitm"))


def add_dns_noise_flag(path: Path) -> Path:
    """Rewrite `path` with a dns_noise column. The original is kept as *.before_dns_flag.parquet."""
    with pq.ParquetFile(path) as pf:   # closed before renaming (Windows locks open files)
        if "dns_noise" in pf.schema_arrow.names:
            raise SystemExit(f"{path.name} already has a dns_noise column; nothing to do.")
        n_rows = pf.metadata.num_rows
        partial = path.with_name(path.name + ".partial")
        backup = path.with_name(path.stem + ".before_dns_flag.parquet")
        writer = None
        try:
            for b in pf.iter_batches(batch_size=1_000_000):
                t = pa.Table.from_batches([b])
                t = t.append_column("dns_noise", dns_noise_mask(b))
                if writer is None:
                    writer = pq.ParquetWriter(partial, t.schema, compression="zstd")
                writer.write_table(t)
        finally:
            if writer is not None:
                writer.close()
    with pq.ParquetFile(partial) as f:
        if f.metadata.num_rows != n_rows:
            raise RuntimeError("row count changed while writing; original left untouched")
    os.replace(path, backup)
    os.replace(partial, path)
    return backup
