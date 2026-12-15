"""Raw dataset ingestion: checksum verification and streaming CSV -> Parquet conversion.

The CSV (about 5 GB, 27.5 M rows) is never loaded whole: pyarrow reads it in blocks
and each block is appended to the Parquet file, so peak RAM stays around 1 GB.
"""
from __future__ import annotations

import hashlib
import re
import time
from collections import Counter
from pathlib import Path

import pyarrow as pa
import pyarrow.compute as pc
import pyarrow.csv as pacsv
import pyarrow.parquet as pq

# Columns that must stay text. Everything else is inferred by pyarrow (int64 / float64).
STRING_COLUMNS = ("IPV4_SRC_ADDR", "IPV4_DST_ADDR", "Attack")


def sha1_of(path: Path, chunk_size: int = 8 * 1024 * 1024) -> str:
    """SHA-1 of a file, read in 8 MB chunks."""
    h = hashlib.sha1()
    with open(path, "rb") as f:
        while chunk := f.read(chunk_size):
            h.update(chunk)
    return h.hexdigest()


def verify_bagit_manifest(raw_dir: Path, manifest_name: str = "manifest-sha1.txt") -> list[dict]:
    """Check every file listed in a BagIt SHA-1 manifest.

    BagIt lists files as 'data/<name>'. Files are matched by name only, so a copy
    where the files sit directly in raw_dir still verifies.
    """
    results: list[dict] = []
    manifest = raw_dir / manifest_name
    for line in manifest.read_text(encoding="utf-8-sig").splitlines():
        if not line.strip():
            continue
        expected, rel_path = line.split(maxsplit=1)
        expected = expected.lower()
        target = raw_dir / Path(rel_path.strip()).name
        if not target.exists():
            results.append({"file": rel_path, "status": "MISSING", "expected": expected})
            continue
        actual = sha1_of(target)
        results.append({
            "file": target.name,
            "status": "OK" if actual == expected else "MISMATCH",
            "expected": expected,
            "actual": actual,
        })
    return results


def read_header(csv_path: Path) -> list[str]:
    """Column names from the first line of the CSV."""
    with open(csv_path, encoding="utf-8-sig") as f:
        return [name.strip() for name in f.readline().strip().split(",")]


def csv_to_parquet(
    csv_path: Path,
    parquet_path: Path,
    *,
    float_columns: tuple[str, ...] = (),
    label_col: str = "Label",
    attack_col: str = "Attack",
    block_size_mb: int = 64,
    compression: str = "zstd",
    progress_every: int = 10,
) -> dict:
    """Stream a large CSV into one Parquet file and count labels on the way.

    Types are inferred from the first block. If a later block holds a value that
    does not fit (for example a decimal in a column inferred as integer), the
    conversion stops with a message naming the column; rerun with that column in
    float_columns.
    """
    names = read_header(csv_path)
    column_types: dict[str, pa.DataType] = {c: pa.string() for c in STRING_COLUMNS if c in names}
    column_types.update({c: pa.float64() for c in float_columns})

    reader = pacsv.open_csv(
        csv_path,
        read_options=pacsv.ReadOptions(block_size=block_size_mb * 1024 * 1024),
        convert_options=pacsv.ConvertOptions(column_types=column_types, strings_can_be_null=False),
    )

    parquet_path.parent.mkdir(parents=True, exist_ok=True)
    partial = parquet_path.with_name(parquet_path.name + ".partial")
    rows, batches = 0, 0
    label_counts: Counter = Counter()
    attack_counts: Counter = Counter()
    start = time.time()

    try:
        with pq.ParquetWriter(partial, reader.schema, compression=compression) as writer:
            for batch in reader:
                writer.write_batch(batch)
                rows += batch.num_rows
                batches += 1
                for col, counter in ((label_col, label_counts), (attack_col, attack_counts)):
                    if col in names:
                        for item in pc.value_counts(batch.column(col)).to_pylist():
                            counter[item["values"]] += item["counts"]
                if batches % progress_every == 0:
                    print(f"  {rows:>12,} rows  {time.time() - start:6.0f} s", flush=True)
    except pa.ArrowInvalid as exc:
        partial.unlink(missing_ok=True)
        match = re.search(r"column #(\d+)", str(exc))
        column = names[int(match.group(1))] if match else "the column named above"
        raise RuntimeError(
            f"Type conversion failed after {rows:,} rows in column {column}: {exc}\n"
            f"Rerun with: --float-columns {column}"
        ) from exc

    partial.replace(parquet_path)
    return {
        "csv": str(csv_path),
        "parquet": str(parquet_path),
        "rows": rows,
        "columns": len(names),
        "schema": {field.name: str(field.type) for field in reader.schema},
        "label_counts": {str(k): v for k, v in sorted(label_counts.items(), key=lambda kv: str(kv[0]))},
        "attack_counts": dict(attack_counts.most_common()),
        "seconds": round(time.time() - start, 1),
        "csv_size_mb": round(csv_path.stat().st_size / 2**20, 1),
        "parquet_size_mb": round(parquet_path.stat().st_size / 2**20, 1),
    }
