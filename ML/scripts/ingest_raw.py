"""Step 1.3: verify the raw download, then convert the CSV to Parquet.

Run from the repo root with the venv active:
    python ML\\scripts\\ingest_raw.py
Options:
    --skip-checksum            skip the SHA-1 check (it reads the full 5 GB once)
    --float-columns A B        force these columns to float64 if type inference fails
    --overwrite                rebuild the Parquet file even if it exists
Writes:
    ML/data/interim/nf_ton_iot_v3.parquet
    ML/reports/01_ingest_summary.json
"""
from __future__ import annotations

import argparse
import json
import sys

from edgesentinel_ml.config import load_paths
from edgesentinel_ml.data.ingest import csv_to_parquet, read_header, verify_bagit_manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--csv-name", default="NF-ToN-IoT-v3.csv")
    parser.add_argument("--parquet-name", default="nf_ton_iot_v3.parquet")
    parser.add_argument("--skip-checksum", action="store_true")
    parser.add_argument("--float-columns", nargs="*", default=[])
    parser.add_argument("--overwrite", action="store_true")
    args = parser.parse_args()

    paths = load_paths()
    csv_path = paths["raw_data"] / args.csv_name
    parquet_path = paths["interim_data"] / args.parquet_name
    summary_path = paths["reports"] / "01_ingest_summary.json"

    if not csv_path.exists():
        print(f"ERROR: {csv_path} not found. Check raw_data in ML/configs/paths.yaml.")
        return 1

    summary: dict = {}

    # 1. Integrity: compare SHA-1 hashes with the dataset's own BagIt manifest.
    if args.skip_checksum:
        print("[1/3] Checksum skipped.")
    else:
        print("[1/3] Verifying SHA-1 checksums (reads the whole CSV, about 1-3 minutes)...")
        checks = verify_bagit_manifest(paths["raw_data"])
        summary["checksums"] = checks
        for c in checks:
            print(f"  {c['status']:8s} {c['file']}")
        if any(c["status"] != "OK" for c in checks):
            print("ERROR: checksum problem. Do not continue; re-download the affected file.")
            summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
            return 1

    # 2. Header: the exact column names we will build the feature spec on.
    header = read_header(csv_path)
    summary["header"] = header
    print(f"[2/3] Header: {len(header)} columns")
    for i, name in enumerate(header):
        print(f"  {i:2d} {name}")

    # 3. Conversion.
    if parquet_path.exists() and not args.overwrite:
        print(f"[3/3] {parquet_path.name} already exists; use --overwrite to rebuild.")
    else:
        print(f"[3/3] Converting to Parquet -> {parquet_path}")
        result = csv_to_parquet(csv_path, parquet_path, float_columns=tuple(args.float_columns))
        summary["conversion"] = result
        print(f"  rows: {result['rows']:,} in {result['seconds']} s")
        print(f"  size: {result['csv_size_mb']:,} MB CSV -> {result['parquet_size_mb']:,} MB Parquet")
        print(f"  Label counts:  {result['label_counts']}")
        print(f"  Attack counts: {result['attack_counts']}")
        print("  Column types:")
        for name, dtype in result["schema"].items():
            print(f"    {name:32s} {dtype}")

    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"Summary written to {summary_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
