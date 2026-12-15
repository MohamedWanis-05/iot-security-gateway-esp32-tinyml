"""Step 1.4: validate the NF-ToN-IoT-v3 Parquet file and write a validation report.

Run from the repo root with the venv active:
    python ML\\scripts\\validate_data.py
Writes to ML/reports/02_validation/:
    column_profile.csv, consistency_checks.csv, class_time_ranges.csv,
    daily_counts.csv, duplicates.json, duplicates_per_class.csv, summary.md
"""
from __future__ import annotations

import json
import sys
import time

import pandas as pd

from edgesentinel_ml.config import load_paths
from edgesentinel_ml.data.validate import column_profile, consistency_and_time, duplicates


def md_table(df: pd.DataFrame) -> str:
    """Small markdown table without extra dependencies."""
    cols = [str(c) for c in df.columns]
    lines = ["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    for row in df.itertuples(index=False):
        lines.append("| " + " | ".join(str(v) for v in row) + " |")
    return "\n".join(lines)


def main() -> int:
    paths = load_paths()
    parquet = paths["interim_data"] / "nf_ton_iot_v3.parquet"
    out = paths["reports"] / "02_validation"
    out.mkdir(parents=True, exist_ok=True)
    if not parquet.exists():
        print(f"ERROR: {parquet} not found. Run ingest_raw.py first.")
        return 1
    pd.set_option("display.width", 200, "display.max_columns", 30, "display.max_rows", 100)
    t0 = time.time()

    print("[1/3] Column profile (one column at a time, about 2-4 minutes)...")
    prof = column_profile(parquet)
    prof.to_csv(out / "column_profile.csv", index=False)
    print(prof.drop(columns=["rows"]).to_string(index=False))

    print("\n[2/3] Consistency rules and time ranges...")
    checks, times, daily = consistency_and_time(parquet)
    checks.to_csv(out / "consistency_checks.csv", index=False)
    times.to_csv(out / "class_time_ranges.csv")
    daily.to_csv(out / "daily_counts.csv")
    print(checks.to_string(index=False))
    print()
    print(times.to_string())
    print(f"\nDays with data: {len(daily)}  (full table in daily_counts.csv)")

    print("\n[3/3] Duplicates (hashing 27.5 M rows twice, about 3-6 minutes)...")
    dup, dup_cls = duplicates(parquet)
    (out / "duplicates.json").write_text(json.dumps(dup, indent=2), encoding="utf-8")
    dup_cls.to_csv(out / "duplicates_per_class.csv")
    for k, v in dup.items():
        if k != "feature_columns_used":
            print(f"  {k:38s} {v:,}" if isinstance(v, int) else f"  {k:38s} {v}")
    print(dup_cls.to_string())

    summary = [
        "# 02 Data validation (generated)",
        f"Source: `{parquet.name}`, {int(prof['rows'].iloc[0]):,} rows, {len(prof)} columns. Runtime {time.time() - t0:.0f} s.",
        "## Columns with issues",
        md_table(prof.loc[(prof["nulls"] > 0) | prof["constant"]
                          | (prof["negatives"].fillna(0) > 0)
                          | (prof["max_is_sentinel"].fillna("") != ""),
                          ["column", "nulls", "distinct", "min", "max", "negatives", "max_is_sentinel", "constant"]]),
        "## Consistency rules", md_table(checks),
        "## Time range per class", md_table(times.reset_index()),
        "## Duplicates", "```\n" + json.dumps({k: v for k, v in dup.items() if k != "feature_columns_used"}, indent=2) + "\n```",
        md_table(dup_cls.reset_index()),
    ]
    (out / "summary.md").write_text("\n\n".join(summary) + "\n", encoding="utf-8")
    print(f"\nDone in {time.time() - t0:.0f} s. Reports in {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
