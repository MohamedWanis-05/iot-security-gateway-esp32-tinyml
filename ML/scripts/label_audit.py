"""Step 2.2: audit scan-like flows that are labelled Benign.

Run from the repo root with the venv active:
    python ML\\scripts\\label_audit.py
Writes to ML/reports/03_spec_analysis/label_audit/
"""
from __future__ import annotations

import json
import sys
import time

import pandas as pd

from edgesentinel_ml.config import load_paths
from edgesentinel_ml.data.label_audit import (attacker_ips, benign_rows_from_attacker_ips,
                                              probe_summary, probes)


def main() -> int:
    paths = load_paths()
    parquet = paths["interim_data"] / "nf_ton_iot_v3.parquet"
    out = paths["reports"] / "03_spec_analysis" / "label_audit"
    out.mkdir(parents=True, exist_ok=True)
    pd.set_option("display.width", 250, "display.max_columns", 40, "display.max_rows", 200)
    t0 = time.time()

    print("[1/3] Attacker source IPs...", flush=True)
    attackers = attacker_ips(parquet)
    attackers.to_csv(out / "attacker_ips.csv")
    print(f"  {len(attackers)} source IPs appear in attack rows")
    print(attackers.sort_values(attackers.columns.tolist(), ascending=False).head(15).to_string())

    print("\n[2/3] Benign rows sent from attacker IPs...", flush=True)
    overlap = benign_rows_from_attacker_ips(parquet, attackers)
    (out / "benign_from_attacker_ips.json").write_text(json.dumps(overlap, indent=2), encoding="utf-8")
    print(" ", overlap)

    print("\n[3/3] Scan-like probe flows...", flush=True)
    df = probes(parquet)
    tables = probe_summary(df, attackers)
    for name, table in tables.items():
        table.to_csv(out / f"probes_{name}.csv")
    print(f"  {len(df):,} probe flows found\n")
    print("Probes by label and source:\n" + tables["by_label"].to_string())
    print("\nTop 20 sources of Benign-labelled probes:\n" + tables["top_benign_src"].to_string())
    print("\nProbes by TCP window and packet size:\n" + tables["by_window_size"].to_string())
    print("\n(hourly table saved to probes_by_hour.csv)")
    print(f"\nDone in {time.time() - t0:.0f} s. Reports in {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
