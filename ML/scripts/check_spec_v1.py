"""Step 3.11: check feature_spec_v1.yaml against what we trained on.

Confirms that v1 produces exactly the 24 inputs of the "core" variant built from v0
(same names, same order, identical values on 200k real train rows).

Run from the repo root with the venv active:
    python ML\\scripts\\check_spec_v1.py
"""
from __future__ import annotations

import sys

import numpy as np

from edgesentinel_ml.config import ML_ROOT, load_paths
from edgesentinel_ml.data.load import load_split
from edgesentinel_ml.features.groups import CORE, keep_groups
from edgesentinel_ml.features.spec import load_spec, raw_columns, transform


def main() -> int:
    v0 = keep_groups(load_spec(ML_ROOT / "configs" / "feature_spec_v0.yaml"), CORE)
    v1 = load_spec(ML_ROOT / "configs" / "feature_spec_v1.yaml")
    print(f"spec_version {v1['spec_version']}; raw features {len(v1['features'])}")
    ok = raw_columns(v1) == raw_columns(v0)
    print(f"raw columns and order match core-from-v0: {ok}")
    df = load_split(load_paths()["processed_data"] / "flows_v1.parquet", "train", raw_columns(v1), max_rows=200_000)
    X1, n1 = transform(df, v1)
    X0, n0 = transform(df, v0)
    same = n1 == n0 and np.array_equal(X1, X0)
    print(f"model inputs: {len(n1)}; names and values identical to core-from-v0: {same}")
    for i, n in enumerate(n1):
        print(f"  {i:2d} {n}")
    print("PASS" if ok and same and len(n1) == 24 else "FAIL")
    return 0 if ok and same else 1


if __name__ == "__main__":
    sys.exit(main())
