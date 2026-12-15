"""Step 3.2: feature-group ablation with gradient-boosted trees (HGB).

For each variant (full spec, spec minus one group, and a light set), train HGB on the same
train sample and evaluate on the full validation split. A group whose removal barely changes
the results is a candidate to drop from the spec before the freeze.

Run from the repo root with the venv active:
    python ML\\scripts\\ablate_feature_groups.py               (1 M train rows, about 5-10 min)
Writes ML/reports/06_feature_ablation/ablation.csv and appends to ML/experiments/log.csv.
"""
from __future__ import annotations

import argparse
import sys
import time
from datetime import datetime, timezone

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier

from edgesentinel_ml.config import load_paths
from edgesentinel_ml.data.load import load_split, row_hashes, train_vector_hashes
from edgesentinel_ml.evaluation.metrics import binary_report
from edgesentinel_ml.features.groups import variants
from edgesentinel_ml.features.spec import Standardizer, load_spec, raw_columns, transform

SEED = 42


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--train-rows", type=int, default=1_000_000)
    args = ap.parse_args()
    paths = load_paths()
    data = paths["processed_data"] / "flows_v1.parquet"
    out = paths["reports"] / "06_feature_ablation"
    out.mkdir(parents=True, exist_ok=True)
    pd.set_option("display.width", 220, "display.max_columns", 30)
    t0 = time.time()

    spec = load_spec()
    raw = raw_columns(spec)
    print(f"Spec {spec['spec_version']}: {len(raw)} raw features")
    tr = load_split(data, "train", raw, max_rows=args.train_rows, seed=SEED)
    va = load_split(data, "val", raw)
    ytr, yva = tr["label_v1"].to_numpy(), va["label_v1"].to_numpy()
    seen = np.isin(row_hashes(va, raw), train_vector_hashes(data, raw))
    not_relab = ~va["relabelled"].to_numpy()
    subsets = {"all": np.ones_like(seen), "novel": ~seen, "excl_relabelled": not_relab}
    print(f"train {len(ytr):,}  val {len(yva):,}  novel {(~seen).sum():,}  relabelled in val {(~not_relab).sum():,}")

    rows = []
    for name, sp in variants(spec).items():
        t = time.time()
        Xtr, inputs = transform(tr, sp)
        Xva, _ = transform(va, sp)
        sc = Standardizer().fit(Xtr)
        model = HistGradientBoostingClassifier(max_iter=200, early_stopping=True, class_weight="balanced",
                                               random_state=SEED)
        model.fit(sc.transform(Xtr), ytr)
        score = model.predict_proba(sc.transform(Xva))[:, 1]
        r = {"variant": name, "raw_features": len(sp["features"]), "inputs": len(inputs)}
        for sub, m in subsets.items():
            rep = binary_report(yva[m], score[m])
            r.update({f"{sub}_f1": rep["f1"], f"{sub}_fpr": rep["fpr"],
                      f"{sub}_recall@1%fpr": rep.get("recall_at_fpr_1pct")})
        rows.append(r)
        print(f"  {name:28s} inputs {len(inputs):2d}  F1 {r['all_f1']:.4f}  FPR {r['all_fpr']:.4f}  "
              f"novel F1 {r['novel_f1']:.4f}  novel R@1% {r['novel_recall@1%fpr']:.4f}  "
              f"({time.time() - t:.0f}s)", flush=True)
        del Xtr, Xva

    res = pd.DataFrame(rows)
    base = res.iloc[0]
    for col in ("all_f1", "novel_f1", "novel_recall@1%fpr", "excl_relabelled_f1"):
        res[f"delta_{col}"] = (res[col] - base[col]).round(4)
    res.to_csv(out / "ablation.csv", index=False)
    log = paths["experiments"] / "log.csv"
    res.assign(timestamp=datetime.now(timezone.utc).isoformat(timespec="seconds"), step="3.2_ablation",
               spec=spec["spec_version"], train_rows=len(ytr)).to_csv(log, mode="a", header=not log.exists(), index=False)

    print("\n=== Change vs full spec (negative = worse without that group) ===")
    print(res[["variant", "inputs", "all_f1", "delta_all_f1", "novel_f1", "delta_novel_f1",
               "delta_novel_recall@1%fpr", "excl_relabelled_f1", "delta_excl_relabelled_f1"]].to_string(index=False))
    print(f"\nDone in {time.time() - t0:.0f} s.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
