"""Step 3.3/3.4: check feature sets with the MLP, at matched FPR.

Each variant is trained with 2 seeds (to see noise). Thresholds are set on the validation
benign rows so that every model runs at the SAME false-positive rate (0.5% and 1%); recall is
then compared on all / novel / non-relabelled rows, and per attack class at FPR 1%.

Run from the repo root with the venv active:
    python ML\\scripts\\ablate_mlp.py --train-rows 3000000 --seeds 3 --hidden 32 16 \\
        --variants full core core+protocol+pkt_min_max core+protocol+pkt_min_max+iat --tag converged
Writes ML/reports/07_mlp_ablation/<tag>/{summary.csv, per_class_at_fpr1.csv}.
"""
from __future__ import annotations

import argparse
import os
import sys
import time
from datetime import datetime, timezone

os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")

import numpy as np
import pandas as pd

from edgesentinel_ml.config import load_paths
from edgesentinel_ml.data.load import load_split, row_hashes, train_vector_hashes
from edgesentinel_ml.evaluation.operating_points import at_threshold, class_recall, threshold_at_fpr
from edgesentinel_ml.features.groups import mlp_variants
from edgesentinel_ml.features.spec import Standardizer, load_spec, raw_columns, transform
from edgesentinel_ml.models.mlp import predict, train_mlp

FPRS = (0.005, 0.01)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--train-rows", type=int, default=1_000_000)
    ap.add_argument("--seeds", type=int, default=2)
    ap.add_argument("--hidden", type=int, nargs="+", default=[32, 16])
    ap.add_argument("--epochs", type=int, default=100)
    ap.add_argument("--variants", nargs="*", default=None, help="subset of variant names (default: all)")
    ap.add_argument("--tag", default="run")
    args = ap.parse_args()
    paths = load_paths()
    data = paths["processed_data"] / "flows_v1.parquet"
    out = paths["reports"] / "07_mlp_ablation" / args.tag
    out.mkdir(parents=True, exist_ok=True)
    pd.set_option("display.width", 240, "display.max_columns", 40)
    t0 = time.time()

    spec = load_spec()
    raw = raw_columns(spec)
    tr = load_split(data, "train", raw, max_rows=args.train_rows, seed=42)
    va = load_split(data, "val", raw)
    ytr_all, yva = tr["label_v1"].to_numpy(), va["label_v1"].to_numpy()
    # 10% of the TRAIN sample is held out for early stopping; validation stays for evaluation only.
    ho = np.random.default_rng(0).random(len(tr)) < 0.10
    seen = np.isin(row_hashes(va, raw), train_vector_hashes(data, raw))
    subsets = {"all": np.ones(len(va), bool), "novel": ~seen, "excl_relab": ~va["relabelled"].to_numpy()}
    print(f"train {(~ho).sum():,} + holdout {ho.sum():,}   val {len(yva):,}   novel {(~seen).sum():,}", flush=True)

    rows, per_class = [], {}
    all_variants = mlp_variants(spec)
    chosen = args.variants or list(all_variants)
    unknown = [v for v in chosen if v not in all_variants]
    if unknown:
        print(f"Unknown variants {unknown}. Available: {list(all_variants)}")
        return 1
    print(f"hidden {args.hidden}  epochs cap {args.epochs}  seeds {args.seeds}  variants {chosen}", flush=True)
    for name in chosen:
        sp = all_variants[name]
        Xtr, inputs = transform(tr, sp)
        Xva, _ = transform(va, sp)
        sc = Standardizer().fit(Xtr[~ho])
        Xtr, Xva = sc.transform(Xtr), sc.transform(Xva)
        for seed in range(args.seeds):
            t = time.time()
            model, epochs, stopped = train_mlp(Xtr[~ho], ytr_all[~ho], Xtr[ho], ytr_all[ho], seed=seed,
                                               hidden=tuple(args.hidden), epochs=args.epochs)
            score = predict(model, Xva)
            r = {"variant": name, "seed": seed, "raw_features": len(sp["features"]), "inputs": len(inputs),
                 "params": model.count_params(), "epochs": epochs, "early_stopped": stopped,
                 "hidden": "-".join(map(str, args.hidden))}
            for fpr in FPRS:
                thr = threshold_at_fpr(yva, score, fpr)
                for sub, m in subsets.items():
                    rep = at_threshold(yva[m], score[m], thr)
                    r[f"{sub}_recall@fpr{fpr:.1%}"] = rep["recall"]
                    if sub != "all":
                        r[f"{sub}_fpr@fpr{fpr:.1%}"] = rep["fpr"]
                if fpr == 0.01:
                    per_class[f"{name}|s{seed}"] = class_recall(va["attack_v1"], score, thr)
            rows.append(r)
            print(f"  {name:26s} seed {seed}  inputs {len(inputs):2d}  params {r['params']:5d}  ep {epochs:2d}  "
                  f"recall@0.5% {r['all_recall@fpr0.5%']:.4f}  recall@1% {r['all_recall@fpr1.0%']:.4f}  "
                  f"novel@1% {r['novel_recall@fpr1.0%']:.4f}  ({time.time() - t:.0f}s)", flush=True)
        del Xtr, Xva

    res = pd.DataFrame(rows)
    res.to_csv(out / "summary.csv", index=False)
    pcr = pd.DataFrame(per_class)
    pcr.to_csv(out / "per_class_at_fpr1.csv")
    log = paths["experiments"] / "log.csv"
    res.assign(timestamp=datetime.now(timezone.utc).isoformat(timespec="seconds"), step="3.3_mlp_ablation",
               spec=spec["spec_version"]).to_csv(log, mode="a", header=not log.exists(), index=False)

    mean = res.drop(columns=["seed", "hidden"]).groupby("variant", sort=False).mean(numeric_only=True).round(4)
    spread = res.groupby("variant", sort=False)["all_recall@fpr1.0%"].agg(lambda s: s.max() - s.min()).round(4)
    mean["seed_spread_recall@1%"] = spread
    print("\n=== Mean over seeds (recall at matched FPR; novel/excl_relab FPR shown for the 1% point) ===")
    print(mean[["inputs", "params", "epochs", "all_recall@fpr0.5%", "all_recall@fpr1.0%", "seed_spread_recall@1%",
                "novel_recall@fpr1.0%",
                "novel_fpr@fpr1.0%", "excl_relab_recall@fpr1.0%", "excl_relab_fpr@fpr1.0%"]].to_string())
    grouped = pcr.T.groupby(lambda k: k.split("|")[0], sort=False)
    pc_mean = grouped.mean().T.round(4)
    pc_spread = (grouped.max() - grouped.min()).T.round(3)
    print("\n=== Share flagged as Attack per class at FPR 1% (mean over seeds) ===")
    print(pc_mean.to_string())
    print("\n=== Same, max-min across seeds (noise level per class) ===")
    print(pc_spread.to_string())
    print(f"\nDone in {time.time() - t0:.0f} s.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
