"""Step 4.1 / 7.5: train the final float MLP on feature_spec_v1 (24 inputs) and save the artifact.

Step 7.5 adds --iot: benign flows from real IoT devices (one flow_replay CSV per device) are added to the
training rows, resampled equally per device to --iot-share of all benign training rows. Write the result to
its own folder with --out-name (default mlp_v1_float = the shipped v1 behaviour, unchanged without --iot).
Validation / thresholds stay on ToN-IoT clean validation, exactly as for v1. The false-alarm result to report
for real devices is the held-out-device number from step 7.4: here every device is seen in training.

- Train: all clean train rows (dns_noise excluded), 10% held out for early stopping / LR schedule.
- 3 seeds; the seed with the best validation recall at 1% FPR is kept (test split stays untouched).
- Thresholds are set on clean validation at 1% and 0.5% FPR.
- Saves to ML/artifacts/models/mlp_v1_float/:
    model.keras      Keras model (input for INT8 conversion, step 5)
    model_io.yaml    spec version, input names/order, standardiser mean/std, thresholds, metrics
    rep_data.npy     2,000 standardised train rows (representative data for INT8 calibration)
    seeds.csv        results of all seeds

Run from the repo root with the venv active:
    python ML\\scripts\\train_final_mlp.py
    v1.1 candidate:  python ML\\scripts\\train_final_mlp.py --out-name mlp_v1.1_float --iot ML\\data\\external\\iot23
If it runs out of memory, add:  --train-rows 8000000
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
import yaml
from pathlib import Path

from edgesentinel_ml.config import ML_ROOT, load_paths
from edgesentinel_ml.data.iot_benign import read_devices, resample_equal
from edgesentinel_ml.data.load import load_split
from edgesentinel_ml.evaluation.operating_points import at_threshold, class_recall, threshold_at_fpr
from edgesentinel_ml.features.spec import Standardizer, load_spec, raw_columns, transform
from edgesentinel_ml.models.mlp import predict, train_mlp

HIDDEN = (32, 16)
FPRS = (0.01, 0.005)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--train-rows", type=int, default=None, help="default: all clean train rows")
    ap.add_argument("--seeds", type=int, default=3)
    ap.add_argument("--out-name", default="mlp_v1_float", help="folder under ML/artifacts/models")
    ap.add_argument("--iot", type=Path, nargs="*", default=[], help="folders of per-device benign flow CSVs")
    ap.add_argument("--iot-share", type=float, default=0.2, help="IoT rows as a share of benign training rows")
    args = ap.parse_args()

    paths = load_paths()
    data = paths["processed_data"] / "flows_v1.parquet"
    out = paths["models"] / args.out_name
    if args.out_name == "mlp_v1_float" and args.iot:
        print("Refusing to overwrite the shipped v1 model with IoT data: pass --out-name mlp_v1.1_float"); return 1
    out.mkdir(parents=True, exist_ok=True)
    pd.set_option("display.width", 240, "display.max_columns", 30)
    t0 = time.time()

    spec = load_spec(ML_ROOT / "configs" / "feature_spec_v1.yaml")
    raw = raw_columns(spec)

    tr = load_split(data, "train", raw, max_rows=args.train_rows, seed=42)       # clean (no dns_noise)
    Xtr, inputs = transform(tr, spec)
    ytr = tr["label_v1"].to_numpy().astype(np.float32)
    del tr
    iot_info, dev = None, {}
    if args.iot:
        dev, _ = read_devices(args.iot, raw)
        if not dev:
            print("No benign device CSVs found in", [str(p) for p in args.iot]); return 1
        n_iot = int(args.iot_share / (1 - args.iot_share) * (ytr == 0).sum())
        Xiot = resample_equal({d: transform(x, spec)[0] for d, x in dev.items()}, n_iot, seed=0)
        Xtr = np.concatenate([Xtr, Xiot]); ytr = np.concatenate([ytr, np.zeros(len(Xiot), np.float32)])
        iot_info = {"sources": [str(p) for p in args.iot], "share_of_benign": args.iot_share, "rows": int(len(Xiot)),
                    "devices": {d: int(len(x)) for d, x in dev.items()},
                    "note": "false alarms on real devices are reported from step 7.4 (held-out devices)"}
        print(f"IoT benign: {len(dev)} devices, {len(Xiot):,} resampled rows added "
              f"({args.iot_share:.0%} of benign training rows)", flush=True)
    ho = np.random.default_rng(0).random(len(ytr)) < 0.10
    sc = Standardizer().fit(Xtr[~ho])
    Xtr = sc.transform(Xtr)

    va = load_split(data, "val", raw, exclude_dns_noise=False)
    Xva = sc.transform(transform(va, spec)[0])
    yva = va["label_v1"].to_numpy()
    dns = va["dns_noise"].to_numpy()
    relab = va["relabelled"].to_numpy()
    clean = ~dns
    print(f"spec {spec['spec_version']}: {len(raw)} raw, {len(inputs)} inputs; train {(~ho).sum():,} "
          f"+ holdout {ho.sum():,}; val clean {clean.sum():,} (+{dns.sum():,} dns_noise)", flush=True)

    runs, models = [], {}
    for seed in range(args.seeds):
        t = time.time()
        model, ep, stopped = train_mlp(Xtr[~ho], ytr[~ho], Xtr[ho], ytr[ho], hidden=HIDDEN, seed=seed)
        s = predict(model, Xva)
        thr = threshold_at_fpr(yva[clean], s[clean], 0.01)
        r = at_threshold(yva[clean], s[clean], thr)
        runs.append({"seed": seed, "epochs": ep, "early_stopped": stopped, "recall@1%": r["recall"],
                     "precision@1%": r["precision"], "fpr": r["fpr"], "seconds": round(time.time() - t)})
        models[seed] = (model, s)
        print(f"  seed {seed}: ep {ep}{'' if stopped else ' (CAP)'}  recall@1% {r['recall']:.4f}  "
              f"({time.time() - t:.0f}s)", flush=True)
    runs = pd.DataFrame(runs)
    runs.to_csv(out / "seeds.csv", index=False)
    best = int(runs.sort_values("recall@1%", ascending=False).iloc[0]["seed"])
    model, s = models[best]
    print(f"\nKept seed {best}. Params: {model.count_params():,}")

    metrics, thresholds = {}, {}
    for fpr in FPRS:
        thr = threshold_at_fpr(yva[clean], s[clean], fpr)
        thresholds[f"fpr_{fpr:g}"] = float(thr)
        metrics[f"fpr_{fpr:g}"] = {
            "clean": at_threshold(yva[clean], s[clean], thr),
            "with_dns": at_threshold(yva, s, thr),
            "excl_relabelled": at_threshold(yva[clean & ~relab], s[clean & ~relab], thr),
            "dns_noise_scored_attack": round(float((s[dns] > thr).mean()), 5) if dns.any() else None,
        }
    summary = pd.DataFrame({f"{k}/{sub}": v for k, d in metrics.items() for sub, v in d.items()
                            if isinstance(v, dict)}).T
    print("\nValidation at thresholds chosen on clean val:")
    print(summary.to_string())
    per_class = pd.DataFrame({f"fpr_{f:g}": class_recall(va.loc[clean, "attack_v1"], s[clean],
                                                         thresholds[f"fpr_{f:g}"]) for f in FPRS})
    print("\nShare flagged as Attack per class (clean val):")
    print(per_class.to_string())
    per_class.to_csv(out / "val_per_class.csv")

    if dev:
        thr1 = thresholds["fpr_0.01"]
        seen = {d: round(100 * float((predict(model, sc.transform(transform(x, spec)[0])) > thr1).mean()), 2)
                for d, x in dev.items()}
        print("\nIoT devices flagged % (SEEN in training, sanity check only; the real result is step 7.4):", seen)
    model.save(out / "model.keras")
    rep_idx = np.random.default_rng(1).choice(np.flatnonzero(~ho), size=2000, replace=False)
    np.save(out / "rep_data.npy", Xtr[rep_idx])
    io = {
        "spec_version": spec["spec_version"], "spec_file": "configs/feature_spec_v1.yaml",
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "architecture": {"hidden": list(HIDDEN), "activation": "relu", "output": "sigmoid",
                         "params": int(model.count_params()), "seed": best,
                         "epochs": int(runs.loc[runs["seed"] == best, "epochs"].iloc[0])},
        "training": {"rows": int((~ho).sum()), "holdout_rows": int(ho.sum()), "labels": "label_v1",
                     "excluded": "dns_noise", "class_weight": "balanced", "iot_benign": iot_info},
        "inputs": [{"index": i, "name": n, "mean": float(m), "std": float(d)}
                   for i, (n, m, d) in enumerate(zip(inputs, sc.mean, sc.std))],
        "standardise": "x_std = (x_transformed - mean) / std; binary inputs have mean 0, std 1",
        "output": "attack score in [0, 1]; Attack if score > threshold",
        "thresholds": thresholds, "default_threshold": "fpr_0.01",
        "val_metrics": metrics,
    }
    (out / "model_io.yaml").write_text(yaml.safe_dump(io, sort_keys=False), encoding="utf-8")
    print(f"\nSaved model.keras, model_io.yaml, rep_data.npy, seeds.csv, val_per_class.csv to {out}")
    print(f"Done in {time.time() - t0:.0f} s.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
