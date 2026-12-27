"""Step 7.4, v2 from step 7.6 (experiment, shipped model untouched): does benign traffic from REAL IoT devices fix the false alarms?

The shipped model flags normal IoT TCP sessions (IoT-23: Philips Hue 49 %, Amazon Echo 11-13 %), and step 7.2
showed the window is not the root cause: ToN-IoT's benign class simply has no traffic like real IoT devices
(window 4015 / 5744 / 1403: 0 training rows). This experiment adds benign flows from real devices to the
training data and tests on devices the model has NEVER seen.

Design
  - Device flow files: one CSV per device, made by the firmware flow code (tools/flow_replay), so the
    features are exactly what the ESP32 computes. All flows in these files are treated as benign.
  - Devices are split into K groups; each fold trains on ToN-IoT clean train sample + the IoT devices of the
    other groups, and is tested on the held-out group. Every device is scored once by a model that never saw it.
  - Leak-safe folds (v2): devices that could leak into each other always share a fold:
      * the same product or vendor (e.g. Amazon Echo in IoT-23 and in UNSW; Netatmo x2; Withings x2; TP-Link x2;
        Belkin x2; Samsung SmartCam + SmartThings), from vendor_of() below;
      * devices whose files contain the SAME flow (traffic between two monitored devices), found from the
        5-tuple + start time, so a held-out flow can never also sit in training.
    Groups are spread over folds so each fold holds about the same number of devices. --no-groups = old v1 folds.
  - IoT benign rows are resampled to --iot-share of the benign training rows, equally per device, so one
    chatty device cannot dominate.
  - Same threshold rule as the shipped model: 1 % FPR on ToN-IoT clean validation benign rows.
  - Baseline = the same training without IoT rows (same sample, same seed).
Reports: false alarms per held-out device (baseline vs held-out model), ToN-IoT recall per attack class,
the step 5.3 nmap / hping3 cases, and the share flagged in mixed captures (e.g. IoT-23 Mirai 34-1).

Run from the repo root with the venv active:
    python ML\\scripts\\iot_benign_experiment.py --iot ML\\data\\external\\iot23 ML\\data\\external\\unsw_iot
    options: --folds 3 --seeds 1 --iot-share 0.2 --train-rows 3000000 --mixed Malware --no-groups
Writes ML/reports/20_iot_benign/.
"""
from __future__ import annotations

import argparse
import os
import sys
import time
from collections import Counter
from pathlib import Path

os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")

import numpy as np
import pandas as pd

from edgesentinel_ml.config import ML_ROOT, load_paths
from edgesentinel_ml.data.load import load_split
from edgesentinel_ml.evaluation.operating_points import at_threshold, class_recall, threshold_at_fpr
from edgesentinel_ml.features.spec import Standardizer, load_spec, raw_columns, transform
from edgesentinel_ml.models.mlp import predict, train_mlp

PORTS = [22, 80, 8080, 50000]
SYN, RST, ACK = 0x02, 0x04, 0x10
PORTS = [22, 80, 8080, 50000]


def probe_flow(resp: str, win: int, size: int, port: int) -> dict:
    """Same synthetic flows as step 5.3 (probe_sweep.py)."""
    f = dict(IN_BYTES=size, IN_PKTS=1, OUT_BYTES=0, OUT_PKTS=0, FLOW_DURATION_MILLISECONDS=0,
             DURATION_IN=0, DURATION_OUT=0, L4_DST_PORT=port, CLIENT_TCP_FLAGS=SYN, SERVER_TCP_FLAGS=0,
             TCP_WIN_MAX_IN=win, TCP_WIN_MAX_OUT=0)
    if resp == "rst":
        f.update(OUT_BYTES=40, OUT_PKTS=1, SERVER_TCP_FLAGS=RST | ACK, FLOW_DURATION_MILLISECONDS=1)
    elif resp == "synack_rst":
        f.update(IN_BYTES=size + 40, IN_PKTS=2, CLIENT_TCP_FLAGS=SYN | RST, OUT_BYTES=44, OUT_PKTS=1,
                 SERVER_TCP_FLAGS=SYN | ACK, TCP_WIN_MAX_OUT=65160, FLOW_DURATION_MILLISECONDS=1, DURATION_IN=1)
    elif resp == "synack_retrans":
        f.update(OUT_BYTES=6 * 44, OUT_PKTS=6, SERVER_TCP_FLAGS=SYN | ACK, TCP_WIN_MAX_OUT=65160,
                 FLOW_DURATION_MILLISECONDS=31000, DURATION_OUT=31000)
    elif resp == "syn_retry":
        f.update(IN_BYTES=3 * size, IN_PKTS=3, FLOW_DURATION_MILLISECONDS=3000, DURATION_IN=3000)
    return f


CASES = {   # name: (response, window, SYN bytes, should the model flag it?)
    "nmap -sS, closed port (RST)": ("rst", 1024, 44, True),
    "nmap -sS, filtered (no reply)": ("none", 1024, 44, True),
    "nmap -sS, open port (SYN-ACK, RST)": ("synack_rst", 1024, 44, True),
    "hping3 -S, closed port (RST)": ("rst", 64, 40, True),
    "hping3 -S, open port": ("synack_rst", 64, 40, True),
    "hping3 --rand-source, open port": ("synack_retrans", 64, 40, True),
    "Linux client refused (RST)": ("rst", 64240, 60, False),
    "Linux client, server down (3 SYN)": ("syn_retry", 64240, 60, False),
    "ESP32 device, server down (3 SYN)": ("syn_retry", 5744, 44, False),
}




KEY = ["IPV4_SRC_ADDR", "IPV4_DST_ADDR", "L4_SRC_PORT", "L4_DST_PORT", "PROTOCOL", "FLOW_START_MILLISECONDS"]
# IoT-23 file names -> device; everything else is named after the device already.
ALIAS = {"CTU-Honeypot-Capture-4-1": "Philips_Hue", "CTU-Honeypot-Capture-5-1": "Amazon_Echo",
         "CTU-Honeypot-Capture-7-2": "Somfy_door_lock"}
SAME_VENDOR = {"smart": "samsung"}          # Smart_Things hub is Samsung, like Samsung_SmartCam


def vendor_of(name: str) -> str:
    tok = ALIAS.get(name, name).replace("-", "_").split("_")[0].lower()
    return SAME_VENDOR.get(tok, tok)


def leak_groups(names: list[str], keys: dict[str, set]) -> dict[str, str]:
    """Union of: same vendor, and any flow present in two device files."""
    parent = {n: n for n in names}
    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]; x = parent[x]
        return x
    by_vendor = {}
    for n in names:
        v = vendor_of(n)
        if v in by_vendor: parent[find(n)] = find(by_vendor[v])
        else: by_vendor[v] = n
    owner = {}
    for n in names:
        for kk in keys.get(n, ()):
            if kk in owner: parent[find(n)] = find(owner[kk])
            else: owner[kk] = n
    root_members = {}
    for n in names:
        root_members.setdefault(find(n), []).append(n)
    return {n: "+".join(sorted(root_members[find(n)])) for n in names}


def read_devices(paths: list[Path], mixed: list[str], raw: list[str]):
    """One CSV per device (flow_replay output; a leading FLOW_CSV tag column is dropped)."""
    dev, mix, keys = {}, {}, {}
    for p in paths:
        for f in sorted(p.glob("*.csv")) if p.is_dir() else [p]:
            df = pd.read_csv(f, skipinitialspace=True, low_memory=False)
            df.columns = [c.strip() for c in df.columns]
            if df.columns[0].upper() == "FLOW_CSV":
                df = df.iloc[:, 1:]
            if any(c not in df.columns for c in raw):
                print(f"skipped {f.name}: missing spec v1 columns"); continue
            is_mixed = any(m.lower() in f.stem.lower() for m in mixed)
            if not is_mixed and all(c in df.columns for c in KEY):
                keys[f.stem] = set(map(tuple, df[KEY].astype(str).to_numpy()))
            df = df[raw].apply(pd.to_numeric, errors="coerce").dropna().astype("int64")
            (mix if is_mixed else dev)[f.stem] = df
    return dev, mix, keys


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--iot", type=Path, nargs="+", required=True, help="folders (or files) of per-device CSVs")
    ap.add_argument("--mixed", nargs="*", default=["Malware"], help="name parts of captures that are NOT benign")
    ap.add_argument("--folds", type=int, default=3)
    ap.add_argument("--seeds", type=int, default=1)
    ap.add_argument("--iot-share", type=float, default=0.2, help="IoT rows as a share of benign training rows")
    ap.add_argument("--train-rows", type=int, default=3_000_000)
    ap.add_argument("--no-groups", action="store_true", help="v1 folds: devices assigned one by one (leaks possible)")
    a = ap.parse_args()
    paths = load_paths()
    data = paths["processed_data"] / "flows_v1.parquet"
    out = paths["reports"] / "20_iot_benign"
    out.mkdir(parents=True, exist_ok=True)
    pd.set_option("display.width", 240, "display.max_columns", 40)
    t0 = time.time()

    spec = load_spec(ML_ROOT / "configs" / "feature_spec_v1.yaml")
    raw = raw_columns(spec)
    dev, mix, keys = read_devices(a.iot, a.mixed, raw)
    names = list(dev)
    group_of = {n: n for n in names} if a.no_groups else leak_groups(names, keys)
    groups = sorted(set(group_of.values()))
    k = min(a.folds, len(groups))
    if k < 2:
        print("Need at least 2 independent device groups."); return 1
    rng = np.random.default_rng(0)
    size = {g: sum(group_of[n] == g for n in names) for g in groups}
    order = [groups[i] for i in rng.permutation(len(groups))]
    order.sort(key=lambda g: -size[g])                       # stable: big groups first, random among equals
    load, fold_of_group = [0] * k, {}
    for g in order:
        f = min(range(k), key=lambda i: (load[i], i)); fold_of_group[g] = f; load[f] += size[g]
    fold_of = {n: fold_of_group[group_of[n]] for n in names}
    seen = Counter(kk for n in names for kk in keys.get(n, ()))
    shared = {n: sum(seen[kk] > 1 for kk in keys.get(n, ())) for n in names} if keys else {}
    print(f"{len(names)} benign devices in {len(groups)} leak groups, {k} folds "
          f"({'v1, no grouping' if a.no_groups else 'grouped by vendor + shared flows'}); mixed captures: {list(mix) or '-'}")
    tab = pd.DataFrame({"flows": {d: len(x) for d, x in dev.items()}, "fold": fold_of,
                        "group": {n: (group_of[n] if group_of[n] != n else "-") for n in names}})
    if shared:
        tab.insert(1, "flows_also_in_other_file", pd.Series(shared))
    print(tab.sort_values(["fold", "group"]).to_string())
    tab.to_csv(out / "folds.csv")

    tr = load_split(data, "train", raw, max_rows=a.train_rows, seed=42)
    va = load_split(data, "val", raw)
    Xton = transform(tr[raw], spec)[0]
    yton = tr["label_v1"].to_numpy()
    Xva_raw, yva = transform(va[raw], spec)[0], va["label_v1"].to_numpy()
    n_target = int(a.iot_share / (1 - a.iot_share) * (yton == 0).sum())
    Xdev = {d: transform(x, spec)[0] for d, x in dev.items()}
    Xmix = {d: transform(x, spec)[0] for d, x in mix.items()}
    probes = pd.DataFrame([{"case": c, "should_flag": s, "port": p, **probe_flow(r, w, b, p)}
                           for c, (r, w, b, s) in CASES.items() for p in PORTS])
    Xpr = transform(probes[raw].astype("int64"), spec)[0]

    dev_rows, sums, per_class, probe_rows = [], [], {}, []

    def run(tag: str, fold: int | None, seed: int):
        train_devs = [d for d in names if fold is not None and fold_of[d] != fold]
        test_devs = names if fold is None else [d for d in names if fold_of[d] == fold]
        parts_X, parts_y = [Xton], [yton]
        if train_devs:
            per = max(1, n_target // len(train_devs))
            r = np.random.default_rng(seed)
            for d in train_devs:
                idx = r.integers(0, len(Xdev[d]), per)
                parts_X.append(Xdev[d][idx]); parts_y.append(np.zeros(per, dtype=yton.dtype))
        X, y = np.concatenate(parts_X), np.concatenate(parts_y)
        ho = np.random.default_rng(1).random(len(X)) < 0.10
        sc = Standardizer().fit(X[~ho])
        t = time.time()
        model, ep, _ = train_mlp(sc.transform(X[~ho]), y[~ho], sc.transform(X[ho]), y[ho], seed=seed, hidden=(32, 16))
        s = predict(model, sc.transform(Xva_raw))
        thr = threshold_at_fpr(yva, s, 0.01)
        rep = at_threshold(yva, s, thr)
        per_class[f"{tag}|f{fold}|s{seed}"] = class_recall(va["attack_v1"], s, thr)
        for d in test_devs:
            fl = predict(model, sc.transform(Xdev[d])) > thr
            dev_rows.append({"model": tag, "seed": seed, "device": d, "fold": fold_of[d], "flows": len(fl),
                             "false_alarm_%": round(100 * fl.mean(), 2)})
        mixed = {f"{d} flagged %": round(100 * float((predict(model, sc.transform(x)) > thr).mean()), 2)
                 for d, x in Xmix.items()}
        pf = predict(model, sc.transform(Xpr)) > thr
        probe_rows.append(probes.assign(model=tag, fold=fold, seed=seed, flagged=pf)[["model", "case", "should_flag", "flagged"]])
        sums.append({"model": tag, "fold": fold, "seed": seed, "iot_train_devices": len(train_devs),
                     "iot_rows": n_target if train_devs else 0, "epochs": ep,
                     "val_recall@1%FPR": round(rep["recall"], 4), **mixed})
        print(f"  {tag:10s} fold {fold}  seed {seed}  IoT devices in train {len(train_devs):2d}  ep {ep:2d}  "
              f"ToN recall@1%FPR {rep['recall']:.4f}  ({time.time() - t:.0f}s)", flush=True)

    print(f"\nToN-IoT train sample {len(yton):,} (benign {(yton == 0).sum():,}); IoT benign rows per fold {n_target:,}")
    for seed in range(a.seeds):
        run("baseline", None, seed)
        for f in range(k):
            run("with_iot", f, seed)

    sm = pd.DataFrame(sums); sm.to_csv(out / "summary.csv", index=False)
    print("\n=== Runs ==="); print(sm.to_string(index=False))
    dv = pd.DataFrame(dev_rows); dv.to_csv(out / "held_out_devices.csv", index=False)
    piv = dv.groupby(["device", "model"])["false_alarm_%"].mean().unstack("model").round(2)
    piv["flows"] = dv.groupby("device")["flows"].first()
    piv["fold"] = pd.Series(fold_of)
    piv.index = [f"{d} ({ALIAS[d]})" if d in ALIAS else d for d in piv.index]
    print("\n=== False alarms on each device, scored by a model that never saw it (% of its flows) ===")
    print(piv[["fold", "flows", "baseline", "with_iot"]].sort_values("baseline", ascending=False).to_string())
    print(f"  mean over devices: baseline {piv['baseline'].mean():.2f} %  with_iot {piv['with_iot'].mean():.2f} %   "
          f"median: {piv['baseline'].median():.2f} % -> {piv['with_iot'].median():.2f} %   "
          f"devices >5 %: {(piv['baseline'] > 5).sum()} -> {(piv['with_iot'] > 5).sum()}")
    pc = pd.DataFrame(per_class); pc.to_csv(out / "per_class.csv")
    pcm = pc.T.groupby(lambda s: s.split("|")[0], sort=False).mean().T.round(4)
    pcm["change"] = (pcm["with_iot"] - pcm["baseline"]).round(4)
    print("\n=== ToN-IoT clean val recall per class at 1% FPR (with_iot = mean over folds) ===")
    print(pcm.to_string())
    pr = pd.concat(probe_rows); pr.to_csv(out / "probe_cases.csv", index=False)
    pt = pr.groupby(["case", "should_flag", "model"], sort=False)["flagged"].agg(lambda s: f"{int(s.sum())}/{len(s)}").unstack("model")
    print("\n=== Step 5.3 tool cases flagged (ports x runs) ==="); print(pt.to_string())
    print(f"\nDone in {(time.time() - t0) / 60:.1f} min. Reports in {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
