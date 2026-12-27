"""Step 7.2 (read-only diagnostic): is the TCP window a testbed fingerprint?

IoT-23 benign traffic from real devices (Philips Hue, Amazon Echo) is flagged by the shipped model, and
setting only the client window to 64240 removes every one of those alerts. This step checks why, and what
dropping the window would cost. Nothing here changes the shipped model or the spec.

Part A, audit (full clean train, TCP rows): which TCP_WIN_MAX_IN / OUT values benign and attack flows
  have, how many distinct benign SOURCE HOSTS stand behind each value (few hosts = fingerprint), and the
  attack share of the window values that real IoT devices use.
Part B, retrain on the same sample, same seeds, two variants:
    core        the 24 inputs of spec v1 (same as the shipped model, smaller sample)
    no_window   spec v1 without TCP_WIN_MAX_IN / TCP_WIN_MAX_OUT (22 inputs)
  For each: ToN-IoT clean validation recall at 1% FPR (overall + per class), the share of IoT-23 flows
  flagged per capture, and the tool-like SYN cases of step 5.3 (nmap / hping3), which the demo relies on.
  Float models only; INT8 comes later if we decide to change the model.

Run from the repo root with the venv active (about 15-30 min):
    python ML\\scripts\\window_diagnostic.py
    options: --train-rows 3000000 --seeds 2 --iot23 ML\\data\\external\\iot23
Writes ML/reports/19_window_diagnostic/.
"""
from __future__ import annotations

import argparse
import os
import sys
import time
from pathlib import Path

os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")

import numpy as np
import pandas as pd

from edgesentinel_ml.config import ML_ROOT, load_paths
from edgesentinel_ml.data.load import load_split
from edgesentinel_ml.evaluation.operating_points import at_threshold, class_recall, threshold_at_fpr
from edgesentinel_ml.features.groups import subset_spec
from edgesentinel_ml.features.spec import Standardizer, load_spec, raw_columns, transform
from edgesentinel_ml.models.mlp import predict, train_mlp

WIN = ["TCP_WIN_MAX_IN", "TCP_WIN_MAX_OUT"]
# windows seen on real devices / tools: hping3 64, nmap 1024, Hue 4015, lwIP 5744, Win 8192, old Linux
# 14600/29200, Linux/Win10 64240, 65535 (no scaling)
WATCH = [0, 64, 512, 1024, 1403, 4015, 4472, 5744, 5840, 7149, 8192, 8212, 14600, 29200, 64240, 65535]
IOT23 = {"CTU-Honeypot-Capture-4-1": "Philips Hue (benign)", "CTU-Honeypot-Capture-5-1": "Amazon Echo (benign)",
         "CTU-Honeypot-Capture-7-2": "Somfy door lock (benign)", "CTU-IoT-Malware-Capture-34-1": "Mirai capture (mixed)"}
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


def audit(data: Path, out: Path) -> None:
    t = load_split(data, "train", WIN + ["PROTOCOL", "IPV4_SRC_ADDR"])
    t = t[t["PROTOCOL"] == 6]
    lab = np.where(t["label_v1"] == 1, "attack", "benign")
    print(f"\n=== A. TCP window audit, clean train TCP rows: {len(t):,} "
          f"(benign {int((lab == 'benign').sum()):,}, attack {int((lab == 'attack').sum()):,})")
    rows = []
    for col in WIN:
        g = t.assign(lab=lab).groupby([col, "lab"]).agg(flows=("label_v1", "size"),
                                                         hosts=("IPV4_SRC_ADDR", "nunique")).unstack(fill_value=0)
        g.columns = [f"{a}_{b}" for a, b in g.columns]
        for c in ["flows_benign", "flows_attack", "hosts_benign", "hosts_attack"]:
            if c not in g:
                g[c] = 0
        g["attack_share"] = (g.flows_attack / (g.flows_attack + g.flows_benign)).round(4)
        nb = g.flows_benign.sum()
        top = g.sort_values("flows_benign", ascending=False)
        k90 = int((top.flows_benign.cumsum() / nb < 0.90).sum()) + 1
        print(f"\n{col}: {len(g):,} distinct values; benign flows need {k90} values to reach 90 %; "
              f"benign source hosts in total {t.loc[lab == 'benign', 'IPV4_SRC_ADDR'].nunique()}")
        print("top 12 values among BENIGN flows (hosts_* = distinct source IPs using the value):")
        print(top.head(12)[["flows_benign", "hosts_benign", "flows_attack", "hosts_attack", "attack_share"]].to_string())
        print("values used by real devices / tools:")
        print(g.reindex(WATCH).fillna(0).astype({"flows_benign": int, "flows_attack": int, "hosts_benign": int,
                                                  "hosts_attack": int})[
            ["flows_benign", "hosts_benign", "flows_attack", "hosts_attack", "attack_share"]].to_string())
        rows.append(g.assign(column=col).reset_index().rename(columns={col: "value"}))
    pd.concat(rows).to_csv(out / "window_audit.csv", index=False)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--train-rows", type=int, default=3_000_000)
    ap.add_argument("--seeds", type=int, default=2)
    ap.add_argument("--iot23", type=Path, default=ML_ROOT / "data" / "external" / "iot23")
    ap.add_argument("--skip-audit", action="store_true")
    a = ap.parse_args()
    paths = load_paths()
    data = paths["processed_data"] / "flows_v1.parquet"
    out = paths["reports"] / "19_window_diagnostic"
    out.mkdir(parents=True, exist_ok=True)
    pd.set_option("display.width", 240, "display.max_columns", 30)
    t0 = time.time()
    if not a.skip_audit:
        audit(data, out)

    spec = load_spec(ML_ROOT / "configs" / "feature_spec_v1.yaml")
    raw = raw_columns(spec)
    variants = {"core": spec, "no_window": subset_spec(spec, WIN)}
    iot = {}
    for name in IOT23:
        f = a.iot23 / f"{name}.csv"
        if f.exists():
            iot[name] = pd.read_csv(f)
        else:
            print(f"(IoT-23 file missing, skipped: {f})")
    probes = pd.DataFrame([{"case": c, "should_flag": s, "port": p, **probe_flow(r, w, b, p)}
                           for c, (r, w, b, s) in CASES.items() for p in PORTS])

    tr = load_split(data, "train", raw, max_rows=a.train_rows, seed=42)
    va = load_split(data, "val", raw)
    ytr, yva = tr["label_v1"].to_numpy(), va["label_v1"].to_numpy()
    ho = np.random.default_rng(0).random(len(tr)) < 0.10
    print(f"\n=== B. Retrain: train {(~ho).sum():,} + holdout {ho.sum():,}, clean val {len(va):,}, seeds {a.seeds}")
    summary, per_class, iot_rows, probe_rows = [], {}, [], []
    for vname, sp in variants.items():
        Xtr, inputs = transform(tr, sp)
        sc = Standardizer().fit(Xtr[~ho])
        Xtr, Xva = sc.transform(Xtr), sc.transform(transform(va, sp)[0])
        for seed in range(a.seeds):
            t = time.time()
            model, epochs, _ = train_mlp(Xtr[~ho], ytr[~ho], Xtr[ho], ytr[ho], seed=seed, hidden=(32, 16))
            s = predict(model, Xva)
            thr = threshold_at_fpr(yva, s, 0.01)
            rep = at_threshold(yva, s, thr)
            key = f"{vname}|s{seed}"
            per_class[key] = class_recall(va["attack_v1"], s, thr)
            r = {"variant": vname, "seed": seed, "inputs": len(inputs), "epochs": epochs,
                 "val_recall@1%FPR": rep["recall"], "val_fpr": rep["fpr"]}
            for name, df in iot.items():
                fl = predict(model, sc.transform(transform(df[raw].astype("int64"), sp)[0])) > thr
                tcp = df["PROTOCOL"].to_numpy() == 6
                r[f"{IOT23[name]} flagged %"] = round(100 * fl.mean(), 2)
                iot_rows.append({"variant": vname, "seed": seed, "capture": IOT23[name], "flows": len(df),
                                 "flagged": int(fl.sum()), "tcp_flows": int(tcp.sum()), "tcp_flagged": int(fl[tcp].sum()),
                                 "udp_flagged": int(fl[df["PROTOCOL"].to_numpy() == 17].sum())})
            pf = predict(model, sc.transform(transform(probes[raw].astype("int64"), sp)[0])) > thr
            probe_rows.append(probes.assign(variant=vname, seed=seed, flagged=pf)[["variant", "seed", "case", "port",
                                                                                   "should_flag", "flagged"]])
            summary.append(r)
            print(f"  {vname:10s} seed {seed}  inputs {len(inputs)}  ep {epochs:2d}  recall@1%FPR {rep['recall']:.4f}  "
                  f"({time.time() - t:.0f}s)", flush=True)
        del Xtr, Xva

    sm = pd.DataFrame(summary)
    sm.to_csv(out / "summary.csv", index=False)
    print("\n=== ToN-IoT clean val (mean over seeds) and share of IoT-23 flows flagged ===")
    print(sm.drop(columns=["seed"]).groupby("variant", sort=False).mean().round(4).T.to_string())
    pc = pd.DataFrame(per_class)
    pc.to_csv(out / "per_class.csv")
    pcm = pc.T.groupby(lambda k: k.split("|")[0], sort=False).mean().T.round(4)
    pcm["change"] = (pcm["no_window"] - pcm["core"]).round(4)
    print("\n=== Recall per attack class at 1% FPR (mean over seeds) ===")
    print(pcm.to_string())
    if iot_rows:
        it = pd.DataFrame(iot_rows)
        it.to_csv(out / "iot23_flagged.csv", index=False)
        print("\n=== IoT-23 flows flagged (mean over seeds) ===")
        print(it.groupby(["capture", "variant"], sort=False)[["flows", "flagged", "tcp_flows", "tcp_flagged",
                                                             "udp_flagged"]].mean().round(1).to_string())
    pr = pd.concat(probe_rows)
    pr.to_csv(out / "probe_cases.csv", index=False)
    pt = (pr.groupby(["case", "should_flag", "variant"], sort=False)["flagged"].sum()
          .unstack("variant").astype(int).astype(str) + f"/{len(PORTS) * a.seeds}")
    print(f"\n=== Step 5.3 tool cases: flagged (ports x seeds; should_flag = what we want) ===")
    print(pt.to_string())
    print(f"\nDone in {(time.time() - t0) / 60:.1f} min. Reports in {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
