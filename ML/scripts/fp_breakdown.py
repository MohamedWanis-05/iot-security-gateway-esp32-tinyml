"""Step 4.2b: who are the false alarms? Are they real false alarms or more mislabelled attacker traffic?

Same model, threshold and clean validation rows as reality_check.py. Read-only, no test split.
  [A] False alarms by source group x (vector seen in training or novel)
  [B] Each false alarm's 24-input vector: seen in training only as attack / both / only benign / never
  [C] Host 192.168.1.35 (an xss attacker): are its "benign" rows inside its own xss time window,
      and where do they go (dst IP / port)?
  [D] False-alarm rate after removing the four attacker hosts with the most false alarms

Run from the repo root with the venv active:
    python ML\\scripts\\fp_breakdown.py
Writes ML/reports/11_reality_check/fp_*.csv.
"""
from __future__ import annotations

import os
import sys
import time

os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")

import numpy as np
import pandas as pd
import pyarrow.compute as pc
import pyarrow.parquet as pq
import yaml

from edgesentinel_ml.config import ML_ROOT, load_paths
from edgesentinel_ml.data.load import load_split
from edgesentinel_ml.features.spec import load_spec, raw_columns, transform
from edgesentinel_ml.models.mlp import predict

PROBE_HOSTS = ["192.168.1.30", "192.168.1.31", "192.168.1.32"]
XSS_HOST = "192.168.1.35"
EXTRA = ["IPV4_SRC_ADDR", "IPV4_DST_ADDR", "FLOW_START_MILLISECONDS"]


def vec_hash(X: np.ndarray) -> np.ndarray:
    return pd.util.hash_pandas_object(pd.DataFrame(X), index=False).to_numpy()


def main() -> int:
    import keras

    paths = load_paths()
    data = paths["processed_data"] / "flows_v1.parquet"
    src = paths["models"] / "mlp_v1_float"
    out = paths["reports"] / "11_reality_check"
    out.mkdir(parents=True, exist_ok=True)
    pd.set_option("display.width", 240, "display.max_columns", 30, "display.max_rows", 80)
    t0 = time.time()

    io = yaml.safe_load((src / "model_io.yaml").read_text(encoding="utf-8"))
    spec = load_spec(ML_ROOT / io["spec_file"])
    raw = raw_columns(spec)
    mean = np.array([d["mean"] for d in io["inputs"]], dtype=np.float32)
    std = np.array([d["std"] for d in io["inputs"]], dtype=np.float32)
    thr = float(io["thresholds"]["fpr_0.01"])
    model = keras.models.load_model(src / "model.keras")

    va = load_split(data, "val", raw + EXTRA)                       # clean val
    Xv = transform(va, spec)[0]
    va["pred"] = predict(model, ((Xv - mean) / std).astype(np.float32)) > thr
    va["h"] = vec_hash(Xv)

    # training vectors split by label, plus attacker IPs
    print("hashing training vectors by label...", flush=True)
    h_att, h_ben, attacker_ips = [], [], set()
    cols = raw + ["IPV4_SRC_ADDR", "label_v1", "split", "dns_noise"]
    for b in pq.ParquetFile(data).iter_batches(batch_size=1_000_000, columns=cols):
        attacker_ips.update(pc.unique(b.column("IPV4_SRC_ADDR").filter(pc.equal(b.column("label_v1"), 1))).to_pylist())
        d = b.filter(pc.and_(pc.equal(b.column("split"), "train"), pc.invert(b.column("dns_noise")))).to_pandas()
        if len(d):
            h = vec_hash(transform(d, spec)[0])
            y = d["label_v1"].to_numpy()
            h_att.append(np.unique(h[y == 1])); h_ben.append(np.unique(h[y == 0]))
    h_att, h_ben = np.unique(np.concatenate(h_att)), np.unique(np.concatenate(h_ben))

    ben = va[va["label_v1"] == 0].copy()
    ip = ben["IPV4_SRC_ADDR"]
    ben["src_group"] = np.select(
        [ip == XSS_HOST, ip.isin(PROBE_HOSTS), ip.isin(attacker_ips)],
        ["xss_host_.35", "probe_hosts_.30-.32", "other_attacker_ips"], "never_attacks")
    in_a, in_b = np.isin(ben["h"], h_att), np.isin(ben["h"], h_ben)
    ben["train_vector"] = np.select([in_a & ~in_b, in_a & in_b, in_b], ["only_attack", "both", "only_benign"], "novel")
    n_fp = int(ben["pred"].sum())
    print(f"clean val benign rows {len(ben):,}; false alarms {n_fp:,} (FPR {n_fp / len(ben):.4f})")

    def table(by):
        t = ben.groupby(by, observed=True)["pred"].agg(benign_rows="size", false_alarms="sum", fpr="mean")
        t["share_of_all_false_alarms"] = t["false_alarms"] / n_fp
        return t.round(4)

    ta = table(["src_group", ben["train_vector"].isin(["novel"]).rename("novel")])
    print("\n[A] False alarms by source group x novel vector:"); print(ta.to_string())
    ta.to_csv(out / "fp_by_source_and_novelty.csv")
    tb = table("train_vector")
    print("\n[B] Benign val rows by how their 24-input vector appears in training:"); print(tb.to_string())
    tb.to_csv(out / "fp_by_train_vector.csv")

    x35 = va[va["IPV4_SRC_ADDR"] == XSS_HOST]
    w = x35[x35["attack_v1"].astype(str) == "xss"]["FLOW_START_MILLISECONDS"]
    b35 = ben[ben["src_group"] == "xss_host_.35"]
    print(f"\n[C] {XSS_HOST}: {len(w):,} xss rows, {len(b35):,} benign rows in val")
    if len(w) and len(b35):
        lo, hi = w.min(), w.max()
        inside = b35["FLOW_START_MILLISECONDS"].between(lo, hi).mean()
        f = lambda v: pd.to_datetime(v, unit="ms", utc=True).strftime("%m-%d %H:%M")
        print(f"xss window in val {f(lo)} to {f(hi)} UTC; benign rows inside that window: {inside:.1%}; "
              f"benign time range {f(b35['FLOW_START_MILLISECONDS'].min())} to {f(b35['FLOW_START_MILLISECONDS'].max())}")
    print("benign dst IP / dst port (top 5):")
    print(b35["IPV4_DST_ADDR"].value_counts().head(5).to_string())
    print(b35["L4_DST_PORT"].value_counts().head(5).to_string())
    print("xss dst IP / dst port (top 5):")
    print(x35.loc[x35["attack_v1"].astype(str) == "xss", "IPV4_DST_ADDR"].value_counts().head(5).to_string())
    print(x35.loc[x35["attack_v1"].astype(str) == "xss", "L4_DST_PORT"].value_counts().head(5).to_string())

    rest = ben[~ben["src_group"].isin(["xss_host_.35", "probe_hosts_.30-.32"])]
    novel_rest = rest[rest["train_vector"] == "novel"]
    print(f"\n[D] Without .30/.31/.32/.35: benign rows {len(rest):,}, FPR {rest['pred'].mean():.4f}; "
          f"novel-vector rows {len(novel_rest):,}, FPR {novel_rest['pred'].mean():.4f}")
    top = rest[rest["pred"]].groupby(["IPV4_SRC_ADDR", "L4_DST_PORT"]).size().sort_values(ascending=False).head(10)
    print("Remaining false alarms, top (src IP, dst port):"); print(top.to_string())
    top.to_csv(out / "fp_remaining_top.csv")
    print(f"\nDone in {time.time() - t0:.0f} s.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
