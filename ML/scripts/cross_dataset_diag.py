"""Step 4.5b: why does the model fail on NF-BoT-IoT-v3? Read-only diagnosis.

  [1] Ranking without score saturation: AUC on logits (sigmoid removed), overall / TCP only / UDP only,
      and a 1% FPR threshold on this dataset's benign logits
  [2] What the model saw in training: ToN-IoT clean-train attack rows per protocol
  [3] Flagged benign flows in BoT-IoT: by source IP (and whether that IP also sends attacks here),
      by destination port, by client TCP flags
  [4] The missed UDP attacks: most common flow patterns

Run from the repo root with the venv active:
    python ML\\scripts\\cross_dataset_diag.py ML\\data\\external\\NF-BoT-IoT-v3.csv
Writes ML/reports/14_cross_dataset/<file>/diag_*.csv.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")

import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.csv as pacsv
import pyarrow.parquet as pq
import yaml
from sklearn.metrics import roc_auc_score

from edgesentinel_ml.config import ML_ROOT, load_paths
from edgesentinel_ml.features.spec import load_spec, raw_columns, transform


def logit_model(model):
    import keras
    inp = keras.Input(shape=(model.input_shape[-1],))
    x = inp
    for layer in model.layers[:-1]:
        x = layer(x)
    last = model.layers[-1]
    head = keras.layers.Dense(last.units, activation=None, name="logit_head")
    out = head(x)
    head.set_weights(last.get_weights())
    return keras.Model(inp, out)


def main(f: str) -> int:
    import keras

    paths = load_paths()
    src = paths["models"] / "mlp_v1_float"
    out = paths["reports"] / "14_cross_dataset" / Path(f).stem
    out.mkdir(parents=True, exist_ok=True)
    pd.set_option("display.width", 240, "display.max_columns", 30, "display.max_rows", 60)
    io = yaml.safe_load((src / "model_io.yaml").read_text(encoding="utf-8"))
    spec = load_spec(ML_ROOT / io["spec_file"])
    raw = raw_columns(spec)
    mean = np.array([d["mean"] for d in io["inputs"]], dtype=np.float32)
    std = np.array([d["std"] for d in io["inputs"]], dtype=np.float32)
    thr = float(io["thresholds"]["fpr_0.01"])
    thr_logit = float(np.log(thr / (1 - thr)))
    lm = logit_model(keras.models.load_model(src / "model.keras"))

    # [2] ToN-IoT training attacks per protocol
    t = pq.read_table(paths["processed_data"] / "flows_v1.parquet", columns=["PROTOCOL", "label_v1"],
                      filters=[("split", "=", "train"), ("dns_noise", "=", False)]).to_pandas()
    t["proto"] = t["PROTOCOL"].map({6: "tcp", 17: "udp", 1: "icmp"}).fillna("other")
    tp = t.groupby(["proto", "label_v1"]).size().unstack(fill_value=0)
    tp.columns = ["benign_rows", "attack_rows"]
    print("[2] ToN-IoT clean TRAIN rows per protocol:"); print(tp.to_string())
    del t

    cols = raw + ["PROTOCOL", "Label", "Attack", "IPV4_SRC_ADDR"]
    types = {c: pa.int64() for c in raw + ["PROTOCOL", "Label"]}
    types.update({"Attack": pa.string(), "IPV4_SRC_ADDR": pa.string()})
    reader = pacsv.open_csv(f, read_options=pacsv.ReadOptions(block_size=64 << 20),
                            convert_options=pacsv.ConvertOptions(include_columns=cols, column_types=types))
    parts, keep_ben, keep_udp = [], [], []
    for batch in reader:
        d = batch.to_pandas()
        z = lm.predict(((transform(d, spec)[0] - mean) / std).astype(np.float32), batch_size=65536, verbose=0).ravel()
        d["logit"] = z
        parts.append(pd.DataFrame({"z": z, "y": d["Label"].to_numpy().astype(np.int8),
                                   "proto": d["PROTOCOL"].to_numpy(), "src": d["IPV4_SRC_ADDR"].astype("category")}))
        keep_ben.append(d[d["Label"] == 0])
        u = d[(d["Label"] == 1) & (d["PROTOCOL"] == 17)]
        keep_udp.append(u.sample(min(len(u), 20000), random_state=0) if len(u) else u)
    r = pd.concat(parts, ignore_index=True)
    y, z = r["y"].to_numpy(), r["z"].to_numpy()

    # [1] ranking on logits
    rows = []
    for name, m in [("all", np.ones(len(r), bool)), ("tcp", r["proto"].to_numpy() == 6), ("udp", r["proto"].to_numpy() == 17)]:
        yy, zz = y[m], z[m]
        if (yy == 0).sum() and (yy == 1).sum():
            tl = float(np.quantile(zz[yy == 0], 0.99))
            rows.append({"subset": name, "benign": int((yy == 0).sum()), "attack": int((yy == 1).sum()),
                         "auc_logit": round(roc_auc_score(yy, zz), 4), "rechosen_logit_1pct": round(tl, 2),
                         "recall_rechosen": round(float((zz[yy == 1] > tl).mean()), 4),
                         "fpr_rechosen": round(float((zz[yy == 0] > tl).mean()), 4)})
    t1 = pd.DataFrame(rows)
    print(f"\n[1] Ranking on logits (our threshold = logit {thr_logit:.2f}):"); print(t1.to_string(index=False))
    t1.to_csv(out / "diag_auc_logit.csv", index=False)

    # [3] flagged benign
    attack_src = set(r.loc[r["y"] == 1, "src"].astype(str).unique())
    ben = pd.concat(keep_ben, ignore_index=True)
    ben["flagged"] = ben["logit"] > thr_logit
    ben["src_also_attacks"] = ben["IPV4_SRC_ADDR"].isin(attack_src)
    print(f"\n[3] Benign rows {len(ben):,}; flagged {ben['flagged'].mean():.1%}; "
          f"benign rows whose source IP also sends attacks here: {ben['src_also_attacks'].mean():.1%}")
    for key in ["src_also_attacks", "IPV4_SRC_ADDR", "L4_DST_PORT", "CLIENT_TCP_FLAGS"]:
        g = ben.groupby(key)["flagged"].agg(rows="size", flagged="mean").sort_values("rows", ascending=False).head(12).round(4)
        print(f"by {key}:"); print(g.to_string())
        g.to_csv(out / f"diag_benign_by_{key}.csv")

    # [4] missed UDP attacks
    udp = pd.concat(keep_udp, ignore_index=True)
    if len(udp):
        pat = (udp.groupby(["L4_DST_PORT", "IN_PKTS", "OUT_PKTS", "IN_BYTES", "OUT_BYTES", "FLOW_DURATION_MILLISECONDS"])["logit"]
               .agg(flows="size", median_logit="median").sort_values("flows", ascending=False).head(10).round(2))
        print(f"\n[4] UDP attack flows (sample of {len(udp):,}), most common patterns:"); print(pat.to_string())
        pat.to_csv(out / "diag_udp_attack_patterns.csv")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]) if len(sys.argv) > 1 else print(__doc__) or 1)
