"""Step 4.2: is the 98.55% real? Slice the final float model's validation results to look for shortcuts.

No training, no test split. Uses ML/artifacts/models/mlp_v1_float (model.keras + model_io.yaml) and the
1% FPR threshold chosen on clean validation. Each check answers one question:

  [1] Memorisation: are we only good on flows whose exact 24-input vector was already in training?
  [2] Benign realism: 97.6% of benign rows come from attacker machines. Is the false-alarm rate the same
      on benign traffic from machines that never attack (closest thing here to real IoT devices)?
  [3] "No reply" shortcut: 62% of benign vs 14% of attack flows have OUT_PKTS = 0.
  [4] Protocol and port-bucket slices.
  [5] Our label decisions: relabelled nmap probes vs other scanning; dns_noise rows.
  [6] Drift over time: false alarms per UTC day, recall in the early vs late half of each attack.

Run from the repo root with the venv active:
    python ML\\scripts\\reality_check.py
Writes ML/reports/11_reality_check/.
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

EXTRA = ["IPV4_SRC_ADDR", "PROTOCOL", "FLOW_START_MILLISECONDS"]


def vec_hash(X: np.ndarray) -> np.ndarray:
    return pd.util.hash_pandas_object(pd.DataFrame(X), index=False).to_numpy()


def rates(df: pd.DataFrame, by) -> pd.DataFrame:
    """Per group: rows, attack recall, benign false-positive rate."""
    g = df.groupby(by, observed=True)
    out = pd.DataFrame({
        "rows": g.size(),
        "attack_rows": g["y"].sum(),
        "recall": g.apply(lambda d: d.loc[d["y"] == 1, "pred"].mean(), include_groups=False),
        "benign_rows": g["y"].apply(lambda s: int((s == 0).sum())),
        "fpr": g.apply(lambda d: d.loc[d["y"] == 0, "pred"].mean(), include_groups=False),
    })
    return out.round(4)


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

    # Validation, DNS rows kept (flagged), with the extra columns needed for slicing
    va = load_split(data, "val", raw + [c for c in EXTRA if c not in raw], exclude_dns_noise=False)
    Xv, names = transform(va, spec)
    assert names == [d["name"] for d in io["inputs"]], "input order differs from model_io.yaml"
    va["score"] = predict(model, ((Xv - mean) / std).astype(np.float32))
    va["pred"] = va["score"] > thr
    va["y"] = va["label_v1"]
    clean = va[~va["dns_noise"]].copy()
    print(f"val {len(va):,} rows ({len(clean):,} clean); threshold {thr:.4f}; "
          f"clean recall {clean.loc[clean.y == 1, 'pred'].mean():.4f}, FPR {clean.loc[clean.y == 0, 'pred'].mean():.4f}",
          flush=True)

    # [1] memorisation: hash of the 24 model inputs, train (clean) vs val
    print("\n[1] hashing training vectors...", flush=True)
    train_h, attacker_ips = [], set()
    cols = raw + ["IPV4_SRC_ADDR", "label_v1", "split", "dns_noise"]
    for b in pq.ParquetFile(data).iter_batches(batch_size=1_000_000, columns=cols):
        ips = b.column("IPV4_SRC_ADDR").filter(pc.equal(b.column("label_v1"), 1))
        attacker_ips.update(pc.unique(ips).to_pylist())
        m = pc.and_(pc.equal(b.column("split"), "train"), pc.invert(b.column("dns_noise")))
        d = b.filter(m).to_pandas()
        if len(d):
            train_h.append(np.unique(vec_hash(transform(d, spec)[0])))
    train_h = np.unique(np.concatenate(train_h))
    clean["twin_in_train"] = np.isin(vec_hash(Xv[~va["dns_noise"].to_numpy()]), train_h)
    t1 = rates(clean, "twin_in_train")
    print(f"distinct training vectors {len(train_h):,}; val rows with an exact twin in train: "
          f"{clean['twin_in_train'].mean():.1%}")
    print(t1.to_string())
    t1.to_csv(out / "1_twin_vs_novel.csv")
    pcn = clean[~clean["twin_in_train"] & (clean.y == 1)].groupby("attack_v1", observed=True)["pred"].agg(["size", "mean"]).round(4)
    print("Novel attack rows per class (rows, recall):"); print(pcn.to_string())
    pcn.to_csv(out / "1_novel_recall_per_class.csv")

    # [2] benign traffic from machines that never attack
    clean["src_kind"] = np.where(clean["IPV4_SRC_ADDR"].isin(attacker_ips), "attacker_ip", "never_attacks")
    ben = clean[clean.y == 0]
    t2 = ben.groupby("src_kind")["pred"].agg(benign_rows="size", fpr="mean").round(4)
    print(f"\n[2] attacker IPs in the whole dataset: {len(attacker_ips)}. Benign val rows by source:")
    print(t2.to_string())
    t2.to_csv(out / "2_benign_fpr_by_source_kind.csv")
    top = ben.groupby("IPV4_SRC_ADDR")["pred"].agg(benign_rows="size", fpr="mean")
    top["attacker_ip"] = top.index.isin(attacker_ips)
    top = top.sort_values("benign_rows", ascending=False).head(20).round(4)
    print("Top 20 benign sources:"); print(top.to_string())
    top.to_csv(out / "2_benign_fpr_top_sources.csv")

    # [3] no-reply flows
    clean["has_reply"] = clean["OUT_PKTS"] > 0
    t3 = rates(clean, "has_reply")
    print("\n[3] By reply (OUT_PKTS > 0):"); print(t3.to_string())
    t3.to_csv(out / "3_by_reply.csv")

    # [4] protocol and port bucket
    clean["protocol"] = clean["PROTOCOL"].map({6: "tcp", 17: "udp", 1: "icmp"}).fillna("other")
    clean["port_bucket"] = pd.cut(clean["L4_DST_PORT"], [-1, 1023, 49151, 65535],
                                  labels=["well_known", "registered", "ephemeral"])
    t4 = pd.concat({"protocol": rates(clean, "protocol"), "port_bucket": rates(clean, "port_bucket")})
    print("\n[4] By protocol and destination-port bucket:"); print(t4.to_string())
    t4.to_csv(out / "4_by_protocol_port.csv")

    # [5] our label decisions
    sc = clean[clean["attack_v1"] == "scanning"]
    t5 = sc.groupby("relabelled")["pred"].agg(rows="size", recall="mean").round(4)
    print("\n[5] Scanning recall, relabelled nmap probes (True) vs original scanning rows (False):")
    print(t5.to_string())
    dn = va[va["dns_noise"]]
    print(f"dns_noise rows scored as attack: {dn['pred'].mean():.4f} of {len(dn):,}")
    t5.to_csv(out / "5_scanning_relabelled.csv")

    # [6] drift over time
    clean["day"] = pd.to_datetime(clean["FLOW_START_MILLISECONDS"], unit="ms", utc=True).dt.strftime("%m-%d")
    t6a = clean[clean.y == 0].groupby("day")["pred"].agg(benign_rows="size", fpr="mean").round(4)
    print("\n[6] Benign false-alarm rate per UTC day:"); print(t6a.to_string())
    att = clean[clean.y == 1].sort_values("FLOW_START_MILLISECONDS")
    att["half"] = att.groupby("attack_v1", observed=True).cumcount() >= att.groupby("attack_v1", observed=True)["y"].transform("size") / 2
    t6b = att.groupby(["attack_v1", "half"], observed=True)["pred"].mean().unstack().round(4)
    t6b.columns = ["recall_first_half", "recall_second_half"]
    print("Recall in the first vs second half of each attack's validation period:"); print(t6b.to_string())
    t6a.to_csv(out / "6_fpr_per_day.csv"); t6b.to_csv(out / "6_recall_halves.csv")

    print(f"\nDone in {time.time() - t0:.0f} s. Reports in {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
