"""Step 5.2: build the PROVISIONAL hand-off package for Embedded (TFLite Micro on the ESP32-S3).

Reads ML/artifacts/models/mlp_v1_int8/ (model_int8.tflite, model_io_int8.yaml) and writes
ML/artifacts/deploy/v1.0-rc1/:
    model_int8_data.h          the model as a C array (copied)
    edgesentinel_model_io.h    all constants the firmware needs: input order, mean/std, quantization, threshold
    golden_vectors.csv         raw flow fields -> 24 inputs -> int8 inputs -> expected int8 output -> decision
    golden_vectors.h           the same golden vectors as C arrays, for an on-device self-test
    HANDOFF.md                 what to implement, how to verify, what may still change

Golden vectors = 2 rows per class from clean validation (8 benign) + hand-made edge cases.
Expected outputs come from the TFLite reference kernels (no XNNPACK), the closest PC match to TFLite Micro.

Run from the repo root with the venv active:
    python ML\\scripts\\make_handoff.py
    v1.1 candidate:  python ML\\scripts\\make_handoff.py --src mlp_v1.1_int8 --version v1.1-rc1 --iot ML\\data\\external\\iot23
    (--iot adds 2 golden rows per real IoT device)
"""
from __future__ import annotations

import os
import sys
from datetime import datetime, timezone

os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")

import numpy as np
import pandas as pd
import yaml

from edgesentinel_ml.config import ML_ROOT, load_paths
from edgesentinel_ml.data.iot_benign import read_devices
from edgesentinel_ml.data.load import load_split
from edgesentinel_ml.features.spec import load_spec, raw_columns, transform

VERSION = "v1.0-rc1"
EDGE_CASES = [  # name, then the 12 raw fields in spec order
    ("edge_syn_only_no_reply", dict(IN_BYTES=44, IN_PKTS=1, OUT_BYTES=0, OUT_PKTS=0, FLOW_DURATION_MILLISECONDS=0, DURATION_IN=0, DURATION_OUT=0, L4_DST_PORT=22, CLIENT_TCP_FLAGS=2, SERVER_TCP_FLAGS=0, TCP_WIN_MAX_IN=1024, TCP_WIN_MAX_OUT=0)),
    ("edge_syn_rst_closed_port", dict(IN_BYTES=44, IN_PKTS=1, OUT_BYTES=40, OUT_PKTS=1, FLOW_DURATION_MILLISECONDS=1, DURATION_IN=0, DURATION_OUT=0, L4_DST_PORT=8080, CLIENT_TCP_FLAGS=2, SERVER_TCP_FLAGS=20, TCP_WIN_MAX_IN=64240, TCP_WIN_MAX_OUT=0)),
    ("edge_http_full_session", dict(IN_BYTES=820, IN_PKTS=7, OUT_BYTES=5400, OUT_PKTS=6, FLOW_DURATION_MILLISECONDS=150, DURATION_IN=150, DURATION_OUT=148, L4_DST_PORT=80, CLIENT_TCP_FLAGS=27, SERVER_TCP_FLAGS=27, TCP_WIN_MAX_IN=64240, TCP_WIN_MAX_OUT=65160)),
    ("edge_udp_dns_lookup", dict(IN_BYTES=71, IN_PKTS=1, OUT_BYTES=87, OUT_PKTS=1, FLOW_DURATION_MILLISECONDS=3, DURATION_IN=0, DURATION_OUT=0, L4_DST_PORT=53, CLIENT_TCP_FLAGS=0, SERVER_TCP_FLAGS=0, TCP_WIN_MAX_IN=0, TCP_WIN_MAX_OUT=0)),
    ("edge_udp_sensor_5005", dict(IN_BYTES=60, IN_PKTS=1, OUT_BYTES=0, OUT_PKTS=0, FLOW_DURATION_MILLISECONDS=0, DURATION_IN=0, DURATION_OUT=0, L4_DST_PORT=5005, CLIENT_TCP_FLAGS=0, SERVER_TCP_FLAGS=0, TCP_WIN_MAX_IN=0, TCP_WIN_MAX_OUT=0)),
    ("edge_icmp_port0", dict(IN_BYTES=84, IN_PKTS=1, OUT_BYTES=84, OUT_PKTS=1, FLOW_DURATION_MILLISECONDS=1, DURATION_IN=0, DURATION_OUT=0, L4_DST_PORT=0, CLIENT_TCP_FLAGS=0, SERVER_TCP_FLAGS=0, TCP_WIN_MAX_IN=0, TCP_WIN_MAX_OUT=0)),
    ("edge_max_values", dict(IN_BYTES=4294967295, IN_PKTS=4294967295, OUT_BYTES=4294967295, OUT_PKTS=4294967295, FLOW_DURATION_MILLISECONDS=120999, DURATION_IN=120999, DURATION_OUT=120999, L4_DST_PORT=65535, CLIENT_TCP_FLAGS=255, SERVER_TCP_FLAGS=255, TCP_WIN_MAX_IN=65535, TCP_WIN_MAX_OUT=65535)),
    ("edge_all_zero", dict(IN_BYTES=0, IN_PKTS=0, OUT_BYTES=0, OUT_PKTS=0, FLOW_DURATION_MILLISECONDS=0, DURATION_IN=0, DURATION_OUT=0, L4_DST_PORT=0, CLIENT_TCP_FLAGS=0, SERVER_TCP_FLAGS=0, TCP_WIN_MAX_IN=0, TCP_WIN_MAX_OUT=0)),
]


def interpreter(model_bytes: bytes):
    try:
        from ai_edge_litert.interpreter import Interpreter, OpResolverType
    except ImportError:
        import tensorflow as tf
        Interpreter, OpResolverType = tf.lite.Interpreter, tf.lite.experimental.OpResolverType
    it = Interpreter(model_content=model_bytes,
                     experimental_op_resolver_type=OpResolverType.BUILTIN_WITHOUT_DEFAULT_DELEGATES)
    it.allocate_tensors()
    return it


def c_float(x: float) -> str:
    t = f"{float(x):.9g}"
    return (t if any(ch in t for ch in ".en") else t + ".0") + "f"   # "0" -> "0.0f" (valid C)


def c_floats(v) -> str:
    return ", ".join(c_float(x) for x in v)


def main() -> int:
    import argparse
    from pathlib import Path
    global VERSION
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", default="mlp_v1_int8")
    ap.add_argument("--version", default=VERSION)
    ap.add_argument("--iot", type=Path, nargs="*", default=[])
    args = ap.parse_args()
    VERSION = args.version
    paths = load_paths()
    src = paths["models"] / args.src
    out = paths["deploy"] / VERSION
    out.mkdir(parents=True, exist_ok=True)
    io = yaml.safe_load((src / "model_io_int8.yaml").read_text(encoding="utf-8"))
    tfl = (src / "model_int8.tflite").read_bytes()
    spec = load_spec(ML_ROOT / io["spec_file"])
    raw = raw_columns(spec)
    names = [d["name"] for d in io["inputs"]]
    mean = np.array([d["mean"] for d in io["inputs"]], dtype=np.float32)
    std = np.array([d["std"] for d in io["inputs"]], dtype=np.float32)
    s_in, z_in = io["input_quantization"]["scale"], io["input_quantization"]["zero_point"]
    s_out, z_out = io["output_quantization"]["scale"], io["output_quantization"]["zero_point"]
    thr_q = int(io["thresholds"][io["default_threshold"]]["int8_output_gt"])

    # golden rows: 2 per attack class + 8 benign from clean val, then edge cases
    va = load_split(paths["processed_data"] / "flows_v1.parquet", "val", raw)
    rng = np.random.default_rng(7)
    picks = []
    for c, g in va.groupby("attack_v1", observed=True):
        k = 8 if str(c) == "benign" else 2
        idx = rng.choice(g.index.to_numpy(), size=min(k, len(g)), replace=False)
        picks.append(g.loc[idx, raw].assign(case=[f"val_{c}" for _ in idx]))
    if args.iot:
        dev, _ = read_devices(args.iot, raw)
        for d, x in dev.items():
            idx = rng.choice(len(x), size=min(2, len(x)), replace=False)
            picks.append(x.iloc[idx][raw].assign(case=[f"iot_{d}" for _ in idx]))
    edge = pd.DataFrame([{**v, "case": n} for n, v in EDGE_CASES])
    gv = pd.concat(picks + [edge], ignore_index=True)
    gv[raw] = gv[raw].astype("int64")

    X, xnames = transform(gv[raw], spec)
    assert xnames == names, "input order differs from model_io_int8.yaml"
    xs = (X - mean) / std
    q = np.clip(np.round(xs / s_in) + z_in, -128, 127).astype(np.int8)
    it = interpreter(tfl)
    i_in, i_out = it.get_input_details()[0]["index"], it.get_output_details()[0]["index"]
    yq = []
    for row in q:
        it.set_tensor(i_in, row[None, :]); it.invoke()
        yq.append(int(it.get_tensor(i_out)[0, 0]))
    gv["out_int8"] = yq
    gv["logit"] = (gv["out_int8"] - z_out) * s_out
    gv["attack"] = gv["out_int8"] > thr_q

    table = gv[["case"] + raw].copy()
    for j, n in enumerate(names):
        table[f"x_{n}"] = X[:, j]
    for j in range(len(names)):
        table[f"q{j}"] = q[:, j]
    table[["out_int8", "logit", "attack"]] = gv[["out_int8", "logit", "attack"]]
    table.to_csv(out / "golden_vectors.csv", index=False, float_format="%.6f")

    n, k = len(gv), len(names)
    rows_raw = ",\n  ".join("{" + ", ".join(f"{int(v)}u" for v in r) + "}" for r in gv[raw].to_numpy())
    rows_q = ",\n  ".join("{" + ", ".join(str(int(v)) for v in r) + "}" for r in q)
    (out / "golden_vectors.h").write_text(
        f"// EdgeSentinel golden vectors {VERSION} (PROVISIONAL). Generated by ML/scripts/make_handoff.py.\n"
        f"#pragma once\n#include <stdint.h>\n\n#define ES_GOLDEN_N {n}\n"
        f"// raw flow fields in spec order: {', '.join(raw)}\n"
        f"static const uint32_t es_golden_raw[ES_GOLDEN_N][{len(raw)}] = {{\n  {rows_raw}\n}};\n"
        f"// expected int8 model inputs\nstatic const int8_t es_golden_q[ES_GOLDEN_N][{k}] = {{\n  {rows_q}\n}};\n"
        f"// expected int8 model output (reference kernels)\nstatic const int8_t es_golden_out[ES_GOLDEN_N] = {{{', '.join(map(str, yq))}}};\n",
        encoding="utf-8")

    (out / "edgesentinel_model_io.h").write_text(
        f"// EdgeSentinel model I/O constants {VERSION} (PROVISIONAL). Generated by ML/scripts/make_handoff.py.\n"
        f"// Spec: {io['spec_file']} (spec_version {io['spec_version']}). Do not edit by hand.\n"
        f"#pragma once\n#include <stdint.h>\n\n#define ES_N_INPUTS {k}\n"
        f"// input order: {', '.join(names)}\n"
        f"static const float es_mean[ES_N_INPUTS] = {{{c_floats(mean)}}};\n"
        f"static const float es_std[ES_N_INPUTS]  = {{{c_floats(std)}}};\n"
        f"#define ES_INPUT_SCALE      {c_float(s_in)}\n#define ES_INPUT_ZERO_POINT {z_in}\n"
        f"#define ES_OUTPUT_SCALE     {c_float(s_out)}\n#define ES_OUTPUT_ZERO_POINT {z_out}\n"
        f"// output is a LOGIT (no sigmoid in the model). Attack if int8 output > threshold (1% FPR on validation).\n"
        f"#define ES_THRESHOLD_INT8   {thr_q}\n#define ES_MODEL_VERSION    \"{VERSION}\"\n",
        encoding="utf-8")
    rows = [", ".join(f"0x{b:02x}" for b in tfl[i:i + 16]) for i in range(0, len(tfl), 16)]
    (out / "model_int8_data.h").write_text(   # aligned attribute works in both C and C++ with GCC (ESP-IDF)
        f"// EdgeSentinel INT8 model {VERSION} (PROVISIONAL). Generated by ML/scripts/make_handoff.py.\n"
        f"#pragma once\n#include <stdint.h>\n\n"
        f"static const unsigned char g_edgesentinel_model[] __attribute__((aligned(16))) = {{\n  "
        + ",\n  ".join(rows) + f"\n}};\nstatic const unsigned int g_edgesentinel_model_len = {len(tfl)};\n",
        encoding="utf-8")

    (out / "HANDOFF.md").write_text(f"""# EdgeSentinel model hand-off {VERSION} - PROVISIONAL

Created {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC. **Provisional:** the threshold and possibly the training data
will change after the normal-traffic capture. The file layout and the pipeline below will not.
{"" if VERSION == "v1.0-rc1" else chr(10) + "**Drop-in replacement for v1.0-rc1:** same files, same pipeline, same 24 inputs. Only the model array, mean/std, quantization constants, threshold and golden vectors change. Re-run both acceptance checks below." + chr(10)}
## Files
| File | What it is |
|---|---|
| `model_int8_data.h` | the model (16-byte aligned C array, C and C++), {io['model_bytes']:,} bytes, ops: {', '.join(io['tflm_ops'])} |
| `edgesentinel_model_io.h` | mean/std per input, int8 scale/zero point, threshold |
| `golden_vectors.h` / `.csv` | {n} test flows with every intermediate value |

## Per flow, at export time (feature_spec_v1.yaml)
1. Take the 12 raw fields in spec order: {', '.join(raw)}.
2. Transform to 24 floats: `log1p` (float32 `log1pf`) for the 7 counts/durations; dst port -> 3 one-hot
   buckets (0-1023, 1024-49151, 49152-65535, inclusive); each TCP flags byte -> 6 bits FIN, SYN, RST, PSH, ACK, URG
   (1.0/0.0); TCP windows -> `x / 65535.0f`.
3. Standardise: `xs[i] = (x[i] - es_mean[i]) / es_std[i]`.
4. Quantise: `q[i] = clamp(lroundf(xs[i] / ES_INPUT_SCALE) + ES_INPUT_ZERO_POINT, -128, 127)`.
5. Run the model (int8 in, int8 out). **Attack if `out > ES_THRESHOLD_INT8`.** Optional score: `logit = (out - ES_OUTPUT_ZERO_POINT) * ES_OUTPUT_SCALE`.

Ops to register in the TFLM op resolver: {', '.join(io['tflm_ops'])}. Tensor arena: start at 8 KB and read
`arena_used_bytes()`; it should need far less.

## Verification (acceptance criteria)
1. **Model only:** feed `es_golden_q[i]` -> output equals `es_golden_out[i]` for all {n} rows (exact).
2. **Full pipeline:** feed `es_golden_raw[i]` through steps 2-4 -> every `q` within +/-1 of `es_golden_q[i]`,
   and the Attack decision matches for all rows.
3. Report: latency per inference (us), arena bytes used, flash size of the model.
""", encoding="utf-8")

    print(f"{n} golden vectors ({len(EDGE_CASES)} edge cases); decisions:")
    print(gv.groupby("case")["attack"].mean().to_string())
    print(f"\nWrote {sorted(p.name for p in out.iterdir())} to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
