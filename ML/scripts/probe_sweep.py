"""Step 5.3: which SYN-type flows does the INT8 model flag on its own? (read-only, synthetic flows)

Builds synthetic single-connection flows the way the ESP32 flow table would record them, scores them
with the provisional INT8 model (same pipeline as the hand-off), and shows what the model catches alone
and what L0 has to carry. Varies:
  - client window : 64 (hping3 default), 512, 1024 (nmap -sS), 5744 (lwIP / ESP32 default), 64240 (Linux/Windows)
  - SYN size (IP bytes): 40 (no options: hping3), 44 (MSS option: nmap), 60 (full options: OS connect())
  - server response:
      none            no reply (filtered port, or flood to a dead host)
      rst             closed port answers RST+ACK                    (nmap -sS / hping3 on a closed port)
      synack_rst      open port: SYN-ACK, then the client sends RST   (nmap -sS / hping3 on an open port)
      synack_retrans  open port, client never answers: 6 SYN-ACKs over ~31 s (hping3 --rand-source flood)
      syn_retry       client retries its SYN 3 times over 3 s, no reply (normal device, server down)
  - destination port: 22, 80, 8080, 50000 (one per bucket plus common services)

Run from the repo root with the venv active:
    python ML\\scripts\\probe_sweep.py
Writes ML/reports/15_probe_sweep/.
"""
from __future__ import annotations

import itertools
import os
import sys

os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")

import numpy as np
import pandas as pd
import yaml

from edgesentinel_ml.config import ML_ROOT, load_paths
from edgesentinel_ml.features.spec import load_spec, raw_columns, transform

WINDOWS = [64, 512, 1024, 5744, 64240]
SYN_SIZES = [40, 44, 60]
PORTS = [22, 80, 8080, 50000]
RESPONSES = ["none", "rst", "synack_rst", "synack_retrans", "syn_retry"]
SYN, RST, ACK = 0x02, 0x04, 0x10


def flow(resp: str, win: int, size: int, port: int) -> dict:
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


def main() -> int:
    paths = load_paths()
    src = paths["models"] / "mlp_v1_int8"
    out = paths["reports"] / "15_probe_sweep"
    out.mkdir(parents=True, exist_ok=True)
    pd.set_option("display.width", 240, "display.max_columns", 30)
    io = yaml.safe_load((src / "model_io_int8.yaml").read_text(encoding="utf-8"))
    spec = load_spec(ML_ROOT / io["spec_file"])
    raw = raw_columns(spec)
    mean = np.array([d["mean"] for d in io["inputs"]], dtype=np.float32)
    std = np.array([d["std"] for d in io["inputs"]], dtype=np.float32)
    s_in, z_in = io["input_quantization"]["scale"], io["input_quantization"]["zero_point"]
    s_out, z_out = io["output_quantization"]["scale"], io["output_quantization"]["zero_point"]
    thr_q = int(io["thresholds"][io["default_threshold"]]["int8_output_gt"])

    grid = list(itertools.product(RESPONSES, WINDOWS, SYN_SIZES, PORTS))
    df = pd.DataFrame([{"response": r, "window": w, "syn_bytes": s, "port": p, **flow(r, w, s, p)}
                       for r, w, s, p in grid])
    X = transform(df[raw].astype("int64"), spec)[0]
    q = np.clip(np.round(((X - mean) / std) / s_in) + z_in, -128, 127).astype(np.int8)
    it = interpreter((src / "model_int8.tflite").read_bytes())
    i_in, i_out = it.get_input_details()[0]["index"], it.get_output_details()[0]["index"]
    outq = []
    for row in q:
        it.set_tensor(i_in, row[None, :]); it.invoke()
        outq.append(int(it.get_tensor(i_out)[0, 0]))
    df["out_int8"] = outq
    df["logit"] = ((df["out_int8"] - z_out) * s_out).round(2)
    df["attack"] = df["out_int8"] > thr_q
    df.to_csv(out / "probe_sweep.csv", index=False)

    print(f"{len(df)} synthetic flows; threshold int8 > {thr_q}\n")
    print("Share flagged as Attack, by response x client window (over SYN sizes and ports):")
    print(df.pivot_table(index="response", columns="window", values="attack", aggfunc="mean").round(2).to_string())
    print("\nBy response x SYN size:")
    print(df.pivot_table(index="response", columns="syn_bytes", values="attack", aggfunc="mean").round(2).to_string())
    print("\nBy response x port:")
    print(df.pivot_table(index="response", columns="port", values="attack", aggfunc="mean").round(2).to_string())
    print("\nTool-like cases:")
    cases = {
        "nmap -sS, closed port (win 1024, 44 B, RST)": ("rst", 1024, 44),
        "nmap -sS, open port (SYN-ACK, client RST)": ("synack_rst", 1024, 44),
        "nmap -sS, filtered (no reply)": ("none", 1024, 44),
        "hping3 -S, closed port (win 64, 40 B, RST)": ("rst", 64, 40),
        "hping3 -S, open port": ("synack_rst", 64, 40),
        "hping3 --rand-source flood, open port": ("synack_retrans", 64, 40),
        "Linux client, refused (win 64240, 60 B, RST)": ("rst", 64240, 60),
        "Linux client, server down (3 SYN retries)": ("syn_retry", 64240, 60),
        "ESP32 device, server down (win 5744, 44 B)": ("syn_retry", 5744, 44),
    }
    rows = []
    for name, (r, w, s) in cases.items():
        d = df[(df.response == r) & (df.window == w) & (df.syn_bytes == s)]
        rows.append({"case": name, "flagged_ports": f"{int(d.attack.sum())}/{len(d)}",
                     "logit_min": d.logit.min(), "logit_max": d.logit.max()})
    t = pd.DataFrame(rows)
    print(t.to_string(index=False))
    t.to_csv(out / "tool_cases.csv", index=False)
    print(f"\nReports in {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
