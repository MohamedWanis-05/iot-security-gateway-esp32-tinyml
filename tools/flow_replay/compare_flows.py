"""Compare flow_replay output (ESP32 flow code) with an nProbe flow dump, flow by flow.

Usage:
    python compare_flows.py esp32_flows.csv nprobe_flows.txt [-o comparison.csv]

Both files need a header row with NetFlow field names. The delimiter is detected
(comma, '|', ';' or tab) and a leading '#' on the header is ignored, so the nProbe
text dump (-P dir --dump-format t) can be passed as it is. Each file needs
IPV4_SRC_ADDR, IPV4_DST_ADDR, L4_SRC_PORT, L4_DST_PORT and PROTOCOL so flows can be
matched; FLOW_START_MILLISECONDS is used, when both files have it, to pair flows
that share the same 5-tuple.

If nProbe chose the opposite client/server direction for a flow, the nProbe values
are swapped (IN<->OUT, SRC_TO_DST<->DST_TO_SRC, DURATION_IN<->DURATION_OUT) before
comparing, and the row is marked reversed=1.

Output: one row per (flow, column) with the nProbe value, the ESP32 value, the
difference and the relative difference; plus a per-column summary on stdout and
the flows found in only one file.
"""
import argparse
import csv
import sys
from collections import defaultdict

KEY = ["IPV4_SRC_ADDR", "IPV4_DST_ADDR", "L4_SRC_PORT", "L4_DST_PORT", "PROTOCOL"]
SWAP = [("IN_BYTES", "OUT_BYTES"), ("IN_PKTS", "OUT_PKTS"),
        ("SRC_TO_DST_SECOND_BYTES", "DST_TO_SRC_SECOND_BYTES"),
        ("SRC_TO_DST_AVG_THROUGHPUT", "DST_TO_SRC_AVG_THROUGHPUT"),
        ("DURATION_IN", "DURATION_OUT")]
SKIP = set(KEY) | {"FLOW_START_MILLISECONDS"}
REL_TOL = 0.01


def read_flows(path):
    with open(path, newline="", encoding="utf-8-sig") as f:
        lines = [ln for ln in f if ln.strip()]
    lines[0] = lines[0].lstrip("#").strip() + "\n"
    dialect = csv.Sniffer().sniff(lines[0], delimiters=",|;\t")
    rows = list(csv.DictReader(lines, dialect=dialect))
    rows = [{k.strip(): (v or "").strip() for k, v in r.items() if k} for r in rows]
    missing = [k for k in KEY if rows and k not in rows[0]]
    if missing:
        sys.exit(f"{path}: missing columns {missing}; add them to the export")
    return rows


def num(v):
    try:
        return float(v)
    except ValueError:
        return None


def canon(r):
    a = (r["IPV4_SRC_ADDR"], int(num(r["L4_SRC_PORT"])))
    b = (r["IPV4_DST_ADDR"], int(num(r["L4_DST_PORT"])))
    return (min(a, b), max(a, b), int(num(r["PROTOCOL"])))


def swapped(r):
    r = dict(r)
    for x, y in SWAP:
        if x in r and y in r:
            r[x], r[y] = r[y], r[x]
    return r


def group(rows):
    g = defaultdict(list)
    for r in rows:
        g[canon(r)].append(r)
    for v in g.values():
        if all("FLOW_START_MILLISECONDS" in r for r in v):
            v.sort(key=lambda r: num(r["FLOW_START_MILLISECONDS"]) or 0)
    return g


def label(r):
    return (f'{r["IPV4_SRC_ADDR"]}:{r["L4_SRC_PORT"]} -> '
            f'{r["IPV4_DST_ADDR"]}:{r["L4_DST_PORT"]} proto {r["PROTOCOL"]}')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("esp32")
    ap.add_argument("nprobe")
    ap.add_argument("-o", "--out", default="comparison.csv")
    args = ap.parse_args()

    esp, npb = group(read_flows(args.esp32)), group(read_flows(args.nprobe))
    out, only_esp, only_np = [], [], []
    stats = defaultdict(lambda: [0, 0])   # column -> [compared, mismatched]
    flow_id = 0

    for key in sorted(set(esp) | set(npb), key=str):
        e_list, n_list = esp.get(key, []), npb.get(key, [])
        for i in range(max(len(e_list), len(n_list))):
            if i >= len(n_list):
                only_esp.append(e_list[i]); continue
            if i >= len(e_list):
                only_np.append(n_list[i]); continue
            e, n = e_list[i], n_list[i]
            rev = n["IPV4_SRC_ADDR"] != e["IPV4_SRC_ADDR"] or n["L4_SRC_PORT"] != e["L4_SRC_PORT"]
            if rev:
                n = swapped(n)
            flow_id += 1
            for col in e:
                if col in SKIP or col not in n:
                    continue
                ev, nv = num(e[col]), num(n[col])
                if ev is None or nv is None:
                    continue
                diff = ev - nv
                rel = abs(diff) / abs(nv) if nv else (0.0 if ev == 0 else float("inf"))
                stats[col][0] += 1
                stats[col][1] += rel > REL_TOL
                out.append({"flow_id": flow_id, "flow": label(e), "reversed": int(rev),
                            "column": col, "nprobe": n[col], "esp32": e[col],
                            "diff": f"{diff:g}", "rel_diff": f"{rel:.4g}"})

    with open(args.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["flow_id", "flow", "reversed", "column",
                                          "nprobe", "esp32", "diff", "rel_diff"])
        w.writeheader()
        w.writerows(out)

    print(f"matched flows: {flow_id}, only in ESP32: {len(only_esp)}, only in nProbe: {len(only_np)}")
    print(f"\n{'column':30} {'compared':>8} {'differ >1%':>10}")
    for col, (c, m) in stats.items():
        print(f"{col:30} {c:8} {m:10}")
    for name, lst in (("only in ESP32", only_esp), ("only in nProbe", only_np)):
        if lst:
            print(f"\n{name}:")
            for r in lst:
                print("  " + label(r))
    print(f"\nper-flow table written to {args.out}")


if __name__ == "__main__":
    main()
