"""Compare flow_replay output on an original ToN-IoT pcap with the NF-ToN-IoT-v3 rows
that nProbe produced from the same traffic.

NF-ToN-IoT-v3 was made by running nProbe on the ToN-IoT pcaps, and it keeps
IPV4_SRC_ADDR, IPV4_DST_ADDR and FLOW_START_MILLISECONDS for every flow. So the
rows for a given pcap can be found again and compared, flow by flow, with what the
firmware flow code makes of the same packets. This checks the firmware against the
values the model was trained on, without needing nProbe.

Usage:
    ./flow_replay toniot_part.pcap > esp32_flows.csv
    python3 compare_with_dataset.py esp32_flows.csv NF-ToN-IoT-v3.csv [-o out_prefix]

The dataset may be the CSV or a Parquet copy. Needs: pip install duckdb pandas

Steps:
  1. Read the ESP32 flows and the capture's time span (first and last flow times).
  2. Pull from the dataset only the rows in that time span that involve the same IPs
     (DuckDB scans the 27.5 M rows without loading them; saved as <out>_slice.csv).
  3. Match flows by 5-tuple (either direction) and start time (within --tol ms).
  4. Compare every column the two have in common.

Flows that start or end within --edge ms of the capture's ends are reported apart:
nProbe read the pcaps as one continuous stream, so a flow cut by the end of this
file is longer in the dataset than in a single-file replay.

Outputs: <out>_columns.csv (per column: compared, equal, % equal, median diff),
<out>_diffs.csv (every differing value), <out>_unmatched.csv (flows found by only
one side), and a summary on stdout.
"""
import argparse
import sys

import duckdb
import pandas as pd

KEY = ["IPV4_SRC_ADDR", "IPV4_DST_ADDR", "L4_SRC_PORT", "L4_DST_PORT", "PROTOCOL"]
TIME = ["FLOW_START_MILLISECONDS", "FLOW_END_MILLISECONDS"]
SWAP = [("IN_BYTES", "OUT_BYTES"), ("IN_PKTS", "OUT_PKTS"),
        ("SRC_TO_DST_SECOND_BYTES", "DST_TO_SRC_SECOND_BYTES"),
        ("SRC_TO_DST_AVG_THROUGHPUT", "DST_TO_SRC_AVG_THROUGHPUT"),
        ("DURATION_IN", "DURATION_OUT"), ("CLIENT_TCP_FLAGS", "SERVER_TCP_FLAGS"),
        ("TCP_WIN_MAX_IN", "TCP_WIN_MAX_OUT")]
SPEC_V1 = ["IN_BYTES", "IN_PKTS", "OUT_BYTES", "OUT_PKTS", "FLOW_DURATION_MILLISECONDS",
           "DURATION_IN", "DURATION_OUT", "L4_DST_PORT", "CLIENT_TCP_FLAGS",
           "SERVER_TCP_FLAGS", "TCP_WIN_MAX_IN", "TCP_WIN_MAX_OUT"]


def load_slice(dataset, esp, margin_ms, out):
    t0 = int(esp["FLOW_START_MILLISECONDS"].min()) - margin_ms
    t1 = int(esp["_END"].max()) + margin_ms
    ips = sorted(set(esp["IPV4_SRC_ADDR"]) | set(esp["IPV4_DST_ADDR"]))
    reader = "read_parquet" if dataset.lower().endswith(".parquet") else "read_csv_auto"
    con = duckdb.connect()
    con.register("ips", pd.DataFrame({"ip": ips}))
    sql = f"""
        SELECT * FROM {reader}('{dataset}')
        WHERE FLOW_START_MILLISECONDS BETWEEN {t0} AND {t1}
          AND (IPV4_SRC_ADDR IN (SELECT ip FROM ips) OR IPV4_DST_ADDR IN (SELECT ip FROM ips))
    """
    print(f"scanning {dataset} for {len(ips)} IPs between {t0} and {t1} ...", file=sys.stderr)
    ds = con.execute(sql).df()
    ds.to_csv(f"{out}_slice.csv", index=False)
    return ds


def canon(df):
    """Direction-free flow key. ICMP is matched on addresses only, because nProbe may
    put the ICMP type/code in L4_DST_PORT while the firmware writes 0."""
    p = df["PROTOCOL"].astype(int).tolist()
    sp = [0 if q == 1 else int(x) for x, q in zip(df["L4_SRC_PORT"], p)]
    dp = [0 if q == 1 else int(x) for x, q in zip(df["L4_DST_PORT"], p)]
    a = list(zip(df["IPV4_SRC_ADDR"].astype(str), sp))
    b = list(zip(df["IPV4_DST_ADDR"].astype(str), dp))
    return [(min(x, y), max(x, y), q) for x, y, q in zip(a, b, p)]


def match(esp, ds, tol):
    """Pair flows with the same 5-tuple, in start-time order, within tol ms."""
    esp = esp.assign(_k=canon(esp)).sort_values("FLOW_START_MILLISECONDS")
    ds = ds.assign(_k=canon(ds)).sort_values("FLOW_START_MILLISECONDS")
    groups = {k: g for k, g in ds.groupby("_k", sort=False)}
    pairs, used = [], set()
    for k, eg in esp.groupby("_k", sort=False):
        dg = groups.get(k)
        if dg is None:
            continue
        cand = list(dg.iterrows())
        for ei, e in eg.iterrows():
            best, best_dt = None, None
            for di, d in cand:
                if di in used:
                    continue
                dt = abs(int(d["FLOW_START_MILLISECONDS"]) - int(e["FLOW_START_MILLISECONDS"]))
                if dt <= tol and (best_dt is None or dt < best_dt):
                    best, best_dt = di, dt
            if best is not None:
                used.add(best)
                pairs.append((ei, best, best_dt))
    return esp, ds, pairs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("esp32", help="flow_replay output")
    ap.add_argument("dataset", help="NF-ToN-IoT-v3 CSV or Parquet")
    ap.add_argument("-o", "--out", default="dataset_cmp")
    ap.add_argument("--tol", type=int, default=1000, help="start-time tolerance, ms")
    ap.add_argument("--edge", type=int, default=120000,
                    help="flows this close to the capture ends are reported apart, ms")
    args = ap.parse_args()

    esp = pd.read_csv(args.esp32)
    esp["_END"] = esp["FLOW_START_MILLISECONDS"] + esp["FLOW_DURATION_MILLISECONDS"]
    span0, span1 = esp["FLOW_START_MILLISECONDS"].min(), esp["_END"].max()
    esp["_edge"] = (esp["FLOW_START_MILLISECONDS"] < span0 + args.edge) | (esp["_END"] > span1 - args.edge)

    ds = load_slice(args.dataset, esp, args.edge, args.out)
    esp, ds, pairs = match(esp, ds, args.tol)

    common = [c for c in esp.columns if c in ds.columns and c not in KEY + TIME
              and not c.startswith("_") and not c.endswith("_US")
              and pd.api.types.is_numeric_dtype(esp[c])
              and pd.api.types.is_numeric_dtype(ds[c])]
    common = ["L4_DST_PORT"] + common      # in the flow key, but also a model input
    diffs, stats = [], {c: [0, 0, []] for c in common}   # compared, equal, |diff| list
    n_rev = n_edge = 0
    has_us = "FIRST_US" in esp.columns
    rules = {
        "ms stamps, then subtract (old firmware)": lambda a, b: b // 1000 - a // 1000,
        "floor(span_us / 1000)": lambda a, b: (b - a) // 1000,
        "round(span_us / 1000)": lambda a, b: (b - a + 500) // 1000,
        "ceil(span_us / 1000)": lambda a, b: (b - a + 999) // 1000,
        "floor, at least 1 if span > 0": lambda a, b: 0 if b == a else max(1, (b - a) // 1000),
        "floor, at least 1 (single packet too)": lambda a, b: max(1, (b - a) // 1000),
    }
    spans = {"FLOW_DURATION_MILLISECONDS": ("FIRST_US", "LAST_US"),
             "DURATION_IN": ("IN_FIRST_US", "IN_LAST_US"),
             "DURATION_OUT": ("OUT_FIRST_US", "OUT_LAST_US")}
    rule_hits = {(r, c): 0 for r in rules for c in spans}
    rule_n = 0
    for ei, di, dt in pairs:
        e, d = esp.loc[ei], ds.loc[di].copy()
        if int(e["PROTOCOL"]) == 1:
            rev = str(d["IPV4_SRC_ADDR"]) != str(e["IPV4_SRC_ADDR"])
        else:
            rev = (str(d["IPV4_SRC_ADDR"]) != str(e["IPV4_SRC_ADDR"])
                   or int(d["L4_SRC_PORT"]) != int(e["L4_SRC_PORT"]))
        if rev:
            n_rev += 1
            if int(e["PROTOCOL"]) != 1:
                d["L4_SRC_PORT"], d["L4_DST_PORT"] = d["L4_DST_PORT"], d["L4_SRC_PORT"]
            for x, y in SWAP:
                if x in d and y in d:
                    d[x], d[y] = d[y], d[x]
        if e["_edge"]:
            n_edge += 1
            continue
        if has_us:
            rule_n += 1
            for c, (fa, fb) in spans.items():
                a, b = int(e[fa]), int(e[fb])
                for r, f in rules.items():
                    rule_hits[(r, c)] += int(f(a, b) == int(d[c]))
        for c in common:
            ev, dv = float(e[c]), float(d[c])
            st = stats[c]
            st[0] += 1
            if ev == dv:
                st[1] += 1
            else:
                st[2].append(abs(ev - dv))
                diffs.append({"flow": f'{e["IPV4_SRC_ADDR"]}:{e["L4_SRC_PORT"]}->'
                                      f'{e["IPV4_DST_ADDR"]}:{e["L4_DST_PORT"]}/{e["PROTOCOL"]}',
                              "start_ms": int(e["FLOW_START_MILLISECONDS"]), "start_dt_ms": dt,
                              "reversed": int(rev), "column": c, "dataset": d[c], "esp32": e[c]})

    rows = []
    for c in common:
        n, eq, ad = stats[c]
        rows.append({"column": c, "in_spec_v1": c in SPEC_V1, "compared": n, "equal": eq,
                     "pct_equal": round(100 * eq / n, 2) if n else None,
                     "median_abs_diff": float(pd.Series(ad).median()) if ad else 0})
    cols = pd.DataFrame(rows).sort_values(["in_spec_v1", "pct_equal"], ascending=[False, True])
    cols.to_csv(f"{args.out}_columns.csv", index=False)
    pd.DataFrame(diffs).to_csv(f"{args.out}_diffs.csv", index=False)

    matched_e = {p[0] for p in pairs}
    matched_d = {p[1] for p in pairs}
    only_e = esp.loc[[i for i in esp.index if i not in matched_e]].assign(side="esp32_only")
    only_d = ds.loc[[i for i in ds.index if i not in matched_d]].assign(side="dataset_only")
    keep = KEY + ["FLOW_START_MILLISECONDS", "FLOW_DURATION_MILLISECONDS", "IN_PKTS", "OUT_PKTS",
                  "side"]
    unmatched = pd.concat([only_e, only_d])
    unmatched[[c for c in keep if c in unmatched.columns]].to_csv(f"{args.out}_unmatched.csv",
                                                                  index=False)

    print(f"ESP32 flows: {len(esp)}, dataset rows in window: {len(ds)}")
    print(f"matched: {len(pairs)} (reversed direction: {n_rev}, near capture ends, not scored: {n_edge})")
    print(f"only ESP32: {len(only_e)}, only dataset: {len(only_d)}  "
          f"(dataset-only rows near the window ends are expected)")
    print()
    print(cols.to_string(index=False))
    if has_us and rule_n:
        print(f"\nduration rule check on {rule_n} matched flows (% equal to the dataset):")
        print(f"{'rule':42}" + "".join(f"{c[:14]:>16}" for c in spans))
        for r in rules:
            print(f"{r:42}" + "".join(f"{100 * rule_hits[(r, c)] / rule_n:16.2f}" for c in spans))
    print(f"\nfiles: {args.out}_columns.csv, {args.out}_diffs.csv, "
          f"{args.out}_unmatched.csv, {args.out}_slice.csv")


if __name__ == "__main__":
    main()
