"""Feature groups of the spec, used for ablation (what does each group buy us?)."""
from __future__ import annotations

import copy

GROUPS: dict[str, list[str]] = {
    "volume": ["IN_BYTES", "IN_PKTS", "OUT_BYTES", "OUT_PKTS"],
    "durations": ["FLOW_DURATION_MILLISECONDS", "DURATION_IN", "DURATION_OUT"],
    "protocol": ["PROTOCOL"],
    "dst_port_bucket": ["L4_DST_PORT"],
    "tcp_flags": ["CLIENT_TCP_FLAGS", "SERVER_TCP_FLAGS"],
    "tcp_window": ["TCP_WIN_MAX_IN", "TCP_WIN_MAX_OUT"],
    "pkt_min_max": ["LONGEST_FLOW_PKT", "SHORTEST_FLOW_PKT"],
    "size_buckets": ["NUM_PKTS_UP_TO_128_BYTES", "NUM_PKTS_128_TO_256_BYTES", "NUM_PKTS_256_TO_512_BYTES",
                     "NUM_PKTS_512_TO_1024_BYTES", "NUM_PKTS_1024_TO_1514_BYTES"],
    "rates": ["SRC_TO_DST_SECOND_BYTES", "DST_TO_SRC_SECOND_BYTES",
              "SRC_TO_DST_AVG_THROUGHPUT", "DST_TO_SRC_AVG_THROUGHPUT"],
    "iat": [f"{d}_IAT_{s}" for d in ("SRC_TO_DST", "DST_TO_SRC") for s in ("MIN", "MAX", "AVG", "STDDEV")],
}

# Provisional reduced set (step 3.2, decided provisional 2026-12-14): kept groups.
CORE = ["tcp_flags", "dst_port_bucket", "volume", "durations", "tcp_window"]


def subset_spec(spec: dict, drop: list[str]) -> dict:
    """Copy of the spec without the named raw features."""
    out = copy.deepcopy(spec)
    out["features"] = [f for f in out["features"] if f["name"] not in set(drop)]
    return out


def keep_groups(spec: dict, groups: list[str]) -> dict:
    keep = {c for g in groups for c in GROUPS[g]}
    return subset_spec(spec, [f["name"] for f in spec["features"] if f["name"] not in keep])


def variants(spec: dict) -> dict[str, dict]:
    """full, full minus each group, and a 'firmware-light' set with no new work for Embedded."""
    names = {f["name"] for f in spec["features"]}
    unknown = sorted(n for g in GROUPS.values() for n in g if n not in names)
    if unknown:
        raise ValueError(f"Groups name features missing from the spec: {unknown}")
    v = {"full": spec}
    for g, cols in GROUPS.items():
        v[f"minus_{g}"] = subset_spec(spec, cols)
    v["light_no_rates_iat_buckets"] = subset_spec(spec, GROUPS["rates"] + GROUPS["iat"] + GROUPS["size_buckets"])
    return v


def mlp_variants(spec: dict) -> dict[str, dict]:
    """Variants for the MLP check of the provisional reduced set."""
    return {
        "full": spec,
        "core": keep_groups(spec, CORE),
        "core+iat": keep_groups(spec, CORE + ["iat"]),
        "core+protocol+pkt_min_max": keep_groups(spec, CORE + ["protocol", "pkt_min_max"]),
        "core+size_buckets+rates": keep_groups(spec, CORE + ["size_buckets", "rates"]),
        "core+protocol+pkt_min_max+iat": keep_groups(spec, CORE + ["protocol", "pkt_min_max", "iat"]),
    }
