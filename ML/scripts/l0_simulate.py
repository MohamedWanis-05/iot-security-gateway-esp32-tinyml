"""Step 6.1/6.3: run the L0 reference engine on synthetic scenarios (before real captures exist).

For every scenario: which rules fire, how fast (ms after the attack starts at t = 10 s), and whether
normal traffic raises anything. Thresholds are the PROVISIONAL defaults in l0/engine.py (L0Config).

Run from the repo root with the venv active:
    python ML\\scripts\\l0_simulate.py
Writes ML/reports/16_l0_sim/.
"""
from __future__ import annotations

import ipaddress
import sys
import time
from collections import Counter

import pandas as pd

from edgesentinel_ml.config import load_paths
from edgesentinel_ml.l0.engine import L0Config, L0Engine
from edgesentinel_ml.l0.synth import SCENARIOS

ATTACK_START_MS = 10_000


def main() -> int:
    out = load_paths()["reports"] / "16_l0_sim"
    out.mkdir(parents=True, exist_ok=True)
    pd.set_option("display.width", 240, "display.max_columns", 30)
    print("Provisional thresholds:", {k: v for k, v in vars(L0Config()).items()})
    rows, all_alerts = [], []
    for name, (gen, is_attack, *over) in SCENARIOS.items():
        t0 = time.time()
        pkts = gen()
        eng = L0Engine(L0Config(**(over[0] if over else {})))
        alerts = [a for p in pkts for a in eng.process(p)]
        rules = Counter(a.rule for a in alerts)
        first = min((a.ts_ms for a in alerts if a.ts_ms >= ATTACK_START_MS), default=None)
        rows.append({
            "scenario": name, "attack": is_attack, "packets": len(pkts), "alerts": len(alerts),
            "rules_fired": ", ".join(f"{r} x{n}" for r, n in sorted(rules.items())) or "-",
            "ms_to_first_alert": (first - ATTACK_START_MS) if (is_attack and first is not None) else None,
            "result": ("DETECTED" if alerts else "MISSED") if is_attack else ("FALSE ALARM" if alerts else "quiet"),
            "src_evictions": eng.evictions, "sim_s": round(time.time() - t0, 1),
        })
        all_alerts += [{"scenario": name, **a._asdict(), "src": str(ipaddress.ip_address(a.src)),
                        "dst": str(ipaddress.ip_address(a.dst))} for a in alerts]
    res = pd.DataFrame(rows)
    print(); print(res.to_string(index=False))
    res.to_csv(out / "scenarios.csv", index=False)
    pd.DataFrame(all_alerts).to_csv(out / "alerts.csv", index=False)
    print(f"\nReports in {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
