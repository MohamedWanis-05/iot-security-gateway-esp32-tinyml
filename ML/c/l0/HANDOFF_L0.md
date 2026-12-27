# EdgeSentinel L0 rule engine: hand-off to Embedded (l0_spec v0.2.4-draft)

From the ML owner. The engine is final in structure; **thresholds are PROVISIONAL** and will be retuned
from mirror-port pcaps. Tuning changes only `l0_config_t` values, never the code.

## Files
| File | What |
|---|---|
| `l0_engine.h / .c` | the engine: C99, integer-only, no heap, no floats. `sizeof(l0_engine_t)` = 6,468 B (no pointers or 64-bit fields, so the same on ESP32) |
| `l0_selftest.c` + `l0_golden.h` | on-device self-test, 2 scenarios (nmap -sS, ping sweep) with expected alerts |
| `test_l0_host.c` + `vectors/` | PC parity test over all 11 synthetic scenarios |

## Integration
1. One static `l0_engine_t` in internal RAM; at boot `l0_config_default(&cfg)`, set
   `protected_net/protected_mask` to the lab subnet, add the IoT device IP(s) to `protected_devices`
   (they are then tracked even if they never send), `l0_init(&eng, &cfg)`.
2. Call `l0_process()` for **every IPv4 packet seen on the mirror port, both directions**, from the same
   task that parses packets (the 32 B packet record already has every field). Host byte order IPs,
   `ts_ms` = ms since boot, non-decreasing. `ip_len` = IPv4 total length; `dst_port` = 0 for ICMP.
3. Each returned `l0_alert_t` goes on the alert path with `layer = L0`, `l0_rule_name(rule)`, src, dst,
   value, threshold, and the current `frames_dropped` counter.
4. Only call it once per frame: if the gateway's own TX is also mirrored, do not feed it twice.

## Acceptance
- PC: `gcc -std=c99 -O2 -Wall -Wextra l0_engine.c test_l0_host.c -o test_l0_host` then
  `./test_l0_host vectors/<scenario>` for all 11 scenarios: **ALL PASS** (every alert identical).
- ESP32: call `l0_selftest()` at boot: both scenarios **PASS**.
- Timing: `l0_process()` must handle the observed packet rate (target >= 3,000 packets/s) without
  raising `frames_dropped`; please report the measured average time per call.
- Live: nmap -sS against the device -> `R1_port_scan`; hping3 -S --flood -> `R3` (one source) or `R4`
  (--rand-source); hping3 --udp --flood -> `R5`; a protected device flooding UDP outward -> `R8`; 10 min of normal traffic -> no L0 alert.

## Known limits (documented, not bugs)
- Slow scans (one probe per >= 400 ms) stay under the 1 s window.
- During a --rand-source flood the 64-entry source table churns, so R1-R3 are blind; R4/R7 detect.
- A UDP flood with random destination ports is reported as `R1_port_scan` (it crosses 20 distinct ports
  before 500 packets/s); a flood on fixed ports is `R5` (inbound) or `R8` (outbound).
- `ts_ms` wrap after 49.7 days is not handled.
