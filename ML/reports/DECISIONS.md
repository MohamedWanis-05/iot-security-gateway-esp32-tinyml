# ML decision log - EdgeSentinel v0.1

What was decided, when, why, what was rejected, and where the evidence is.
Owner: Zahraa (ML). Dates are UTC. Paths are relative to `ML/reports/`.

Last updated: 27 Dec 2026 (D19, D20 added).

Status legend: **Decided** = chosen by Zahraa · **Superseded** = replaced by a later decision · **Inferred** = deduced from data, not yet confirmed · ⚠ = evidence was only printed to the console, or lives in a git-ignored folder (see the end of this file).

| # | Date | Decision | Status |
|---|------|----------|--------|
| D1 | 14 Dec | Python 3.14, venv outside the repo | Decided |
| D2 | 14 Dec | Per-class, time-ordered 70/15/15 split; also report "novel" rows | Decided |
| D3 | 14 Dec | nProbe flow timeouts: 120 s active, 60 s idle | **Inferred** |
| D4 | 14 Dec | Relabel 7.31 M nmap SYN probes from Benign to Attack (scanning) | Decided |
| D5 | 14 Dec | Drop exactly redundant columns (TCP_FLAGS, MAX_IP_PKT_LEN, MIN_IP_PKT_LEN) | Decided |
| D6 | 14 Dec | Reduced "core" feature set kept provisional until 4 checks pass | Decided |
| D7 | 14 Dec | Flag background DNS in attack classes as `dns_noise` (exclude, don't relabel; keep mitm) | Decided |
| D8 | 14 Dec | Freeze model features: core 12 raw / 24 inputs, drop IAT (spec v1.0) | Decided |
| D9 | 14 Dec | Small MLP (32-16, 1,345 params) instead of a tree model or a wider MLP | Decided |
| D10 | 15 Dec | Operating point: 1% false-positive rate on clean validation | Decided |
| D11 | 15 Dec | Test split untouched until after INT8; scored once, float + INT8 together | Decided |
| D12 | 14 Dec | L0 rules owned by ML; firmware hooks reserved now, rules after Layer 1 works | Decided |
| D13 | 15 Dec | Publish via branch `ml/v1-pipeline` + pull request, not by rewriting `main` | Decided |
| D14 | 22 Dec | Check that the float results are genuine and hold outside ToN-IoT before quantization | Decided |
| D15 | 22 Dec | Passive monitoring through a port-mirroring switch instead of AP + NAT | Decided |
| D16 | 22 Dec | INT8 waits for the BoT-IoT and ESP32 capture results | Superseded by D17 |
| D17 | 25 Dec | INT8 built ahead of the captures, as a provisional hand-off (v1.0-rc1) | Decided |
| D18 | 25 Dec | L0 rules started before Layer 1 runs on the device (changes the timing in D12) | Decided |
| D19 | 27 Dec | Add L0 rule R8: UDP flood sent out by a protected device | Decided |
| D20 | 27 Dec | Model v1.1 replaces v1.0: benign flows from 21 real IoT devices added to training (hand-off v1.1-rc1) | Decided |

---

## D1 - Python 3.14, venv outside the repo (14 Dec)
- **Decision:** one venv at `F:\venvs\edgesentinel-ml` (Python 3.14), recreated from `ML/requirements.txt` / `requirements-lock.txt`; `ML/` installed as an editable package (`pyproject.toml`).
- **Why:** 3.14 was the only Python installed, and TF 2.22, scikit-learn, pyarrow and LiteRT all ship cp314 Windows wheels (checked on PyPI, 14 Dec), so a second Python only adds setup time. A venv outside the repo keeps installed packages out of Git and out of the project tree.
- **Rejected:** Python 3.11 side-by-side (no benefit, more setup); `.venv` inside `ML/` (clutters the repo, easy to commit by mistake).
- **Evidence:** `../requirements.txt`, `../requirements-lock.txt`, `../pyproject.toml`. ⚠ The `check_env.py` result was console only.

## D2 - Per-class, time-ordered 70/15/15 split (14 Dec, step 2.3)
- **Decision:** group rows by attack class, and benign by UTC day; sort each group by `FLOW_START_MILLISECONDS`; first 70% train, next 15% val, last 15% test. Stored as the `split` column of `flows_v1.parquet`. Metrics are also reported on "novel" val rows (feature vector never seen in train).
- **Why:** each attack class was recorded in its own time window (e.g. scanning 23-24 Apr, xss 27 Apr, mitm 29 Apr). A random split leaks neighbouring flows of the same attack session; a plain chronological split puts whole classes only in test. 85% of val/test rows have an exact feature twin in train, so the "novel" view shows performance on unseen vectors.
- **Rejected:** random stratified split (optimistic leakage); global chronological split (ransomware, backdoor and mitm never in train).
- **Evidence:** `02_validation/class_time_ranges.csv`, `02_validation/daily_counts.csv`, `04_dataset_v1/split_counts.csv`, `04_dataset_v1/split_times.csv`, `04_dataset_v1/split_overlap.csv`.

## D3 - Flow timeouts 120 s active / 60 s idle (14 Dec, step 1.4) - INFERRED
- **Decision (working assumption):** the dataset was exported by nProbe with about 120 s active and 60 s idle timeouts; the firmware should match. Written in `../configs/feature_spec_v1.yaml` (`flow_definition`).
- **Why:** max `FLOW_DURATION_MILLISECONDS` = 120,999 ms and max inter-arrival time about 60,000 ms.
- **Not confirmed:** this is a deduction from the data. Embedded's firmware currently uses 30 s idle (their progress report says that matches nProbe defaults). It stays open until the planned same-pcap comparison (ESP32 vs nProbe) or nProbe documentation settles it.
- **Evidence:** `02_validation/column_profile.csv` (max values).
- **Update (25 Dec):** the firmware on `main` now uses 60 s idle / 120 s active and cites this spec (pull request 5, 16 Dec). The values themselves are still inferred: the same-pcap comparison against nProbe is still needed.

## D4 - Relabel nmap SYN probes as Attack / scanning (14 Dec, Zahraa 20:07, steps 2.1-2.3)
- **Decision:** rows with Label 0, TCP, IN_PKTS 1, OUT_PKTS <= 1, CLIENT_TCP_FLAGS 2 (SYN only), (window, bytes) in {(1024,44), (2048,40), (4096,48)} from attacker IPs 192.168.1.30/.31/.32 are relabelled Attack / scanning: **7,306,907 rows**. Original labels kept; new columns `label_v1`, `attack_v1`, `relabelled`.
- **Why:** these are nmap probe signatures sent by attacker machines (.32 alone probed all 65,536 ports). Labelled Benign, they would teach the model "nmap = normal" and break the live nmap demo. They were also the biggest label conflicts limiting the separability ceiling.
- **Rejected:** keep labels (teaches the wrong thing); drop the rows (loses the scanning examples; kept as a later sensitivity check).
- **Evidence:** `03_spec_analysis/ceilings.csv`, `03_spec_analysis/top_conflicts_spec_v0.csv`, `03_spec_analysis/label_audit/attacker_ips.csv`, `03_spec_analysis/label_audit/benign_from_attacker_ips.json`, `03_spec_analysis/label_audit/probes_*.csv`, `04_dataset_v1/relabel_summary.json`. Metrics are also reported excluding relabelled rows (`excl_relabelled`).

## D5 - Drop exactly redundant columns (14 Dec, step 2.4)
- **Decision:** exclude `TCP_FLAGS` (= CLIENT_TCP_FLAGS OR SERVER_TCP_FLAGS in 100% of rows), `MAX_IP_PKT_LEN` (= LONGEST_FLOW_PKT in 100%) and `MIN_IP_PKT_LEN` (= SHORTEST_FLOW_PKT if there is a reply, else 0, in 100%). Also excluded from the start: IPs, source port, TTLs, timestamps (shortcuts or testbed identity), L7/DNS/FTP fields (payload parsing), retransmissions (needs TCP sequence tracking), ICMP type (no ceiling gain).
- **Why:** duplicates add firmware work and no information; the others either let the model memorise the testbed or are too costly on the ESP32.
- **Evidence:** reasons per column in `../configs/feature_spec_v1.yaml` (`excluded`). ⚠ The 100% equality checks (`check_spec_assumptions.py`) were console only.

## D6 - Core feature set kept provisional (14 Dec, Zahraa 21:23, step 3.2)
- **Decision:** the HGB ablation suggested a reduced set (TCP flags, dst-port bucket, volume, durations, TCP window). It was kept **provisional** until: (1) MLP ablation at matched FPR, (2) per-class recall check (ransomware, mitm), (3) Embedded cost estimates, (4) L0 does not need the dropped fields.
- **Why:** one model type on one sample is not enough to freeze a firmware contract.
- **Outcome:** (1) and (2) done in steps 3.3-3.5 and 3.10; (4) closed by design in D12; (3) answered by D8 (IAT gives no measurable gain, so its cost no longer matters).
- **Evidence:** `06_feature_ablation/ablation.csv`.

## D7 - `dns_noise` flag: exclude background DNS in attack classes, keep mitm (14 Dec, Zahraa 22:51, steps 3.6-3.9)
- **Decision:** `dns_noise = label_v1 = 1 AND PROTOCOL = 17 AND L4_DST_PORT = 53 AND attack_v1 != 'mitm'` (**1,454,120 rows**). Flagged rows are excluded from training and from the headline metrics; results "with DNS" are reported too. No row deleted or relabelled.
- **Why:** the MLP-HGB gap (2.6 pts) was almost all xss, and the missed "xss" flows were plain DNS lookups to the gateway resolver 192.168.1.1. In xss, ddos, dos, injection, scanning and password, 99.7-99.99% of UDP/53 flows match ordinary benign DNS patterns, and the same attacker hosts' DNS is labelled benign at other times, so the label only reflects the time window. mitm DNS matches benign patterns only 19% (multi-packet, large responses: consistent with DNS spoofing), so it stays labelled attack.
- **Rejected:** keep as is (unlearnable noise; the model would also alert on normal DNS); relabel to benign (unproven); feed raw port / exact bytes so the model memorises them (does not transfer, adds firmware inputs).
- **Result:** on clean labels MLP 0.9853 vs HGB 0.9856 recall at 1% FPR (gap closed); 0% of flagged DNS scored as attack.
- **Evidence:** `08_gap_diagnosis/per_class_hgb_vs_mlp.csv`, `08_gap_diagnosis/xss_missed_top_vectors.csv`, `09_dns_audit/port53_by_class.csv`, `09_dns_audit/dns_by_class.csv`, `09_dns_audit/dns_noise_flag_counts.csv`, `10_clean_compare/summary.csv`, `10_clean_compare/per_class_clean.csv`. Code: `../src/edgesentinel_ml/data/dns_flag.py`.

## D8 - Freeze core 12 raw features / 24 inputs, drop IAT (14 Dec, Zahraa 23:25, steps 3.10-3.11)
- **Decision:** `../configs/feature_spec_v1.yaml` (spec 1.0): IN/OUT bytes and packets, flow duration, DURATION_IN/OUT, dst-port bucket (3), client/server TCP flag bits (12), TCP window max in/out. Feature list and transforms frozen; flow-definition values still need Embedded's confirmation (D3).
- **Why (clean labels, 3 seeds, recall at 1% FPR):** all 32 features 0.9849; core 0.9882 (seed spread 0.46 pt); core + IAT 0.9897. IAT adds 0.15 pt, inside seed noise, and does not help mitm (~0.55) or ransomware (~0.4). Fewer inputs = less firmware work and a smaller model.
- **Rejected:** core + IAT (8 per-direction timing stats, real firmware cost, no measurable gain); all 32 features (rates, size buckets, min/max add nothing).
- **Evidence:** `07_mlp_ablation/clean/summary.csv`, `07_mlp_ablation/clean/per_class_at_fpr1.csv`; earlier `07_mlp_ablation/` runs (noisy labels) agree. Check: `../scripts/check_spec_v1.py` (v1 inputs identical to the tested core set). ⚠ Seed means and per-class seed spreads were printed tables; `summary.csv` holds the per-seed rows they come from.

## D9 - Small MLP 32-16 instead of trees or a wider MLP (14-15 Dec, steps 3.1-3.6, 4.1)
- **Decision:** Dense 24-32-16-1 (ReLU, sigmoid), 1,345 parameters, balanced class weights, early stopping on a 10% train holdout. Final model trained on all 16.4 M clean train rows, 3 seeds, the best val seed kept (seeds 0.9855 / 0.9855 / 0.9851).
- **Why:** the brief targets an INT8 model on TFLite Micro; Dense layers are fully supported. Once labels were cleaned, the MLP matches HGB (0.9853 vs 0.9856), so a tree brings no accuracy gain. Wider nets (64-32, 128-64) did not help, and training on 16 M rows matched 3 M samples.
- **Rejected:** HistGradientBoosting / depth-10 tree (no gain after cleaning, outside the TFLM toolchain); wider MLP (no gain, more flash/RAM).
- **Evidence:** `05_baselines/results.csv`, `05_baselines/per_class_detection_rate.csv`, `07_mlp_ablation/wide64/summary.csv`, `07_mlp_ablation/wide128/summary.csv`, `10_clean_compare/summary.csv`, `11_final_model/seeds.csv` and `11_final_model/model_io.yaml`.

## D10 - Operating point: 1% FPR (15 Dec, step 4.1)
- **Decision:** the alert threshold is set so that 1% of clean-validation benign flows are flagged. The 0.5% threshold is stored as an alternative.
- **Why:** at 1% FPR recall is 0.9855 with 0.994 precision. At 0.5% xss falls from 0.997 to 0.62 and ransomware from 0.31 to 0.07: many attack scores sit just above the 1% threshold. Thresholds are compared at matched FPR, never at 0.5 probability.
- **Caveat:** 1% of benign flows is still many alerts on a busy network; L0 rules and dashboard cool-downs handle volume. Will be re-checked on INT8 and in the lab.
- **Evidence:** `11_final_model/val_per_class.csv` (both thresholds) and `11_final_model/model_io.yaml` (`thresholds`, `val_metrics`).

## D11 - Test split held back until after INT8 (15 Dec)
- **Decision:** no model was scored on `split == test`. It will be scored once, on the float and INT8 models together, after the INT8 conversion, and nothing is tuned after that.
- **Why:** features, relabel, DNS flag, network size, seed and threshold were all chosen on validation. Using test for any of them would make the final number optimistic (test-set leakage). The deployed model is INT8, so the official number should come from it.
- **Evidence:** protocol decision; every script loads only `train`/`val` (`load_split`). The test run will write its own report folder.

## D12 - L0 rule layer: hooks now, rules later (14 Dec, Zahraa 23:44-23:49)
- **Decision:** L0 is part of the ML work. `../configs/l0_spec.yaml` reserves the firmware hooks for the 17 Dec freeze: a per-packet callback (both directions, before NAT; header fields only) and a 64-entry x 96 B per-source counter table (~6 KB). Rules, window lengths and thresholds are built only after Layer 1 (the model) works on the device.
- **Why:** adding a per-packet hook or table after the freeze would mean late firmware rework; rule tuning needs lab captures, so deferring it costs nothing. L0 uses only the flow key, timestamps and v1 fields, which closes freeze check (4) of D6.
- **Rejected:** putting L0 counters in the model feature spec (mixes two layers, breaks the frozen 24-input contract); deferring everything (risk of firmware rework close to the 30 Dec end-to-end milestone).
- **Evidence:** `../configs/l0_spec.yaml`.
- **Update (22 Dec):** the "before NAT" hook described here is spec v0.1. Spec v0.2 replaces it for the mirroring switch, see D15.

## D13 - Branch + pull request instead of rewriting `main` (15 Dec)
- **Decision:** the new ML pipeline replaces the old ML prototype files on branch `ml/v1-pipeline`, merged into `main` by a reviewed pull request. Only `ML/` is staged; `firmware/` and `main` are untouched; no force-push.
- **Why:** it is the team's shared repository; a PR keeps history, lets a teammate review, and can be reverted.
- **Rejected:** deleting and re-uploading on `main` (loses history, can break teammates' work).
- **Evidence:** the PR on GitHub. Data (`ML/data/`), `ML/artifacts/` and `ML/experiments/` stay out of Git (`.gitignore`).

## D14 - Check the float results before quantization (22 Dec, Zahraa 13:19, steps 4.2-4.5b)
- **Decision:** before INT8 and deployment, test whether the 98.55% validation recall is genuine and whether it holds on other traffic. The test split stays sealed (D11): these checks use validation data, retrained copies and external data only.
- **Why:** 88.9% of clean validation rows have an exact 24-input twin in train, and most benign traffic in ToN-IoT comes from machines that also attack, so one validation number is not enough evidence.
- **What the checks showed:**

| Check | Result |
|---|---|
| Unseen input vectors (4.2) | attack recall 0.968 (0.988 on seen vectors); benign FPR 0.063 (0.004 on seen vectors) |
| Who the false alarms are (4.2, 4.2b) | about 77% come from 4 attacker machines (.30, .31, .32, .35); likely mislabelled attack traffic, not proven. Machines that never attack: FPR 0.26%, 1.05% on unseen vectors (76k rows, mostly servers and containers) |
| Attack class removed from training (4.3) | recall when unseen: password 0.82, injection 0.80, backdoor 0.38, scanning 0.35, ransomware 0.28, mitm 0.26, ddos 0.23, xss 0.09, dos 0.01 (one run per class) |
| NF-BoT-IoT-v3 (4.5, 4.5b) | recall 0.55, benign FPR 0.56. UDP attacks 0% flagged, TCP attacks 96.9%. About 97% of the false alarms come from 4 hosts that also send attacks; the remaining 14.5k benign rows have about 5.6% FPR |
| NF-UNSW-NB15-v3 (external test by a teammate, 21 Dec) | recall 0.476, FPR 0.097, ROC-AUC 0.645 |

- **What follows from it:**
  - The model recognises attack types it was trained on. It is not a zero-day detector and does not transfer to the two other datasets tested.
  - UDP floods are a blind spot: clean training data has 3,906 UDP attack rows against 11.6 M TCP. L0's UDP rate rule has to catch them.
  - SYN-only flows are always flagged in BoT-IoT benign traffic, so refused or unanswered connections may cause false alarms on real devices. The lab capture of normal traffic has to measure this.
- **Limits:** the suspected mislabelled hosts in both datasets are not proven. The 0.27% FPR without the 4 hosts is not a headline number, because those hosts were picked for having the most false alarms.
- **Evidence:** `11_reality_check/`, `12_leave_one_class_out/leave_one_class_out.csv`, `14_cross_dataset/NF-BoT-IoT-v3/`, `12_external/`. Scripts: `../scripts/reality_check.py`, `fp_breakdown.py`, `leave_one_class_out.py`, `cross_dataset.py`, `cross_dataset_diag.py`, `eval_external.py`.

## D15 - Passive port-mirroring switch instead of AP + NAT (22 Dec, Zahraa 14:22, step 4.6)
- **Decision:** a switch copies the IoT device's traffic to the ESP32's W5500 port. The gateway monitors and alerts; it cannot block. The switch arrived on 25 Dec.
- **Why:** the AP + NAT path was not ready.
- **Effect on ML:** the 12 model features do not change, because they are defined by client and server. `../configs/l0_spec.yaml` moves to v0.2: direction comes from a configured protected subnet, a per-destination table (16 x 64 B) is added for floods with random sources, and dropped frames are counted. Total L0 memory is about 7.2 KB.
- **Risks:** mirroring the uplink as well as the device port would duplicate every frame. Frames dropped during floods make flows look smaller than they are.
- **Evidence:** `../configs/l0_spec.yaml` (change list at the top; open questions for Embedded and Networks).

## D16 - INT8 waits for BoT-IoT and the ESP32 captures (22 Dec, Zahraa 13:55) - SUPERSEDED BY D17
- **Decision:** no INT8 conversion until both results are in, even if the 24 Dec hand-off slips.
- **Why:** either result could have forced a change to the model.
- **Rejected at the time:** converting in parallel (the ML recommendation, because the conversion is cheap to repeat).

## D17 - Provisional INT8 build and hand-off v1.0-rc1 (25 Dec, steps 5.1-5.3)
- **Decision:** Zahraa ran INT8 on 25 Dec, after BoT-IoT but before the ESP32 captures. The package is marked **PROVISIONAL**: the threshold, and possibly the training data, may change after the capture of normal traffic. The file layout and processing steps are meant to stay.
- **Why:** Embedded can integrate now and swap the headers later.
- **Result (clean validation, each model at its own 1% FPR threshold):** INT8 recall 0.9897 against 0.9855 float. The gain is a threshold rounding effect, not a better model. No class loses more than about 0.2 pt. The variant with a logit output was kept: 4,888 bytes, `FULLY_CONNECTED` only.
- **Hand-off:** the model header, the constants header, 34 golden vectors and `HANDOFF.md` with the acceptance checks.
- **Known limits (step 5.3, synthetic flows):** the client TCP window decides most results. SYN flows with window 64240 are never flagged. With window 5744 or less, no-reply and RST flows are always flagged. So `nmap -sS` is caught on closed and filtered ports and missed on open ones. A SYN flood on port 5006 (open on the ESP32) is missed, also with `--rand-source`, and depends on L0. A refused connection from an ESP32 device would be a false alarm.
- **Evidence:** `../artifacts/models/mlp_v1_int8/summary_float_int8.csv` and `compare_float_int8.csv`, `../artifacts/deploy/v1.0-rc1/`, `15_probe_sweep/`. Scripts: `../scripts/quantize_int8.py`, `make_handoff.py`, `probe_sweep.py`.

---

## D18 - L0 rules start before Layer 1 runs on the device (25 Dec, Zahraa 16:25 UTC, steps 6.1-6.3)
- **Decision:** write and test the L0 rules on the PC now. D12 had them wait until Layer 1 works on the device; the rest of D12 stands.
- **Why:** the model misses floods on open ports and UDP floods (D14, D17), so L0 has to carry them, and waiting left little time before the 30 Dec end-to-end run.
- **Built:** 7 rate and fan-out rules in a Python reference engine, a pcap replay tool, and a C version for the ESP32 (`../configs/l0_spec.yaml` v0.2.3).
- **Result (simulated traffic only):** normal IoT and laptop traffic raise no alert. The fast port scan, ping sweep, SYN floods and UDP flood are detected in under 0.2 s. The C engine raises the same alerts as Python on all 10 scenarios.
- **Provisional:** all thresholds, until they are tuned on real mirror-port captures.
- **Known limits:** a slow scan (one probe every 400 ms) is missed. During a random-source flood the per-source rules are blind. A device that has not sent anything is only watched if its IP is in `protected_devices`.
- **Evidence:** `16_l0_sim/`, `17_l0_pcap/`, `../artifacts/deploy/l0-v0.2.3/`. Scripts: `../scripts/l0_simulate.py`, `l0_replay_pcap.py`, `make_l0_c_vectors.py`.

## D19 - L0 rule R8 for outbound UDP floods (27 Dec, Zahraa 08:34 UTC, step 7.3)
- **Decision:** add `R8_src_udp_flood`: alert when a protected device sends UDP to addresses outside the subnet at >= 500 packets/s (provisional). L0 spec v0.2.4.
- **Why:** in the public IoT-23 Mirai capture 34-1, the infected device's outbound UDP flood (about 2,300 packets/s) raised no alert, because R5 only watches traffic towards protected devices.
- **Result on real IoT-23 captures:** the Mirai UDP flood now raises R8, and its SYN floods still raise R3. Philips Hue, Amazon Echo and Somfy door lock (about 51 h of normal traffic) raise no L0 alert. The C engine raises the same alerts as Python on all 11 simulated scenarios.
- **Known limit:** an outbound UDP flood to random ports is reported as a port scan (R1).
- **Evidence:** `16_l0_sim/`, `../artifacts/deploy/l0-v0.2.4/`. The IoT-23 results are not in this repo; `l0_replay_pcap.py` reproduces them from the public pcaps.

## D20 - Model v1.1 replaces v1.0: benign flows from real IoT devices in training (27 Dec, Zahraa 16:19 UTC, steps 7.2, 7.4-7.6)
- **Decision:** v1.1 (hand-off `v1.1-rc1`) replaces v1.0 on the ESP32. The v1.0 files and hand-off v1.0-rc1 stay in the repo, unchanged, for comparison.
- **Problem:** the v1.0 model flags normal traffic of real IoT devices: Philips Hue 48.9%, Amazon Echo 11-22%, Withings, iHome and SmartThings 20-66% of flows (public IoT-23 and UNSW 2016 captures, run through the firmware flow code `tools/flow_replay`).
- **Cause (step 7.2):** ToN-IoT's benign class has almost no real-device TCP traffic. The TCP window values of these devices (4015, 5744, 1403) have 0 training rows, while window 29200 (Kali) and 1024 (nmap) are mostly attack. Removing the window feature is worse: dos recall 0.978 -> 0.525, Hue still 49%, Echo 12.6% -> 23.8%. Rejected.
- **Fix:** add benign flows of 21 real devices (IoT-23: Hue, Echo, Somfy; UNSW 2016: 18 devices), resampled equally per device to 20% of the benign training rows. Spec v1 is unchanged (same 12 raw features, 24 inputs, 1% FPR on ToN-IoT clean val).
- **Held-out result (step 7.6, the number to report):** each device scored by a model that never saw it. Folds are grouped so that the same vendor/product (e.g. Echo in both datasets) and devices whose files share flows (Belkin x2 + Samsung SmartCam: 13k-41k identical flows) are always held out together: 21 devices, 14 groups, 3 folds. Mean false alarms 15.1% -> 2.6%, median 8.95% -> 0.09%, devices above 5%: 11 -> 4 (still high: Withings Aura 20.8%, UNSW Echo 14.3%, Hue 8.9%, Netatmo Welcome 5.1%). One seed, 3M-row sample.
- **Final v1.1 (step 7.5, all 21 devices, 3 seeds within 0.0002):** ToN-IoT clean val recall at 1% FPR float 0.9854 (v1.0 0.9855), INT8 0.9851. Per class (INT8): dos 0.963, scanning 0.975, injection 0.984, others >= 0.994; **mitm 0.405 and ransomware 0.233 are lower than v1.0** (tiny classes, a few hundred val rows; both were already weak). xss at 0.5% FPR improves (0.62 -> 0.72 INT8).
- **Tool cases (step 5.3 probes):** nmap -sS closed / filtered and hping3 closed still caught; the ESP32 "server down" false alarm is gone. SYN to an open port is still missed by the model, so L0 (R3/R4) carries it.
- **INT8:** logit variant, 4,888 B. Input quantization (0.0392764, -59), output (0.250295, 52); thresholds and standardization in `edgesentinel_model_io.h`. **All model headers change together; do not mix with v1.0-rc1 files.** 76 golden vectors: the 34 kinds of row in v1.0-rc1 (incl. 8 edge cases) + 2 per IoT device (42); the 8 edge-case decisions are the same as v1.0-rc1 and all `iot_` rows are benign.
- **Limits:** the 21 devices are a convenience sample (2016-2019 consumer devices, not our lab devices); the seen-device check after training (<= 2.3%) is not evidence. Device CSVs are not in the repo (public sources: IoT-23 v2 at mcfp.felk.cvut.cz, UNSW IoT traces 2016 at iotanalytics.unsw.edu.au, converted with `tools/flow_replay` at 7afa303).
- **Evidence:** `19_window_diagnostic/`, `20_iot_benign/` (grouped folds), `21_final_model_v1.1/`, `../artifacts/models/mlp_v1.1_int8/`, `../artifacts/deploy/v1.1-rc1/`. Scripts: `../scripts/window_diagnostic.py`, `iot_benign_experiment.py`, `train_final_mlp.py --iot`, `quantize_int8.py --src`, `make_handoff.py --version`.

---

## Still open (not decided)
1. **Lab normal traffic.** Check v1.1 false alarms on our own lab capture of normal traffic when it exists (D20); recalibrate the threshold only if needed.
2. **L0 thresholds.** To be tuned on real captures, together with the slow-scan limit (D18).
3. **Test split.** Still unused (D11). To be scored once, on float and INT8 together, on v1.1 (D20), when no more model changes are planned.

---

## Evidence that needs a check before the report
1. **Git-ignored artifacts.** Done for the float model: `seeds.csv`, `val_per_class.csv` and `model_io.yaml` are in `11_final_model/`. The small INT8 files, the hand-off package and `model.keras` are added to Git explicitly (`git add -f`); the rest of `ML/artifacts/` stays ignored.
2. ⚠ **Console-only results:** `check_env.py` (D1), `check_spec_assumptions.py` 100% equality checks (D5), seed-mean and per-class seed-spread tables (D8, derivable from `summary.csv`). Recommendation: paste the console outputs you still have into `reports/console_logs.md`, or re-run and save them.
3. **Reports in the branch:** done, `ML/reports/` 01 to 11 are on `main`.
4. **D3 is not confirmed** until Embedded's same-pcap comparison against nProbe.
