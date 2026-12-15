# ML decision log - EdgeSentinel v0.1

What was decided, when, why, what was rejected, and where the evidence is.
Owner: Zahraa (ML). Dates are UTC. Paths are relative to `ML/reports/`.

Status legend: **Decided** = chosen by Zahraa · **Inferred** = deduced from data, not yet confirmed · ⚠ = evidence was only printed to the console, or lives in a git-ignored folder (see the end of this file).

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
- **Evidence:** `05_baselines/results.csv`, `05_baselines/per_class_detection_rate.csv`, `07_mlp_ablation/wide64/summary.csv`, `07_mlp_ablation/wide128/summary.csv`, `10_clean_compare/summary.csv`, ⚠ `../artifacts/models/mlp_v1_float/seeds.csv` and `model_io.yaml`.

## D10 - Operating point: 1% FPR (15 Dec, step 4.1)
- **Decision:** the alert threshold is set so that 1% of clean-validation benign flows are flagged. The 0.5% threshold is stored as an alternative.
- **Why:** at 1% FPR recall is 0.9855 with 0.994 precision. At 0.5% xss falls from 0.997 to 0.62 and ransomware from 0.31 to 0.07: many attack scores sit just above the 1% threshold. Thresholds are compared at matched FPR, never at 0.5 probability.
- **Caveat:** 1% of benign flows is still many alerts on a busy network; L0 rules and dashboard cool-downs handle volume. Will be re-checked on INT8 and in the lab.
- **Evidence:** ⚠ `../artifacts/models/mlp_v1_float/val_per_class.csv` (both thresholds) and `model_io.yaml` (`thresholds`, `val_metrics`).

## D11 - Test split held back until after INT8 (15 Dec)
- **Decision:** no model was scored on `split == test`. It will be scored once, on the float and INT8 models together, after the INT8 conversion, and nothing is tuned after that.
- **Why:** features, relabel, DNS flag, network size, seed and threshold were all chosen on validation. Using test for any of them would make the final number optimistic (test-set leakage). The deployed model is INT8, so the official number should come from it.
- **Evidence:** protocol decision; every script loads only `train`/`val` (`load_split`). The test run will write its own report folder.

## D12 - L0 rule layer: hooks now, rules later (14 Dec, Zahraa 23:44-23:49)
- **Decision:** L0 is part of the ML work. `../configs/l0_spec.yaml` reserves the firmware hooks for the 17 Dec freeze: a per-packet callback (both directions, before NAT; header fields only) and a 64-entry x 96 B per-source counter table (~6 KB). Rules, window lengths and thresholds are built only after Layer 1 (the model) works on the device.
- **Why:** adding a per-packet hook or table after the freeze would mean late firmware rework; rule tuning needs lab captures, so deferring it costs nothing. L0 uses only the flow key, timestamps and v1 fields, which closes freeze check (4) of D6.
- **Rejected:** putting L0 counters in the model feature spec (mixes two layers, breaks the frozen 24-input contract); deferring everything (risk of firmware rework close to the 30 Dec end-to-end milestone).
- **Evidence:** `../configs/l0_spec.yaml`.

## D13 - Branch + pull request instead of rewriting `main` (15 Dec)
- **Decision:** the new ML pipeline replaces the old ML prototype files on branch `ml/v1-pipeline`, merged into `main` by a reviewed pull request. Only `ML/` is staged; `firmware/` and `main` are untouched; no force-push.
- **Why:** it is the team's shared repository; a PR keeps history, lets a teammate review, and can be reverted.
- **Rejected:** deleting and re-uploading on `main` (loses history, can break teammates' work).
- **Evidence:** the PR on GitHub. Data (`ML/data/`), `ML/artifacts/` and `ML/experiments/` stay out of Git (`.gitignore`).

---

## Evidence that needs a check before the report
1. ⚠ **Git-ignored artifacts.** `ML/artifacts/` is in `.gitignore`, so `mlp_v1_float/seeds.csv`, `val_per_class.csv` and `model_io.yaml` (D9, D10) exist only on the PC. Recommendation: copy those three small files into `reports/11_final_model/` and commit them there.
2. ⚠ **Console-only results:** `check_env.py` (D1), `check_spec_assumptions.py` 100% equality checks (D5), seed-mean and per-class seed-spread tables (D8, derivable from `summary.csv`). Recommendation: paste the console outputs you still have into `reports/console_logs.md`, or re-run and save them.
3. **Reports in the branch:** confirm `ML/reports/` was included in the commit (`git ls-files ML/reports | Measure-Object`).
4. **D3 is not confirmed** until Embedded's same-pcap comparison against nProbe.
