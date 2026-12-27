# EdgeSentinel model hand-off v1.1-rc1 - PROVISIONAL

Created 2026-12-27 16:18 UTC. **Provisional:** the threshold and possibly the training data
will change after the normal-traffic capture. The file layout and the pipeline below will not.

**Drop-in replacement for v1.0-rc1:** same files, same pipeline, same 24 inputs. Only the model array, mean/std, quantization constants, threshold and golden vectors change. Re-run both acceptance checks below.

## Files
| File | What it is |
|---|---|
| `model_int8_data.h` | the model (16-byte aligned C array, C and C++), 4,888 bytes, ops: FULLY_CONNECTED |
| `edgesentinel_model_io.h` | mean/std per input, int8 scale/zero point, threshold |
| `golden_vectors.h` / `.csv` | 76 test flows with every intermediate value |

## Per flow, at export time (feature_spec_v1.yaml)
1. Take the 12 raw fields in spec order: IN_BYTES, IN_PKTS, OUT_BYTES, OUT_PKTS, FLOW_DURATION_MILLISECONDS, DURATION_IN, DURATION_OUT, L4_DST_PORT, CLIENT_TCP_FLAGS, SERVER_TCP_FLAGS, TCP_WIN_MAX_IN, TCP_WIN_MAX_OUT.
2. Transform to 24 floats: `log1p` (float32 `log1pf`) for the 7 counts/durations; dst port -> 3 one-hot
   buckets (0-1023, 1024-49151, 49152-65535, inclusive); each TCP flags byte -> 6 bits FIN, SYN, RST, PSH, ACK, URG
   (1.0/0.0); TCP windows -> `x / 65535.0f`.
3. Standardise: `xs[i] = (x[i] - es_mean[i]) / es_std[i]`.
4. Quantise: `q[i] = clamp(lroundf(xs[i] / ES_INPUT_SCALE) + ES_INPUT_ZERO_POINT, -128, 127)`.
5. Run the model (int8 in, int8 out). **Attack if `out > ES_THRESHOLD_INT8`.** Optional score: `logit = (out - ES_OUTPUT_ZERO_POINT) * ES_OUTPUT_SCALE`.

Ops to register in the TFLM op resolver: FULLY_CONNECTED. Tensor arena: start at 8 KB and read
`arena_used_bytes()`; it should need far less.

## Verification (acceptance criteria)
1. **Model only:** feed `es_golden_q[i]` -> output equals `es_golden_out[i]` for all 76 rows (exact).
2. **Full pipeline:** feed `es_golden_raw[i]` through steps 2-4 -> every `q` within +/-1 of `es_golden_q[i]`,
   and the Attack decision matches for all rows.
3. Report: latency per inference (us), arena bytes used, flash size of the model.
