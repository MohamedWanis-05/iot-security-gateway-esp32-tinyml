# 02 Data validation (generated)

Source: `nf_ton_iot_v3.parquet`, 27,520,260 rows, 55 columns. Runtime 113 s.

## Columns with issues

| column | nulls | distinct | min | max | negatives | max_is_sentinel | constant |
|---|---|---|---|---|---|---|---|
| L4_SRC_PORT | 0 | 65536 | 0.0 | 65535.0 | 0.0 | 2^16-1 | False |
| L4_DST_PORT | 0 | 65536 | 0.0 | 65535.0 | 0.0 | 2^16-1 | False |
| TCP_WIN_MAX_IN | 0 | 14384 | 0.0 | 65535.0 | 0.0 | 2^16-1 | False |
| TCP_WIN_MAX_OUT | 0 | 1939 | 0.0 | 65535.0 | 0.0 | 2^16-1 | False |
| DNS_QUERY_ID | 0 | 65536 | 0.0 | 65535.0 | 0.0 | 2^16-1 | False |

## Consistency rules

| rule | benign_rows | attack_rows | total_rows | pct_of_all |
|---|---|---|---|---|
| zero_out_pkts | 10381807 | 1456375 | 11838182 | 43.0162 |
| src_iat_avg_outside_min_max | 30962 | 118268 | 149230 | 0.5423 |
| size_buckets_ne_in_plus_out_pkts | 79028 | 69642 | 148670 | 0.5402 |
| in_bytes_lt_20_per_pkt | 19161 | 34037 | 53198 | 0.1933 |
| size_buckets_eq_in_pkts_only | 540 | 0 | 540 | 0.002 |
| out_bytes_lt_20_per_pkt | 65 | 0 | 65 | 0.0002 |
| end_before_start | 0 | 0 | 0 | 0.0 |
| zero_in_pkts | 0 | 0 | 0 | 0.0 |
| duration_ne_end_minus_start_gt1ms | 0 | 0 | 0 | 0.0 |
| longest_pkt_lt_shortest | 0 | 0 | 0 | 0.0 |
| duration_in_gt_flow_duration | 0 | 0 | 0 | 0.0 |
| duration_out_gt_flow_duration | 0 | 0 | 0 | 0.0 |
| min_ip_len_gt_max | 0 | 0 | 0 | 0.0 |
| tcp_flags_on_non_tcp | 0 | 0 | 0 | 0.0 |
| src_iat_max_lt_min | 0 | 0 | 0 | 0.0 |
| dst_iat_max_lt_min | 0 | 0 | 0 | 0.0 |
| label_attack_mismatch | 0 | 0 | 0 | 0.0 |

## Time range per class

| attack | count | first_utc | last_utc |
|---|---|---|---|
| Benign | 16792214 | 2019-04-23 14:09:50.618000+00:00 | 2019-04-29 14:45:55.177000+00:00 |
| scanning | 1358977 | 2019-04-23 14:09:50.618000+00:00 | 2019-04-24 07:06:37.647000+00:00 |
| dos | 203456 | 2019-04-24 18:13:42.297000+00:00 | 2019-04-25 02:50:20.576000+00:00 |
| injection | 381777 | 2019-04-25 05:49:22.186000+00:00 | 2019-04-25 10:14:18.788000+00:00 |
| ddos | 4141256 | 2019-04-25 14:48:47.370000+00:00 | 2019-04-26 05:01:10.995000+00:00 |
| password | 1594777 | 2019-04-26 13:45:49.635000+00:00 | 2019-04-27 03:47:44.675000+00:00 |
| xss | 2834435 | 2019-04-27 04:54:22.396000+00:00 | 2019-04-27 12:40:52.964000+00:00 |
| ransomware | 3971 | 2019-04-28 03:49:53.081000+00:00 | 2019-04-28 06:05:23.073000+00:00 |
| Backdoor | 203384 | 2019-04-28 07:29:59.094000+00:00 | 2019-04-29 09:45:32.443000+00:00 |
| mitm | 6013 | 2019-04-29 12:20:42.076000+00:00 | 2019-04-29 14:43:05.358000+00:00 |

## Duplicates

```
{
  "rows": 27520260,
  "exact_duplicate_rows_extra_copies": 1816137,
  "exact_duplicate_pct": 6.599,
  "distinct_feature_vectors": 7299522,
  "feature_duplicate_rows_extra_copies": 20220738,
  "feature_duplicate_pct": 73.476,
  "conflicting_feature_vectors": 208486,
  "rows_in_conflicting_vectors": 11718203,
  "rows_in_conflicting_vectors_pct": 42.58
}
```

| attack | rows | pct_rows_sharing_feature_vector | pct_rows_conflicting |
|---|---|---|---|
| Benign | 16792214 | 87.27 | 40.009 |
| ddos | 4141256 | 88.76 | 74.988 |
| xss | 2834435 | 14.22 | 2.094 |
| password | 1594777 | 61.06 | 33.257 |
| scanning | 1358977 | 94.71 | 94.152 |
| injection | 381777 | 10.04 | 4.464 |
| dos | 203456 | 3.54 | 2.43 |
| Backdoor | 203384 | 100.0 | 1.232 |
| mitm | 6013 | 31.52 | 3.625 |
| ransomware | 3971 | 35.68 | 8.94 |
