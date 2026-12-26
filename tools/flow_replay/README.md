# flow_replay: ESP32 flow extraction on a PC, compared with nProbe

`flow_replay` compiles the gateway firmware's own `packet_parser.c` and `flow_table.c`
(unchanged, from `firmware/esp32s3_gateway/main/`) into a PC program that reads a pcap
file and prints one line per flow, with the same columns as the `FLOW_CSV` log on the
device: both call `flow_format_csv()` in `flow_table.c`. Running it and nProbe on the same pcap shows, column by column,
where the firmware's feature definitions differ from the ones behind NF-ToN-IoT-v2.

Why on a PC instead of replaying the pcap into the board: both tools see exactly the
same packets with exactly the same timestamps, so any difference comes from the
definitions, not from network timing. The board is then checked once against
`flow_replay` on live traffic.

## Files

| File | Purpose |
|---|---|
| `flow_replay.c` | pcap reader; links the firmware flow code and its CSV formatter |
| `Makefile` | builds `flow_replay` with gcc (Linux, WSL, or MinGW on Windows) |
| `make_test_pcap.py` | synthetic known-answer pcap (needs `pip install scapy`) |
| `compare_flows.py` | per-flow comparison with an nProbe dump (Python 3, no packages) |
| `compare_with_dataset.py` | per-flow comparison with the NF-ToN-IoT-v3 rows for an original ToN-IoT pcap (`pip install duckdb pandas`) |

## 1. Build and run

```bash
cd tools/flow_replay
make
./flow_replay capture.pcap > esp32_flows.csv
```

The input must be classic pcap with Ethernet frames, or Linux cooked capture
(SLL, link type 113, or SLL2, 276, as written by a capture on `any`); a cooked
header is replaced by an Ethernet header with the same EtherType before parsing.
The ToN-IoT pcaps are pcapng with SLL frames: convert them with `editcap` first. Wireshark saves pcapng by
default: use *File > Save As > Wireshark/tcpdump - pcap*, or
`editcap -F pcap in.pcapng out.pcap`. The program prints on stderr how many frames
`packet_parse` rejected (non-IPv4, protocols other than TCP/UDP/ICMP, fragments, truncated frames).

Flows still open at the end of the file are flushed, as nProbe does. Three columns
are added at the front so flows can be matched: `IPV4_SRC_ADDR`, `IPV4_DST_ADDR`,
`FLOW_START_MILLISECONDS`.

## 2. Run nProbe on the same pcap

Check the exact flags with `nprobe --help` for the installed version:

```bash
nprobe -i capture.pcap -n none -d 60 -t 120 \
  -T "%IPV4_SRC_ADDR %IPV4_DST_ADDR %FLOW_START_MILLISECONDS %L4_SRC_PORT %L4_DST_PORT \
      %PROTOCOL %IN_BYTES %IN_PKTS %OUT_BYTES %OUT_PKTS %FLOW_DURATION_MILLISECONDS \
      %DURATION_IN %DURATION_OUT %TCP_FLAGS %CLIENT_TCP_FLAGS %SERVER_TCP_FLAGS \
      %LONGEST_FLOW_PKT %SHORTEST_FLOW_PKT %MIN_IP_PKT_LEN %MAX_IP_PKT_LEN \
      %TCP_WIN_MAX_IN %TCP_WIN_MAX_OUT %MIN_TTL %MAX_TTL \
      %SRC_TO_DST_SECOND_BYTES %DST_TO_SRC_SECOND_BYTES \
      %SRC_TO_DST_AVG_THROUGHPUT %DST_TO_SRC_AVG_THROUGHPUT \
      %NUM_PKTS_UP_TO_128_BYTES %NUM_PKTS_128_TO_256_BYTES %NUM_PKTS_256_TO_512_BYTES \
      %NUM_PKTS_512_TO_1024_BYTES %NUM_PKTS_1024_TO_1514_BYTES" \
  -P nprobe_out/ --dump-format t
nprobe -v    # record the version and the full command line (ML report, request 7)
```

`-d 60 -t 120` match `FLOW_IDLE_MS` and `FLOW_ACTIVE_MS` in `flow_table.h`.

## 3. Compare

```bash
python compare_flows.py esp32_flows.csv nprobe_out/<dump file> -o comparison.csv
```

`comparison.csv` has one row per flow and column: nProbe value, ESP32 value,
difference, relative difference. Flows where nProbe picked the opposite client
direction are swapped before comparing and marked `reversed=1`. The summary on
stdout counts, per column, how many flows differ by more than 1%, and lists the
flows found by only one tool (for example IPv6 or fragmented packets, which the parser drops).

## Compare with the dataset itself (no nProbe needed)

NF-ToN-IoT-v3 was made by running nProbe on the original ToN-IoT pcaps, and each row
keeps `IPV4_SRC_ADDR`, `IPV4_DST_ADDR` and `FLOW_START_MILLISECONDS`. Replaying one of
those pcaps and matching its flows to the dataset rows compares the firmware directly
with the values the model was trained on. Recent nProbe versions also refuse to run
without a license.

1. Download one pcap from the ToN-IoT share (UNSW), folder
   `Raw_datasets/Network_dataset_pcaps`. A small one is enough.
2. Get the NF-ToN-IoT-v3 CSV (or a Parquet copy). v2 does not work: it has no
   flow start times.
3. Run:

```bash
./flow_replay toniot_part.pcap > esp32_flows.csv
python3 compare_with_dataset.py esp32_flows.csv /path/to/NF-ToN-IoT-v3.csv -o toniot_cmp
```

The script pulls only the dataset rows in the capture's time span that involve the
same IPs (saved as `toniot_cmp_slice.csv`), matches flows by 5-tuple in either
direction and start time (`--tol`, default 1000 ms), and writes, per column, how many
matched flows agree (`toniot_cmp_columns.csv`, spec v1 columns first), every
differing value (`toniot_cmp_diffs.csv`) and the flows found by one side only
(`toniot_cmp_unmatched.csv`). ICMP flows are matched on addresses only, so a
different `L4_DST_PORT` convention shows up as a column difference. Flows within
`--edge` ms (default 120 s) of the capture's ends are not scored, because nProbe read
the pcaps as one stream and a flow cut by the end of this file is longer in the
dataset.

`flow_replay` also prints each flow's first and last packet times in microseconds
(columns `FIRST_US` ... `OUT_LAST_US`). With them the script tries several ways of
turning a microsecond span into milliseconds and prints, for
`FLOW_DURATION_MILLISECONDS`, `DURATION_IN` and `DURATION_OUT`, how often each rule
gives the dataset's value. On `normal_scanning6.pcap` the dataset matches
floor(span / 1 ms) for DURATION_IN/OUT and the same with a minimum of 1 for
FLOW_DURATION_MILLISECONDS, which is what the firmware now does.

Many ESP32-only flows are expected with the ToN-IoT pcaps: they contain scans from
attacker hosts that NF-ToN-IoT-v3 does not include, so only the matched flows say
anything about the feature definitions.

## Known-answer test

```bash
python make_test_pcap.py test_flows.pcap
./flow_replay test_flows.pcap
```

Expected: 34 frames, 30 accepted, 4 rejected (1 IPv6, 3 fragments), 8 flows.
For the TCP session (port 40002): IN_BYTES 440 in 6 packets, OUT_BYTES 1120 in 3,
FLOW_DURATION_MILLISECONDS 104, DURATION_IN 104, DURATION_OUT 100,
CLIENT_TCP_FLAGS and SERVER_TCP_FLAGS 27 (FIN|SYN|PSH|ACK), TCP_WIN_MAX_OUT 65160,
MIN_TTL 64, MAX_TTL 128, packet-size buckets 7 / 1 / 0 / 0 / 1; it is exported
1 s after the closing ACK (FIN seen both ways). The 0.5 ms UDP flow (port 50001)
has FLOW_DURATION_MILLISECONDS 1 and DURATION_IN/OUT 0; every single-packet flow
has FLOW_DURATION_MILLISECONDS 1, as in the dataset. The ping is one ICMP flow with ports 0.
The UDP flow with a 45 s gap (port 50005) stays one flow of 45000 ms; the one
with a 70 s gap (port 50006) is split into two flows (idle timeout 60 s).

## Adding a column

Add it to `FLOW_CSV_COLUMNS` and `flow_format_csv()` in
`firmware/esp32s3_gateway/main/flow_table.c`. The device and `flow_replay` both pick
it up; nothing in this folder needs to change.
