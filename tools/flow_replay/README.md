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

## 1. Build and run

```bash
cd tools/flow_replay
make
./flow_replay capture.pcap > esp32_flows.csv
```

The input must be classic pcap with Ethernet frames. Wireshark saves pcapng by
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
has duration 0 and all four rates 0. The ping is one ICMP flow with ports 0.
The UDP flow with a 45 s gap (port 50005) stays one flow of 45000 ms; the one
with a 70 s gap (port 50006) is split into two flows (idle timeout 60 s).

## Adding a column

Add it to `FLOW_CSV_COLUMNS` and `flow_format_csv()` in
`firmware/esp32s3_gateway/main/flow_table.c`. The device and `flow_replay` both pick
it up; nothing in this folder needs to change.
