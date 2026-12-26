# ESP32-S3 Gateway Firmware

This ESP-IDF firmware runs the IoT gateway on an ESP32-S3 with Wi-Fi and
W5500 Ethernet.

## Functionality

- Starts UDP port 5005 and TCP port 5006 on the available interfaces.
- Logs socket-level statistics and the Week 2 baseline through the local servers.
- Captures IPv4 TCP, UDP and ICMP packets at the W5500 interface for
  bidirectional flow extraction.

## Build and Flash

```bash
idf.py set-target esp32s3
idf.py build
idf.py -p PORT flash monitor
```

Replace `PORT` with the board's serial port, such as `COM5` on Windows.
See the [W5500 pin definitions](main/eth_manager.c) for the Ethernet wiring.

## Ethernet flow extraction

The W5500 capture path observes IPv4 TCP, UDP and ICMP in both directions
(ICMP flows have both ports 0). Look for
`FLOW_COLUMNS` in the serial monitor for the column order and `FLOW_CSV` for
completed flows. A row is emitted after 60 seconds of inactivity, at the
120-second active timeout, on TCP reset, 1 second after a TCP close with FIN
seen in both directions, or when the 128-entry table fills. The timeouts come
from ML/configs/feature_spec_v1.yaml.

To check both directions, connect a wired host to the gateway and open a TCP
connection to `192.168.50.1:5006`. Send a short message, close the connection,
and check for nonzero packet counts in both directions after the idle timeout.

The columns are defined in one place, `FLOW_CSV_COLUMNS` and
`flow_format_csv()` in `main/flow_table.c`, which `tools/flow_replay` also uses
to run the same code on a pcap file on a PC. Besides the counts, sizes and rates,
each row has TCP_FLAGS, SERVER_TCP_FLAGS, TCP_WIN_MAX_OUT, DURATION_IN,
DURATION_OUT (last minus first packet time in each direction), MIN_TTL, MAX_TTL
and the five NUM_PKTS_* packet-size counters. LONGEST_FLOW_PKT and
SHORTEST_FLOW_PKT currently repeat MAX_IP_PKT_LEN and MIN_IP_PKT_LEN.

The byte counters, packet size extrema and packet-size counters use IPv4 Total
Length. Packet times are kept in microseconds (esp_timer); durations are exported in
milliseconds as NF-ToN-IoT-v3 does: DURATION_IN/OUT are floor(span / 1 ms), and
FLOW_DURATION_MILLISECONDS is the same but never below 1 (a single-packet flow is 1). Rates use the
whole observed flow duration, with zero for a zero-duration flow. These are
firmware definitions. Compare the output against the NF-ToN-IoT-v2 exporter
on the same capture before using it with a trained model.
