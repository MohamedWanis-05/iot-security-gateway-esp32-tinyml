#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define FLOW_CAPACITY 128
/* Timeouts inferred from NF-ToN-IoT-v3 (feature_spec_v1.yaml): max inter-arrival
 * time ~60 s, max FLOW_DURATION_MILLISECONDS 120,999 ms. */
#define FLOW_IDLE_MS 60000
#define FLOW_ACTIVE_MS 120000
/* A TCP flow with FIN seen in both directions is exported after this much silence,
 * so the closing ACK still belongs to it. Check against nProbe on a pcap. */
#define FLOW_FIN_GRACE_MS 1000

/* Packet times are kept in microseconds; the exported durations are milliseconds,
 * rounded the way NF-ToN-IoT-v3 does (checked on a ToN-IoT pcap with
 * tools/flow_replay/compare_with_dataset.py):
 *   DURATION_IN / DURATION_OUT:  floor(span_us / 1000), 0 for a single packet
 *   FLOW_DURATION_MILLISECONDS:  the same, but never below 1 (a single-packet flow is 1) */
/* NUM_PKTS_UP_TO_128_BYTES ... NUM_PKTS_1024_TO_1514_BYTES, by IPv4 Total Length */
#define FLOW_LEN_BUCKETS 5

typedef struct {
    uint32_t src_ip, dst_ip;
    uint16_t src_port, dst_port;
    uint8_t protocol;
} flow_key_t;

typedef struct {
    flow_key_t key;
    uint64_t time_us;
    uint16_t ip_length, tcp_window;
    uint8_t tcp_flags, ttl;
} packet_metadata_t;

typedef struct {
    uint64_t bytes, packets;
    uint64_t first_us, last_us;     /* DURATION_IN / DURATION_OUT */
    uint16_t max_window;
    uint8_t tcp_flags;
} flow_direction_t;

typedef struct {
    bool used;
    flow_key_t key;
    uint64_t first_us, last_us;
    uint16_t min_ip, max_ip;
    uint8_t min_ttl, max_ttl;
    uint32_t len_buckets[FLOW_LEN_BUCKETS];
    flow_direction_t forward, reverse;
} packet_flow_t;

typedef struct {
    packet_flow_t entries[FLOW_CAPACITY];
} flow_table_t;

typedef void (*flow_emit_fn)(const packet_flow_t *flow);

/* CSV header and row shared by the firmware (packet_capture.c) and tools/flow_replay,
 * so both always print the same columns in the same order. */
extern const char FLOW_CSV_COLUMNS[];
int flow_format_csv(const packet_flow_t *flow, char *buffer, size_t size);


bool packet_parse(const uint8_t *frame, size_t length, packet_metadata_t *packet);
void flow_table_expire(flow_table_t *table, uint64_t now_us, flow_emit_fn emit);
void flow_table_update(flow_table_t *table, const packet_metadata_t *packet, flow_emit_fn emit);
