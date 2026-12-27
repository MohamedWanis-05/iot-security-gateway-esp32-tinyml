/*
 * EdgeSentinel L0 rule engine (rate / fan-out rules), C99, integer-only, no heap.
 * Implements ML/configs/l0_spec.yaml v0.2.4. Reference implementation: ML/src/edgesentinel_ml/l0/engine.py;
 * this file must give the SAME alerts on the same packets (checked with test_l0_host.c + vectors).
 *
 * Usage:
 *   static l0_engine_t eng;            // ~7 KB, keep in internal RAM
 *   l0_config_t cfg; l0_config_default(&cfg);  // then change thresholds at runtime if needed
 *   l0_init(&eng, &cfg);
 *   per packet (both directions, from the mirror port):
 *     l0_alert_t out[2]; int n = l0_process(&eng, &pkt, out);   // 0..2 alerts
 *
 * Not thread-safe: call from one task. IPs are uint32 in host order (192.168.50.10 = 0xC0A8320A).
 * ts_ms must be non-decreasing (millis since boot); wrap after 49.7 days is not handled.
 */
#ifndef EDGESENTINEL_L0_ENGINE_H
#define EDGESENTINEL_L0_ENGINE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define L0_SPEC_VERSION "0.2.4-draft"
#define L0_SRC_ENTRIES 64
#define L0_DST_ENTRIES 16

#define L0_PROTO_ICMP 1
#define L0_PROTO_TCP 6
#define L0_PROTO_UDP 17
#define L0_TCP_SYN 0x02
#define L0_TCP_RST 0x04
#define L0_TCP_ACK 0x10

typedef enum {
    L0_R1_PORT_SCAN = 1,      /* per source: distinct dst ports in the window */
    L0_R2_HOST_SWEEP = 2,     /* per source: distinct protected hosts in the window */
    L0_R3_SRC_SYN_FLOOD = 3,  /* per source: SYN rate */
    L0_R4_DST_SYN_FLOOD = 4,  /* per device: SYN rate from any sources (spoofed too) */
    L0_R5_DST_UDP_FLOOD = 5,  /* per device: UDP rate */
    L0_R6_DST_ICMP_FLOOD = 6, /* per device: ICMP rate */
    L0_R7_DISTRIBUTED = 7,    /* per device: many distinct sources + packet rate */
    L0_R8_SRC_UDP_FLOOD = 8   /* per source, protected devices only: UDP rate SENT (infected device) */
} l0_rule_t;

typedef struct {
    uint32_t ts_ms;
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t dst_port;   /* 0 for ICMP / non-first fragments */
    uint16_t ip_len;     /* IPv4 total length */
    uint8_t proto;
    uint8_t tcp_flags;   /* 0 for non-TCP */
} l0_packet_t;

typedef struct {
    uint32_t ts_ms;
    uint32_t src_ip;
    uint32_t dst_ip;     /* for R4-R7: the protected device */
    uint32_t value;      /* observed value that crossed the threshold */
    uint32_t threshold;
    uint8_t rule;        /* l0_rule_t */
} l0_alert_t;

typedef struct {
    uint32_t protected_net, protected_mask;   /* e.g. 192.168.50.0 / 255.255.255.0 */
    uint32_t window_ms, cooldown_ms;
    uint32_t scan_distinct_ports;   /* R1, of 256 buckets */
    uint32_t sweep_distinct_hosts;  /* R2, of 64 buckets */
    uint32_t src_syn_rate;          /* R3 */
    uint32_t src_udp_rate;          /* R8 (sources inside the protected subnet only) */
    uint32_t dst_syn_rate;          /* R4 */
    uint32_t dst_udp_rate;          /* R5 */
    uint32_t dst_icmp_rate;         /* R6 */
    uint32_t dst_distinct_srcs;     /* R7, of 128 buckets ... */
    uint32_t dst_distinct_min_pkts; /* ... with at least this packet rate */
    uint32_t dst_idle_evict_ms;
    uint32_t protected_devices[L0_DST_ENTRIES]; /* tracked from boot, never evicted */
    uint8_t n_protected_devices;
} l0_config_t;

typedef struct {
    uint32_t src_ip, last_seen_ms, window_start_ms, bytes, alert_until_ms;
    uint16_t pkts, tcp_syn, tcp_rst, udp_pkts, icmp_pkts;
    uint16_t prev[4];            /* pkts, tcp_syn, udp_pkts, icmp_pkts of the previous window */
    uint32_t port_bitmap[8];     /* 256 bits */
    uint32_t host_bitmap[2];     /* 64 bits */
    uint8_t used;
} l0_src_entry_t;

typedef struct {
    uint32_t dst_ip, window_start_ms, bytes_in, alert_until_ms, last_seen_ms;
    uint16_t pkts_in, tcp_syn_in, tcp_synack_out, udp_pkts_in, icmp_pkts_in;
    uint16_t prev[4];
    uint32_t src_bitmap[4];      /* 128 bits */
    uint8_t used, pinned;
} l0_dst_entry_t;

typedef struct {
    l0_config_t cfg;
    l0_src_entry_t src[L0_SRC_ENTRIES];
    l0_dst_entry_t dst[L0_DST_ENTRIES];
    uint32_t n_src, n_dst, src_evictions;
} l0_engine_t;

void l0_config_default(l0_config_t *cfg);
void l0_init(l0_engine_t *eng, const l0_config_t *cfg);
int l0_process(l0_engine_t *eng, const l0_packet_t *p, l0_alert_t out[2]);
const char *l0_rule_name(uint8_t rule);

#ifdef __cplusplus
}
#endif
#endif
