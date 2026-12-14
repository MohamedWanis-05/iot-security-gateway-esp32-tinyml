/*
 * flow_replay: run the ESP32-S3 gateway flow code on a PC, over a pcap file.
 *
 * It compiles the firmware's own packet_parser.c and flow_table.c unchanged,
 * feeds them the packets of a capture with the capture's timestamps, and prints
 * one CSV line per flow with the same columns as FLOW_CSV in packet_capture.c.
 * Flows still open at the end of the file are flushed, as nProbe does.
 *
 * Extra leading columns (not in the firmware log) are added so that flows can
 * be matched against nProbe: IPV4_SRC_ADDR, IPV4_DST_ADDR, FLOW_START_MILLISECONDS.
 *
 * Input: classic pcap (not pcapng), Ethernet link type.
 *   Convert pcapng with:  editcap -F pcap in.pcapng out.pcap
 *
 * Usage: flow_replay capture.pcap > esp32_flows.csv
 */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "flow_table.h"

#define MAX_SNAP 262144

static flow_table_t s_flows;
static unsigned long s_flow_count;

static uint32_t swap32(uint32_t v)
{
    return (v >> 24) | ((v >> 8) & 0xff00) | ((v << 8) & 0xff0000) | (v << 24);
}

static void print_ip(uint32_t ip)
{
    printf("%u.%u.%u.%u", ip >> 24, (ip >> 16) & 0xff, (ip >> 8) & 0xff, ip & 0xff);
}

/* Keep this in step with emit_flow() in firmware/esp32s3_gateway/main/packet_capture.c */
static void emit_flow(const packet_flow_t *flow)
{
    uint64_t duration_ms = flow->last_ms - flow->first_ms;
    double seconds = duration_ms / 1000.0;
    double forward_rate = duration_ms ? flow->forward.bytes / seconds : 0.0;
    double reverse_rate = duration_ms ? flow->reverse.bytes / seconds : 0.0;

    print_ip(flow->key.src_ip);
    putchar(',');
    print_ip(flow->key.dst_ip);
    printf(",%" PRIu64, flow->first_ms);
    printf(",%u,%u,%u,%" PRIu64 ",%" PRIu64 ",%" PRIu64
           ",%" PRIu64 ",%" PRIu64 ",%u,%u,%u,%u,%u,%u,%.6f,%.6f,%.6f,%.6f\n",
           (unsigned)flow->key.src_port, (unsigned)flow->key.dst_port,
           (unsigned)flow->key.protocol,
           flow->forward.bytes, flow->forward.packets,
           flow->reverse.bytes, flow->reverse.packets, duration_ms,
           (unsigned)flow->forward.tcp_flags,
           (unsigned)flow->max_ip, (unsigned)flow->min_ip,
           (unsigned)flow->min_ip, (unsigned)flow->max_ip,
           (unsigned)flow->forward.max_window,
           forward_rate, reverse_rate, 8.0 * forward_rate, 8.0 * reverse_rate);
    s_flow_count++;
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: %s capture.pcap > flows.csv\n", argv[0]);
        return 2;
    }
    FILE *f = fopen(argv[1], "rb");
    if (f == NULL) {
        perror(argv[1]);
        return 1;
    }

    uint32_t gh[6];
    if (fread(gh, 4, 6, f) != 6) {
        fprintf(stderr, "error: file too short for a pcap header\n");
        return 1;
    }
    int swapped = 0, nanos = 0;
    switch (gh[0]) {
    case 0xa1b2c3d4: break;
    case 0xa1b23c4d: nanos = 1; break;
    case 0xd4c3b2a1: swapped = 1; break;
    case 0x4d3cb2a1: swapped = 1; nanos = 1; break;
    case 0x0a0d0d0a:
        fprintf(stderr, "error: this is pcapng; convert with: editcap -F pcap in.pcapng out.pcap\n");
        return 1;
    default:
        fprintf(stderr, "error: not a pcap file (magic 0x%08x)\n", gh[0]);
        return 1;
    }
    uint32_t linktype = swapped ? swap32(gh[5]) : gh[5];
    if ((linktype & 0xffff) != 1) {
        fprintf(stderr, "error: link type %u is not Ethernet (1)\n", linktype & 0xffff);
        return 1;
    }

    printf("IPV4_SRC_ADDR,IPV4_DST_ADDR,FLOW_START_MILLISECONDS,"
           "L4_SRC_PORT,L4_DST_PORT,PROTOCOL,IN_BYTES,IN_PKTS,"
           "OUT_BYTES,OUT_PKTS,FLOW_DURATION_MILLISECONDS,CLIENT_TCP_FLAGS,"
           "LONGEST_FLOW_PKT,SHORTEST_FLOW_PKT,MIN_IP_PKT_LEN,MAX_IP_PKT_LEN,"
           "TCP_WIN_MAX_IN,SRC_TO_DST_SECOND_BYTES,DST_TO_SRC_SECOND_BYTES,"
           "SRC_TO_DST_AVG_THROUGHPUT,DST_TO_SRC_AVG_THROUGHPUT\n");

    static uint8_t frame[MAX_SNAP];
    unsigned long frames = 0, parsed = 0;
    uint32_t rh[4];
    while (fread(rh, 4, 4, f) == 4) {
        if (swapped) {
            for (int i = 0; i < 4; ++i) rh[i] = swap32(rh[i]);
        }
        uint32_t caplen = rh[2], origlen = rh[3];
        if (caplen > MAX_SNAP) {
            fprintf(stderr, "error: record %lu has caplen %u\n", frames + 1, caplen);
            return 1;
        }
        if (fread(frame, 1, caplen, f) != caplen) {
            fprintf(stderr, "warning: truncated last record\n");
            break;
        }
        frames++;
        if (caplen < origlen) {
            /* packet_parse rejects frames shorter than the IP total length */
            fprintf(stderr, "warning: frame %lu truncated by snaplen (%u of %u bytes)\n",
                    frames, caplen, origlen);
        }
        packet_metadata_t packet;
        if (!packet_parse(frame, caplen, &packet)) {
            continue;
        }
        parsed++;
        packet.time_ms = (uint64_t)rh[0] * 1000 + (nanos ? rh[1] / 1000000 : rh[1] / 1000);
        flow_table_update(&s_flows, &packet, emit_flow);
    }
    fclose(f);

    /* Flush flows still open at the end of the capture. */
    for (size_t i = 0; i < FLOW_CAPACITY; ++i) {
        if (s_flows.entries[i].used) {
            emit_flow(&s_flows.entries[i]);
            s_flows.entries[i].used = false;
        }
    }
    fprintf(stderr, "frames: %lu, accepted by packet_parse: %lu, rejected: %lu, flows: %lu\n",
            frames, parsed, frames - parsed, s_flow_count);
    return 0;
}
