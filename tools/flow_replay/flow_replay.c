/*
 * flow_replay: run the ESP32-S3 gateway flow code on a PC, over a pcap file.
 *
 * It compiles the firmware's own packet_parser.c and flow_table.c unchanged,
 * feeds them the packets of a capture with the capture's timestamps, and prints
 * one CSV line per flow with the same columns as FLOW_CSV on the device
 * (both use flow_format_csv() from flow_table.c).
 * Flows still open at the end of the file are flushed, as nProbe does.
 *
 * Extra leading columns (not in the firmware log) are added so that flows can
 * be matched against nProbe: IPV4_SRC_ADDR, IPV4_DST_ADDR, FLOW_START_MILLISECONDS.
 * Extra trailing columns give the flow's and each direction's first and last packet
 * times in microseconds (FIRST_US ... OUT_LAST_US; 0 for a direction with no packets),
 * so compare_with_dataset.py can test how the dataset rounds durations.
 *
 * Input: classic pcap (not pcapng). Link types: Ethernet (1), and Linux cooked
 * capture SLL (113) and SLL2 (276), whose header is replaced by an Ethernet header
 * carrying the same EtherType before the frame reaches packet_parse.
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

/* Same row as FLOW_CSV on the device (flow_format_csv in flow_table.c), with three
 * leading columns for matching against nProbe. */
static void emit_flow(const packet_flow_t *flow)
{
    char row[512];
    flow_format_csv(flow, row, sizeof(row));
    print_ip(flow->key.src_ip);
    putchar(',');
    print_ip(flow->key.dst_ip);
    /* Trailing microsecond times, for checking the duration rule against the dataset. */
    printf(",%" PRIu64 ",%s,%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 "\n",
           flow->first_us / 1000, row, flow->first_us, flow->last_us,
           flow->forward.first_us, flow->forward.last_us,
           flow->reverse.first_us, flow->reverse.last_us);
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
    uint32_t linktype = (swapped ? swap32(gh[5]) : gh[5]) & 0xffff;
    /* Linux cooked capture: header length and offset of the EtherType inside it */
    size_t cooked_header = 0, cooked_type = 0;
    if (linktype == 113) {
        cooked_header = 16, cooked_type = 14;          /* SLL */
    } else if (linktype == 276) {
        cooked_header = 20, cooked_type = 0;           /* SLL2 */
    } else if (linktype != 1) {
        fprintf(stderr, "error: link type %u is not Ethernet (1) or Linux cooked (113, 276)\n",
                linktype);
        return 1;
    }

    printf("IPV4_SRC_ADDR,IPV4_DST_ADDR,FLOW_START_MILLISECONDS,%s,"
           "FIRST_US,LAST_US,IN_FIRST_US,IN_LAST_US,OUT_FIRST_US,OUT_LAST_US\n", FLOW_CSV_COLUMNS);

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
        const uint8_t *eth = frame;
        size_t eth_len = caplen;
        if (cooked_header) {
            /* Rebuild an Ethernet frame: zero MACs, the cooked header's EtherType, payload. */
            static uint8_t rebuilt[MAX_SNAP];
            if (caplen < cooked_header) {
                continue;
            }
            memset(rebuilt, 0, 12);
            rebuilt[12] = frame[cooked_type];
            rebuilt[13] = frame[cooked_type + 1];
            memcpy(rebuilt + 14, frame + cooked_header, caplen - cooked_header);
            eth = rebuilt;
            eth_len = caplen - cooked_header + 14;
        }
        if (!packet_parse(eth, eth_len, &packet)) {
            continue;
        }
        parsed++;
        packet.time_us = (uint64_t)rh[0] * 1000000 + (nanos ? rh[1] / 1000 : rh[1]);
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
