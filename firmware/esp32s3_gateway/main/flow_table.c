#include "flow_table.h"

#include <inttypes.h>
#include <stdio.h>

const char FLOW_CSV_COLUMNS[] =
    "L4_SRC_PORT,L4_DST_PORT,PROTOCOL,IN_BYTES,IN_PKTS,"
    "OUT_BYTES,OUT_PKTS,FLOW_DURATION_MILLISECONDS,CLIENT_TCP_FLAGS,"
    "LONGEST_FLOW_PKT,SHORTEST_FLOW_PKT,MIN_IP_PKT_LEN,MAX_IP_PKT_LEN,"
    "TCP_WIN_MAX_IN,SRC_TO_DST_SECOND_BYTES,DST_TO_SRC_SECOND_BYTES,"
    "SRC_TO_DST_AVG_THROUGHPUT,DST_TO_SRC_AVG_THROUGHPUT,"
    "TCP_FLAGS,SERVER_TCP_FLAGS,TCP_WIN_MAX_OUT,DURATION_IN,DURATION_OUT,"
    "MIN_TTL,MAX_TTL,NUM_PKTS_UP_TO_128_BYTES,NUM_PKTS_128_TO_256_BYTES,"
    "NUM_PKTS_256_TO_512_BYTES,NUM_PKTS_512_TO_1024_BYTES,NUM_PKTS_1024_TO_1514_BYTES";

static uint64_t direction_duration(const flow_direction_t *direction)
{
    return direction->packets ? (direction->last_us - direction->first_us) / 1000 : 0;
}

int flow_format_csv(const packet_flow_t *flow, char *buffer, size_t size)
{
    uint64_t duration_ms = (flow->last_us - flow->first_us) / 1000;
    if (duration_ms == 0) {
        duration_ms = 1;   /* nProbe never reports a flow shorter than 1 ms */
    }
    double seconds = duration_ms / 1000.0;
    double forward_rate = duration_ms ? flow->forward.bytes / seconds : 0.0;
    double reverse_rate = duration_ms ? flow->reverse.bytes / seconds : 0.0;

    return snprintf(buffer, size,
        "%u,%u,%u,%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64
        ",%u,%u,%u,%u,%u,%u,%.6f,%.6f,%.6f,%.6f"
        ",%u,%u,%u,%" PRIu64 ",%" PRIu64 ",%u,%u,%" PRIu32 ",%" PRIu32 ",%" PRIu32
        ",%" PRIu32 ",%" PRIu32,
        (unsigned)flow->key.src_port, (unsigned)flow->key.dst_port,
        (unsigned)flow->key.protocol,
        flow->forward.bytes, flow->forward.packets,
        flow->reverse.bytes, flow->reverse.packets, duration_ms,
        (unsigned)flow->forward.tcp_flags,
        /* LONGEST/SHORTEST_FLOW_PKT repeat MAX/MIN_IP_PKT_LEN until the nProbe
         * comparison shows how nProbe defines them (ML report, request 4). */
        (unsigned)flow->max_ip, (unsigned)flow->min_ip,
        (unsigned)flow->min_ip, (unsigned)flow->max_ip,
        (unsigned)flow->forward.max_window,
        forward_rate, reverse_rate, 8.0 * forward_rate, 8.0 * reverse_rate,
        (unsigned)(flow->forward.tcp_flags | flow->reverse.tcp_flags),
        (unsigned)flow->reverse.tcp_flags,
        (unsigned)flow->reverse.max_window,
        direction_duration(&flow->forward), direction_duration(&flow->reverse),
        (unsigned)flow->min_ttl, (unsigned)flow->max_ttl,
        flow->len_buckets[0], flow->len_buckets[1], flow->len_buckets[2],
        flow->len_buckets[3], flow->len_buckets[4]);
}

static bool same_key(flow_key_t a, flow_key_t b)
{
    return a.src_ip == b.src_ip && a.dst_ip == b.dst_ip &&
           a.src_port == b.src_port && a.dst_port == b.dst_port &&
           a.protocol == b.protocol;
}

/* Bucket edges from the NetFlow v2 feature list: <=128, <=256, <=512, <=1024, <=1514.
 * Lengths above 1514 (not possible for IPv4 on standard Ethernet) go to the last bucket. */
static size_t len_bucket(uint16_t ip_length)
{
    if (ip_length <= 128) return 0;
    if (ip_length <= 256) return 1;
    if (ip_length <= 512) return 2;
    if (ip_length <= 1024) return 3;
    return 4;
}

static bool fin_both_ways(const packet_flow_t *flow)
{
    return flow->key.protocol == 6 &&
           (flow->forward.tcp_flags & 0x01) != 0 && (flow->reverse.tcp_flags & 0x01) != 0;
}

void flow_table_expire(flow_table_t *table, uint64_t now_us, flow_emit_fn emit)
{
    for (size_t i = 0; i < FLOW_CAPACITY; ++i) {
        packet_flow_t *flow = &table->entries[i];
        if (flow->used && now_us >= flow->last_us &&
            (now_us - flow->last_us >= (uint64_t)FLOW_IDLE_MS * 1000 ||
             now_us - flow->first_us >= (uint64_t)FLOW_ACTIVE_MS * 1000 ||
             (fin_both_ways(flow) &&
              now_us - flow->last_us >= (uint64_t)FLOW_FIN_GRACE_MS * 1000))) {
            emit(flow);
            flow->used = false;
        }
    }
}

void flow_table_update(flow_table_t *table, const packet_metadata_t *packet, flow_emit_fn emit)
{
    flow_key_t key = packet->key;
    flow_key_t reverse_key = {
        .src_ip = key.dst_ip, .dst_ip = key.src_ip,
        .src_port = key.dst_port, .dst_port = key.src_port, .protocol = key.protocol,
    };
    packet_flow_t *flow = NULL;
    packet_flow_t *available = NULL;
    packet_flow_t *oldest = &table->entries[0];
    bool reverse = false;

    flow_table_expire(table, packet->time_us, emit);
    for (size_t i = 0; i < FLOW_CAPACITY; ++i) {
        packet_flow_t *entry = &table->entries[i];
        if (!entry->used) {
            available = entry;
            continue;
        }
        if (entry->last_us < oldest->last_us) {
            oldest = entry;
        }
        if (same_key(entry->key, key) || same_key(entry->key, reverse_key)) {
            flow = entry;
            reverse = !same_key(entry->key, key);
            break;
        }
    }

    if (flow == NULL) {
        flow = available != NULL ? available : oldest;
        if (flow->used) {
            emit(flow);
        }
        /* A SYN-ACK observed first still identifies the client endpoint. */
        reverse = key.protocol == 6 && (packet->tcp_flags & 0x12) == 0x12;
        *flow = (packet_flow_t){
            .used = true, .key = reverse ? reverse_key : key,
            .first_us = packet->time_us, .last_us = packet->time_us,
            .min_ip = packet->ip_length, .max_ip = packet->ip_length,
            .min_ttl = packet->ttl, .max_ttl = packet->ttl,
        };
    }

    flow_direction_t *direction = reverse ? &flow->reverse : &flow->forward;
    if (direction->packets == 0) {
        direction->first_us = packet->time_us;
        direction->last_us = packet->time_us;
    }
    if (packet->time_us < direction->first_us) direction->first_us = packet->time_us;
    if (packet->time_us > direction->last_us) direction->last_us = packet->time_us;
    direction->packets++;
    direction->bytes += packet->ip_length;
    direction->tcp_flags |= packet->tcp_flags;
    if (packet->tcp_window > direction->max_window) {
        direction->max_window = packet->tcp_window;
    }
    if (packet->time_us < flow->first_us) flow->first_us = packet->time_us;
    if (packet->time_us > flow->last_us) flow->last_us = packet->time_us;
    if (packet->ip_length < flow->min_ip) flow->min_ip = packet->ip_length;
    if (packet->ip_length > flow->max_ip) flow->max_ip = packet->ip_length;
    if (packet->ttl < flow->min_ttl) flow->min_ttl = packet->ttl;
    if (packet->ttl > flow->max_ttl) flow->max_ttl = packet->ttl;
    flow->len_buckets[len_bucket(packet->ip_length)]++;

    if (key.protocol == 6 && (packet->tcp_flags & 0x04) != 0) {
        emit(flow);
        flow->used = false;
    }
}
