/* EdgeSentinel L0 rule engine - see l0_engine.h. Mirrors engine.py statement by statement. */
#include "l0_engine.h"

#include <string.h>

#define U16MAX 65535u

static uint32_t l0_hash(uint32_t x, int bits) { return (uint32_t)(x * 2654435761u) >> (32 - bits); }
static uint16_t inc16(uint16_t v, int add) { return (uint16_t)((add && v < U16MAX) ? v + 1 : v); }
static int popcnt(const uint32_t *w, int n) {
    int c = 0;
    for (int i = 0; i < n; i++) c += __builtin_popcount(w[i]);
    return c;
}
static void setbit(uint32_t *w, uint32_t b) { w[b >> 5] |= 1u << (b & 31); }
static int reached(uint32_t now, uint32_t t) { return (int32_t)(now - t) >= 0; }   /* now >= t */
static int is_local(const l0_config_t *c, uint32_t ip) { return (ip & c->protected_mask) == c->protected_net; }

static uint32_t rate(const l0_config_t *c, uint32_t cur, uint32_t prev, uint32_t now, uint32_t start) {
    uint32_t el = now - start, w = c->window_ms;
    uint32_t keep = el < w ? w - el : 0;
    return cur + (uint32_t)(((uint64_t)prev * keep) / w);           /* integer sliding estimate */
}

void l0_config_default(l0_config_t *c) {
    memset(c, 0, sizeof *c);
    c->protected_net = 0xC0A83200u;   /* 192.168.50.0/24 - PROVISIONAL, set to the lab subnet */
    c->protected_mask = 0xFFFFFF00u;
    c->window_ms = 1000;
    c->cooldown_ms = 5000;
    c->scan_distinct_ports = 20;
    c->sweep_distinct_hosts = 16;
    c->src_syn_rate = 300;
    c->src_udp_rate = 500;
    c->dst_syn_rate = 300;
    c->dst_udp_rate = 500;
    c->dst_icmp_rate = 100;
    c->dst_distinct_srcs = 48;
    c->dst_distinct_min_pkts = 300;
    c->dst_idle_evict_ms = 60000;
}

void l0_init(l0_engine_t *e, const l0_config_t *cfg) {
    memset(e, 0, sizeof *e);
    e->cfg = *cfg;
    for (int i = 0; i < cfg->n_protected_devices && i < L0_DST_ENTRIES; i++) {
        l0_dst_entry_t *d = &e->dst[e->n_dst++];
        d->used = d->pinned = 1;
        d->dst_ip = cfg->protected_devices[i];
    }
}

const char *l0_rule_name(uint8_t r) {
    static const char *n[] = {"?", "R1_port_scan", "R2_host_sweep", "R3_src_syn_flood", "R4_dst_syn_flood",
                              "R5_dst_udp_flood", "R6_dst_icmp_flood", "R7_distributed", "R8_src_udp_flood"};
    return r <= 8 ? n[r] : "?";
}

static void roll_src(const l0_config_t *c, l0_src_entry_t *s, uint32_t now) {
    uint32_t el = now - s->window_start_ms, w = c->window_ms;
    if (el >= w) {
        if (el < 2 * w) {
            s->prev[0] = s->pkts; s->prev[1] = s->tcp_syn; s->prev[2] = s->udp_pkts; s->prev[3] = s->icmp_pkts;
        } else {
            memset(s->prev, 0, sizeof s->prev);
        }
        s->pkts = s->tcp_syn = s->tcp_rst = s->udp_pkts = s->icmp_pkts = 0;
        s->bytes = 0;
        memset(s->port_bitmap, 0, sizeof s->port_bitmap);
        memset(s->host_bitmap, 0, sizeof s->host_bitmap);
        s->window_start_ms = now - el % w;
    }
}

static void roll_dst(const l0_config_t *c, l0_dst_entry_t *d, uint32_t now) {
    uint32_t el = now - d->window_start_ms, w = c->window_ms;
    if (el >= w) {
        if (el < 2 * w) {
            d->prev[0] = d->pkts_in; d->prev[1] = d->tcp_syn_in; d->prev[2] = d->udp_pkts_in; d->prev[3] = d->icmp_pkts_in;
        } else {
            memset(d->prev, 0, sizeof d->prev);
        }
        d->pkts_in = d->tcp_syn_in = d->tcp_synack_out = d->udp_pkts_in = d->icmp_pkts_in = 0;
        d->bytes_in = 0;
        memset(d->src_bitmap, 0, sizeof d->src_bitmap);
        d->window_start_ms = now - el % w;
    }
}

static l0_dst_entry_t *find_dst(l0_engine_t *e, uint32_t ip) {
    for (int i = 0; i < L0_DST_ENTRIES; i++)
        if (e->dst[i].used && e->dst[i].dst_ip == ip) return &e->dst[i];
    return 0;
}

static l0_src_entry_t *get_src(l0_engine_t *e, uint32_t ip, uint32_t now) {
    l0_src_entry_t *free_slot = 0, *old = 0;
    for (int i = 0; i < L0_SRC_ENTRIES; i++) {
        l0_src_entry_t *s = &e->src[i];
        if (!s->used) { if (!free_slot) free_slot = s; continue; }
        if (s->src_ip == ip) return s;
        if (!old || s->last_seen_ms < old->last_seen_ms ||
            (s->last_seen_ms == old->last_seen_ms && s->src_ip < old->src_ip))
            old = s;                                   /* least recently seen, ties -> lower IP */
    }
    l0_src_entry_t *s = free_slot;
    if (!s) { s = old; e->src_evictions++; } else { e->n_src++; }
    memset(s, 0, sizeof *s);
    s->used = 1; s->src_ip = ip; s->last_seen_ms = now; s->window_start_ms = now;
    return s;
}

int l0_process(l0_engine_t *e, const l0_packet_t *p, l0_alert_t out[2]) {
    const l0_config_t *c = &e->cfg;
    uint32_t now = p->ts_ms;
    int n = 0;
    int tcp = p->proto == L0_PROTO_TCP, udp = p->proto == L0_PROTO_UDP, icmp = p->proto == L0_PROTO_ICMP;
    int is_syn = tcp && (p->tcp_flags & L0_TCP_SYN) && !(p->tcp_flags & L0_TCP_ACK);
    int is_synack = tcp && (p->tcp_flags & L0_TCP_SYN) && (p->tcp_flags & L0_TCP_ACK);

    /* ---- per-source table (LRU) */
    l0_src_entry_t *s = get_src(e, p->src_ip, now);
    roll_src(c, s, now);
    s->last_seen_ms = now;
    s->pkts = inc16(s->pkts, 1);
    s->bytes += p->ip_len;
    s->tcp_syn = inc16(s->tcp_syn, is_syn);
    s->tcp_rst = inc16(s->tcp_rst, tcp && (p->tcp_flags & L0_TCP_RST));
    s->udp_pkts = inc16(s->udp_pkts, udp);
    s->icmp_pkts = inc16(s->icmp_pkts, icmp);
    if ((tcp || udp) && (is_syn || udp)) setbit(s->port_bitmap, l0_hash(p->dst_port, 8));   /* probes only */
    if ((is_syn || udp || icmp) && is_local(c, p->dst_ip)) setbit(s->host_bitmap, l0_hash(p->dst_ip, 6));
    if (reached(now, s->alert_until_ms)) {
        uint32_t v[4] = {(uint32_t)popcnt(s->port_bitmap, 8), (uint32_t)popcnt(s->host_bitmap, 2),
                         rate(c, s->tcp_syn, s->prev[1], now, s->window_start_ms),
                         rate(c, s->udp_pkts, s->prev[2], now, s->window_start_ms)};
        uint32_t t[4] = {c->scan_distinct_ports, c->sweep_distinct_hosts, c->src_syn_rate, c->src_udp_rate};
        static const uint8_t id[4] = {L0_R1_PORT_SCAN, L0_R2_HOST_SWEEP, L0_R3_SRC_SYN_FLOOD, L0_R8_SRC_UDP_FLOOD};
        int nr = (is_local(c, p->src_ip) && !is_local(c, p->dst_ip)) ? 4 : 3;   /* R8: our device flooding outward */
        for (int r = 0; r < nr; r++) {
            if (v[r] >= t[r]) {
                l0_alert_t *a = &out[n++];
                a->ts_ms = now; a->rule = id[r]; a->src_ip = p->src_ip; a->dst_ip = p->dst_ip;
                a->value = v[r]; a->threshold = t[r];
                s->alert_until_ms = now + c->cooldown_ms;
                l0_dst_entry_t *dd = find_dst(e, p->dst_ip);      /* one incident -> one alert */
                if (dd && reached(s->alert_until_ms, dd->alert_until_ms)) dd->alert_until_ms = s->alert_until_ms;
                break;
            }
        }
    }

    /* ---- per-destination table: a device gets an entry when it SENDS (or is pinned) */
    if (is_local(c, p->src_ip)) {
        l0_dst_entry_t *d = find_dst(e, p->src_ip);
        if (!d) {
            if (e->n_dst >= L0_DST_ENTRIES) {
                l0_dst_entry_t *idle = 0;
                for (int i = 0; i < L0_DST_ENTRIES; i++) {
                    l0_dst_entry_t *x = &e->dst[i];
                    if (!x->used || x->pinned) continue;
                    if (!idle || x->last_seen_ms < idle->last_seen_ms ||
                        (x->last_seen_ms == idle->last_seen_ms && x->dst_ip < idle->dst_ip))
                        idle = x;
                }
                if (idle && now - idle->last_seen_ms >= c->dst_idle_evict_ms) { idle->used = 0; e->n_dst--; }
            }
            if (e->n_dst < L0_DST_ENTRIES) {
                for (int i = 0; i < L0_DST_ENTRIES; i++)
                    if (!e->dst[i].used) { d = &e->dst[i]; break; }
                memset(d, 0, sizeof *d);
                d->used = 1; d->dst_ip = p->src_ip; d->window_start_ms = now;
                e->n_dst++;
            }
        }
        if (d) d->last_seen_ms = now;
    }
    l0_dst_entry_t *d = 0;
    uint32_t dev = 0;
    if (is_local(c, p->dst_ip) && (d = find_dst(e, p->dst_ip)) != 0) {
        dev = p->dst_ip;
    } else if (is_local(c, p->src_ip) && is_synack && (d = find_dst(e, p->src_ip)) != 0) {
        dev = p->src_ip;
    }
    if (d) {
        roll_dst(c, d, now);
        if (dev == p->dst_ip) {
            d->pkts_in = inc16(d->pkts_in, 1);
            d->bytes_in += p->ip_len;
            d->tcp_syn_in = inc16(d->tcp_syn_in, is_syn);
            d->udp_pkts_in = inc16(d->udp_pkts_in, udp);
            d->icmp_pkts_in = inc16(d->icmp_pkts_in, icmp);
            setbit(d->src_bitmap, l0_hash(p->src_ip, 7));
        } else {
            d->tcp_synack_out = inc16(d->tcp_synack_out, 1);
        }
        if (reached(now, d->alert_until_ms)) {
            uint32_t ns = (uint32_t)popcnt(d->src_bitmap, 4);
            uint32_t np = rate(c, d->pkts_in, d->prev[0], now, d->window_start_ms);
            uint32_t v[4] = {rate(c, d->tcp_syn_in, d->prev[1], now, d->window_start_ms),
                             rate(c, d->udp_pkts_in, d->prev[2], now, d->window_start_ms),
                             rate(c, d->icmp_pkts_in, d->prev[3], now, d->window_start_ms), ns};
            uint32_t t[4] = {c->dst_syn_rate, c->dst_udp_rate, c->dst_icmp_rate, c->dst_distinct_srcs};
            int nr = (ns >= c->dst_distinct_srcs && np >= c->dst_distinct_min_pkts) ? 4 : 3;
            for (int r = 0; r < nr; r++) {
                if (v[r] >= t[r]) {
                    l0_alert_t *a = &out[n++];
                    a->ts_ms = now; a->rule = (uint8_t)(r + 4); a->src_ip = p->src_ip; a->dst_ip = dev;
                    a->value = v[r]; a->threshold = t[r];
                    d->alert_until_ms = now + c->cooldown_ms;
                    break;
                }
            }
        }
    }
    return n;
}
