/* On-device self-test: runs the golden scenarios through the engine (default config) and compares
 * every alert with the Python reference. Call l0_selftest() once at boot; returns 0 when all match. */
#include <stdio.h>

#include "l0_engine.h"
#include "l0_golden.h"

static int run(const char *name, const l0_packet_t *pk, int n, const l0_alert_t *exp, int n_exp) {
    static l0_engine_t eng;            /* static: ~7 KB, keep it off the task stack */
    l0_config_t cfg;
    l0_config_default(&cfg);
    l0_init(&eng, &cfg);
    int got = 0, bad = 0;
    for (int i = 0; i < n; i++) {
        l0_alert_t out[2];
        int k = l0_process(&eng, &pk[i], out);
        for (int j = 0; j < k; j++, got++) {
            const l0_alert_t *x = &out[j];
            if (got >= n_exp || x->ts_ms != exp[got].ts_ms || x->rule != exp[got].rule ||
                x->src_ip != exp[got].src_ip || x->dst_ip != exp[got].dst_ip || x->value != exp[got].value) {
                bad++;
                printf("L0 selftest %s: unexpected alert %s at %lu ms\n", name, l0_rule_name(x->rule),
                       (unsigned long)x->ts_ms);
            }
        }
    }
    if (got != n_exp) bad++;
    printf("L0 selftest %s: %d packets, %d/%d alerts -> %s\n", name, n, got, n_exp, bad ? "FAIL" : "PASS");
    return bad;
}

#define RUN(nm, NM) run(#nm, l0_golden_##nm, (int)(sizeof l0_golden_##nm / sizeof l0_golden_##nm[0]), \
                        l0_golden_##nm##_expected, L0_GOLDEN_##NM##_N_EXPECTED)

int l0_selftest(void) {
    return RUN(nmap_sS_1000_ports, NMAP_SS_1000_PORTS) + RUN(ping_sweep_subnet, PING_SWEEP_SUBNET);
}
