/* Host parity test (PC or CI): replays vectors/<scenario>.csv through the C engine and compares with
 * vectors/<scenario>_expected.csv from the Python reference.
 *   gcc -std=c99 -O2 -Wall -Wextra l0_engine.c test_l0_host.c -o test_l0_host
 *   ./test_l0_host vectors/nmap_sS_1000_ports      (or several scenario paths without .csv) */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "l0_engine.h"

static l0_engine_t eng;

static int check(const char *base) {
    char path[512], line[512];
    snprintf(path, sizeof path, "%s.csv", base);
    FILE *fp = fopen(path, "r");
    snprintf(path, sizeof path, "%s_expected.csv", base);
    FILE *fe = fopen(path, "r");
    if (!fp || !fe) { printf("%s: cannot open vectors\n", base); return 1; }
    l0_config_t cfg;
    l0_config_default(&cfg);
    if (!fgets(line, sizeof line, fp)) return 1;
    if (strncmp(line, "#protected_devices", 18) == 0) {
        char *tok = strtok(line + 18, " \r\n");
        while (tok && cfg.n_protected_devices < L0_DST_ENTRIES) {
            cfg.protected_devices[cfg.n_protected_devices++] = (uint32_t)strtoul(tok, 0, 10);
            tok = strtok(0, " \r\n");
        }
        if (!fgets(line, sizeof line, fp)) return 1;   /* header */
    }
    if (!fgets(line, sizeof line, fe)) return 1;       /* header */
    l0_init(&eng, &cfg);
    long idx = 0, got = 0, bad = 0, n_exp = 0;
    unsigned long ts, src, dst, proto, dport, flags, len;
    long ei = -1; unsigned long ets, erule, esrc, edst, ev, et;
    int have = fscanf(fe, "%ld,%lu,%lu,%lu,%lu,%lu,%lu", &ei, &ets, &erule, &esrc, &edst, &ev, &et) == 7;
    while (fscanf(fp, "%lu,%lu,%lu,%lu,%lu,%lu,%lu", &ts, &src, &dst, &proto, &dport, &flags, &len) == 7) {
        l0_packet_t p = {(uint32_t)ts, (uint32_t)src, (uint32_t)dst, (uint16_t)dport, (uint16_t)len,
                         (uint8_t)proto, (uint8_t)flags};
        l0_alert_t out[2];
        int k = l0_process(&eng, &p, out);
        for (int j = 0; j < k; j++, got++) {
            if (!have || ei != idx || out[j].rule != erule || out[j].src_ip != esrc || out[j].dst_ip != edst ||
                out[j].value != ev || out[j].threshold != et) {
                bad++;
                printf("  MISMATCH packet %ld: C %s value %lu, expected %s\n", idx, l0_rule_name(out[j].rule),
                       (unsigned long)out[j].value, have ? l0_rule_name((uint8_t)erule) : "none");
            }
            if (have) { n_exp++; have = fscanf(fe, "%ld,%lu,%lu,%lu,%lu,%lu,%lu", &ei, &ets, &erule, &esrc, &edst, &ev, &et) == 7; }
        }
        idx++;
    }
    while (have) { n_exp++; bad++; printf("  MISSING expected alert at packet %ld\n", ei);
                   have = fscanf(fe, "%ld,%lu,%lu,%lu,%lu,%lu,%lu", &ei, &ets, &erule, &esrc, &edst, &ev, &et) == 7; }
    printf("%-60s packets %7ld  alerts C %ld / Python %ld  -> %s\n", base, idx, got, n_exp, bad ? "FAIL" : "PASS");
    fclose(fp); fclose(fe);
    return bad != 0;
}

int main(int argc, char **argv) {
    int fail = 0;
    printf("l0_engine_t = %u bytes\n", (unsigned)sizeof(l0_engine_t));
    for (int i = 1; i < argc; i++) fail += check(argv[i]);
    printf(fail ? "%d scenario(s) FAILED\n" : "ALL PASS%.0d\n", fail);
    return fail != 0;
}
