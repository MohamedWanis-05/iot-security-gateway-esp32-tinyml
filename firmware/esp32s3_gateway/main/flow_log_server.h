#ifndef FLOW_LOG_SERVER_H
#define FLOW_LOG_SERVER_H

#include "esp_err.h"

/* Port a PC connects to in order to receive the flow records (plain CSV, one row per line). */
#define FLOW_LOG_PORT       5007

/* Starts the TCP task that streams flow records to one connected client at a time.
 * Listens on every interface, so it works whether the address is static or from DHCP. */
esp_err_t flow_log_server_start(void);

/* Stores one finished flow row (without the "FLOW_CSV," prefix) so it can be streamed.
 * Safe to call before flow_log_server_start(); the newest rows are kept in RAM. */
void flow_log_publish(const char *csv_row);

#endif
