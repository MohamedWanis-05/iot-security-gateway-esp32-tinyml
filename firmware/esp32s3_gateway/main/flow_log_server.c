#include "flow_log_server.h"
#include "flow_table.h"

#include <errno.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "esp_log.h"
#include "lwip/sockets.h"

#define LOG_SLOTS     64        /* how many of the newest rows are kept for late clients */
#define LOG_ROW_MAX   400       /* longer rows are cut */

static const char *TAG = "FLOW_LOG";

static char s_rows[LOG_SLOTS][LOG_ROW_MAX];
static uint16_t s_lens[LOG_SLOTS];
static uint32_t s_seq;          /* total rows ever published */
static portMUX_TYPE s_lock = portMUX_INITIALIZER_UNLOCKED;

void flow_log_publish(const char *csv_row)
{
    size_t len = strnlen(csv_row, LOG_ROW_MAX - 1);

    portENTER_CRITICAL(&s_lock);
    uint32_t slot = s_seq % LOG_SLOTS;
    memcpy(s_rows[slot], csv_row, len);
    s_lens[slot] = (uint16_t)len;
    s_seq++;
    portEXIT_CRITICAL(&s_lock);
}

static bool send_all(int sock, const char *data, size_t len)
{
    while (len > 0) {
        int sent = send(sock, data, len, 0);
        if (sent <= 0) {
            return false;
        }
        data += sent;
        len -= (size_t)sent;
    }
    return true;
}

static bool client_closed(int sock)
{
    char byte;
    int r = recv(sock, &byte, 1, MSG_DONTWAIT);
    if (r == 0) {
        return true;
    }
    return r < 0 && errno != EWOULDBLOCK && errno != EAGAIN;
}

static void serve_client(int sock)
{
    char line[LOG_ROW_MAX + 2];

    /* CSV header first, then everything still in memory, then new rows as they appear */
    if (!send_all(sock, FLOW_CSV_COLUMNS, strlen(FLOW_CSV_COLUMNS)) || !send_all(sock, "\n", 1)) {
        return;
    }

    portENTER_CRITICAL(&s_lock);
    uint32_t next = (s_seq > LOG_SLOTS) ? s_seq - LOG_SLOTS : 0;
    portEXIT_CRITICAL(&s_lock);

    while (true) {
        size_t len = 0;
        bool have_row = false;

        portENTER_CRITICAL(&s_lock);
        if (s_seq > LOG_SLOTS && next < s_seq - LOG_SLOTS) {
            next = s_seq - LOG_SLOTS;               /* client was too slow: skip overwritten rows */
        }
        if (next < s_seq) {
            uint32_t slot = next % LOG_SLOTS;
            len = s_lens[slot];
            memcpy(line, s_rows[slot], len);
            have_row = true;
        }
        portEXIT_CRITICAL(&s_lock);

        if (have_row) {
            line[len++] = '\n';
            if (!send_all(sock, line, len)) {
                return;
            }
            next++;
        } else {
            if (client_closed(sock)) {
                return;
            }
            vTaskDelay(pdMS_TO_TICKS(100));
        }
    }
}

static void flow_log_task(void *arg)
{
    (void)arg;

    int listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_IP);
    if (listen_sock < 0) {
        ESP_LOGE(TAG, "socket() failed: errno %d", errno);
        vTaskDelete(NULL);
        return;
    }

    int yes = 1;
    setsockopt(listen_sock, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    struct sockaddr_in addr = {
        .sin_family      = AF_INET,
        .sin_port        = htons(FLOW_LOG_PORT),
        .sin_addr.s_addr = htonl(INADDR_ANY),
    };
    if (bind(listen_sock, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(listen_sock, 1) != 0) {
        ESP_LOGE(TAG, "bind/listen on port %d failed: errno %d", FLOW_LOG_PORT, errno);
        close(listen_sock);
        vTaskDelete(NULL);
        return;
    }
    ESP_LOGI(TAG, "Flow log server listening on port %d", FLOW_LOG_PORT);

    while (true) {
        struct sockaddr_in source;
        socklen_t source_len = sizeof(source);
        int sock = accept(listen_sock, (struct sockaddr *)&source, &source_len);
        if (sock < 0) {
            vTaskDelay(pdMS_TO_TICKS(1000));
            continue;
        }

        struct timeval timeout = { .tv_sec = 5, .tv_usec = 0 };
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));

        ESP_LOGI(TAG, "Client connected");
        serve_client(sock);
        shutdown(sock, 0);
        close(sock);
        ESP_LOGI(TAG, "Client disconnected");
    }
}

esp_err_t flow_log_server_start(void)
{
    if (xTaskCreate(flow_log_task, "flow_log", 4096, NULL, 4, NULL) != pdPASS) {
        return ESP_ERR_NO_MEM;
    }
    return ESP_OK;
}
