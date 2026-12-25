#include "packet_capture.h"

#include <inttypes.h>
#include <stdatomic.h>
#include <string.h>

#include "esp_log.h"
#include "esp_timer.h"
#include "esp_netif_net_stack.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "sdkconfig.h"
#if CONFIG_ESP_NETIF_L2_TAP
#include "esp_vfs_l2tap.h"
#endif

#include "flow_table.h"
#include "flow_log_server.h"

static const char *TAG = "NETFLOW";
static QueueHandle_t s_packets;
static flow_table_t s_flows;
static atomic_uint s_dropped;
static uint8_t s_mac[6];
static esp_err_t (*s_transmit)(esp_eth_mac_t *, uint8_t *, uint32_t);

static uint64_t time_ms(void)
{
    return (uint64_t)esp_timer_get_time() / 1000;
}

static void emit_flow(const packet_flow_t *flow)
{
    char row[512];
    flow_format_csv(flow, row, sizeof(row));
    ESP_LOGI(TAG, "FLOW_CSV,%s", row);
    flow_log_publish(row);
}

static void enqueue(const packet_metadata_t *packet)
{
    if (xQueueSend(s_packets, packet, 0) != pdPASS) {
        atomic_fetch_add_explicit(&s_dropped, 1, memory_order_relaxed);
    }
}

static esp_err_t capture_rx(esp_eth_handle_t handle, uint8_t *buffer, uint32_t length,
                            void *context, void *info)
{
    packet_metadata_t packet;
    if (packet_parse(buffer, length, &packet)) {
        packet.time_ms = time_ms();
        enqueue(&packet);
    }
    /* In promiscuous mode (port mirroring) the driver also delivers frames meant for other
     * hosts. They are counted by the flow table above, but must never reach lwIP, which
     * could answer them or forward them. Unicast frames for another MAC are freed here. */
    if (length >= 6 && (buffer[0] & 0x01) == 0 && memcmp(buffer, s_mac, 6) != 0) {
        esp_netif_free_rx_buffer(context, buffer);
        return ESP_OK;
    }
#if CONFIG_ESP_NETIF_L2_TAP
    size_t remaining = length;
    esp_err_t result = esp_vfs_l2tap_eth_filter_frame(handle, buffer, &remaining, info);
    if (remaining == 0) {
        return result;
    }
    length = (uint32_t)remaining;
#else
    (void)handle;
    (void)info;
#endif
    return esp_netif_receive(context, buffer, length, NULL);
}

static esp_err_t capture_tx(esp_eth_mac_t *mac, uint8_t *buffer, uint32_t length)
{
    packet_metadata_t packet;
    bool parsed = packet_parse(buffer, length, &packet);
    packet.time_ms = time_ms();
    esp_err_t result = s_transmit(mac, buffer, length);
    if (result == ESP_OK && parsed) {
        enqueue(&packet);
    }
    return result;
}

static void capture_task(void *context)
{
    (void)context;
    ESP_LOGI(TAG, "FLOW_COLUMNS,%s", FLOW_CSV_COLUMNS);
    uint64_t last_check = time_ms();
    while (true) {
        packet_metadata_t packet;
        if (xQueueReceive(s_packets, &packet, pdMS_TO_TICKS(250)) == pdPASS) {
            flow_table_update(&s_flows, &packet, emit_flow);
        } else {
            flow_table_expire(&s_flows, time_ms(), emit_flow);
        }
        uint64_t now_ms = time_ms();
        if (now_ms - last_check >= 1000) {
            unsigned dropped = atomic_exchange_explicit(&s_dropped, 0, memory_order_relaxed);
            if (dropped != 0) {
                ESP_LOGW(TAG, "Dropped %u packet observations in the capture queue", dropped);
            }
            last_check = now_ms;
        }
    }
}

esp_err_t packet_capture_start(esp_eth_handle_t handle, esp_eth_mac_t *mac, esp_netif_t *netif)
{
    s_packets = xQueueCreate(128, sizeof(packet_metadata_t));
    if (s_packets == NULL) {
        return ESP_ERR_NO_MEM;
    }
    TaskHandle_t task;
    if (xTaskCreate(capture_task, "netflow", 6144, NULL, 5, &task) != pdPASS) {
        vQueueDelete(s_packets);
        return ESP_ERR_NO_MEM;
    }
    esp_eth_ioctl(handle, ETH_CMD_G_MAC_ADDR, s_mac);
    esp_err_t result = esp_eth_update_input_path_info(handle, capture_rx, netif);
    if (result != ESP_OK) {
        vTaskDelete(task);
        vQueueDelete(s_packets);
        return result;
    }
    s_transmit = mac->transmit;
    mac->transmit = capture_tx;
    return ESP_OK;
}
