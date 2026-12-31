// Original SNTP server written for this project.
// Answers UDP 123 requests with the ESP system clock (NTP format).
// The clock is initialised in main.c to a plausible fixed epoch until
// it is set otherwise, so answers are never the 1970 epoch.
#include "sntp_server.h"
#include <string.h>
#include <time.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_log.h"

static const char *TAG = "sntp";
#define NTP_EPOCH_OFFSET 2208988800ULL

static void put_ts(uint8_t *dst)
{
    struct timeval tv; gettimeofday(&tv, NULL);
    uint64_t sec = (uint64_t)tv.tv_sec + NTP_EPOCH_OFFSET;
    uint32_t frac = (uint32_t)(((uint64_t)tv.tv_usec << 32) / 1000000ULL);
    dst[0] = (sec >> 24) & 0xFF; dst[1] = (sec >> 16) & 0xFF;
    dst[2] = (sec >> 8) & 0xFF;  dst[3] = sec & 0xFF;
    dst[4] = (frac >> 24) & 0xFF; dst[5] = (frac >> 16) & 0xFF;
    dst[6] = (frac >> 8) & 0xFF;  dst[7] = frac & 0xFF;
}

static void sntp_task(void *arg)
{
    int sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock < 0) { ESP_LOGE(TAG, "socket failed"); vTaskDelete(NULL); return; }
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(123);
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        ESP_LOGE(TAG, "bind 123 failed"); close(sock); vTaskDelete(NULL); return;
    }
    ESP_LOGI(TAG, "SNTP server listening on UDP 123");
    uint8_t rx[48];
    while (1) {
        struct sockaddr_in src; socklen_t slen = sizeof(src);
        int len = recvfrom(sock, rx, sizeof(rx), 0, (struct sockaddr *)&src, &slen);
        if (len < 48) continue;
        uint8_t tx[48] = {0};
        tx[0] = 0x24; // LI=0, VN=4, Mode=4 (server)
        tx[1] = 1;    // stratum 1
        tx[2] = rx[2];
        tx[3] = 0xEC;
        memcpy(&tx[12], "LOCL", 4);
        put_ts(&tx[16]);            // reference timestamp
        memcpy(&tx[24], &rx[40], 8); // originate = client transmit
        put_ts(&tx[32]);            // receive timestamp
        put_ts(&tx[40]);            // transmit timestamp
        sendto(sock, tx, sizeof(tx), 0, (struct sockaddr *)&src, slen);
    }
}

esp_err_t sntp_server_start(void)
{
    return xTaskCreate(sntp_task, "sntp", 4096, NULL, 5, NULL) == pdPASS ? ESP_OK : ESP_FAIL;
}
