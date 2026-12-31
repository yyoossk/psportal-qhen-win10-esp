// Original DNS server written for this project.
// Answers every A query with 192.168.4.1 (the access point address).
#include "dns_server.h"
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_log.h"

static const char *TAG = "dns";

static void dns_task(void *arg)
{
    int sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock < 0) { ESP_LOGE(TAG, "socket failed"); vTaskDelete(NULL); return; }
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(53);
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        ESP_LOGE(TAG, "bind 53 failed"); close(sock); vTaskDelete(NULL); return;
    }
    ESP_LOGI(TAG, "DNS server listening on UDP 53");
    uint8_t rx[512];
    uint8_t tx[512 + 16];
    while (1) {
        struct sockaddr_in src; socklen_t slen = sizeof(src);
        int len = recvfrom(sock, rx, sizeof(rx), 0, (struct sockaddr *)&src, &slen);
        if (len < 12) continue;
        // Find end of the first question: labels, 0x00, qtype(2), qclass(2)
        int i = 12;
        while (i < len && rx[i] != 0) i += rx[i] + 1;
        int qend = i + 1 + 4; // zero byte + qtype + qclass
        if (qend > len || qend + 16 > (int)sizeof(tx)) continue;
        memcpy(tx, rx, qend);
        tx[2] = 0x81; tx[3] = 0x80;          // response, recursion available
        tx[4] = 0; tx[5] = 1;                // QDCOUNT = 1
        tx[6] = 0; tx[7] = 1;                // ANCOUNT = 1
        tx[8] = 0; tx[9] = 0;                // NSCOUNT = 0
        tx[10] = 0; tx[11] = 0;              // ARCOUNT = 0
        int p = qend;
        tx[p++] = 0xC0; tx[p++] = 0x0C;      // name pointer to question
        tx[p++] = 0; tx[p++] = 1;            // TYPE A
        tx[p++] = 0; tx[p++] = 1;            // CLASS IN
        tx[p++] = 0; tx[p++] = 0; tx[p++] = 0; tx[p++] = 60; // TTL 60
        tx[p++] = 0; tx[p++] = 4;            // RDLENGTH 4
        tx[p++] = 192; tx[p++] = 168; tx[p++] = 4; tx[p++] = 1;
        sendto(sock, tx, p, 0, (struct sockaddr *)&src, slen);
    }
}

esp_err_t dns_server_start(void)
{
    return xTaskCreate(dns_task, "dns", 4096, NULL, 5, NULL) == pdPASS ? ESP_OK : ESP_FAIL;
}
