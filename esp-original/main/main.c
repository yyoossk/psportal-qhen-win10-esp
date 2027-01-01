// Original firmware written for this project (no upstream code).
// Wi-Fi AP "PSPortalJailbreak" at 192.168.4.1, DNS, SNTP and HTTP servers.
#include <string.h>
#include <time.h>
#include <sys/time.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_log.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "nvs_flash.h"
#include "esp_spiffs.h"
#include "lwip/ip_addr.h"
#include "dns_server.h"
#include "sntp_server.h"
#include "http_server.h"

static const char *TAG = "main";
#define AP_SSID "PSPortalJailbreak"

static void init_clock(void)
{
    struct timeval tv = { .tv_sec = 1767225600, .tv_usec = 0 }; // 2026-01-01 UTC
    struct timeval now; gettimeofday(&now, NULL);
    if (now.tv_sec < tv.tv_sec) settimeofday(&tv, NULL);
}

static void mount_files(void)
{
    esp_vfs_spiffs_conf_t conf = {
        .base_path = "/files",
        .partition_label = "storage",
        .max_files = 8,
        // Never format on mount failure: a missing or damaged image
        // must be reported (below) and left untouched, not silently
        // erased. The merged distribution binary always carries a
        // valid storage image, so a failure here means the partition
        // was not written or was corrupted.
        .format_if_mount_failed = false,
    };
    esp_err_t err = esp_vfs_spiffs_register(&conf);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "SPIFFS mount failed: %s; partition left untouched, "
                      "no files will be served", esp_err_to_name(err));
        return;
    }
    size_t total = 0, used = 0;
    esp_spiffs_info(conf.partition_label, &total, &used);
    ESP_LOGI(TAG, "/files mounted: total=%u used=%u", (unsigned)total, (unsigned)used);
}

static void wifi_ap_start(void)
{
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_t *ap = esp_netif_create_default_wifi_ap();
    // Default AP address is 192.168.4.1; set it explicitly to be certain.
    esp_netif_ip_info_t ip = {0};
    IP4_ADDR(&ip.ip, 192, 168, 4, 1);
    IP4_ADDR(&ip.gw, 192, 168, 4, 1);
    IP4_ADDR(&ip.netmask, 255, 255, 255, 0);
    esp_netif_dhcps_stop(ap);
    esp_netif_set_ip_info(ap, &ip);
    esp_netif_dhcps_start(ap);

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    wifi_config_t wc = {0};
    memcpy(wc.ap.ssid, AP_SSID, strlen(AP_SSID));
    wc.ap.ssid_len = strlen(AP_SSID);
    wc.ap.channel = 6;
    wc.ap.authmode = WIFI_AUTH_OPEN;
    wc.ap.max_connection = 4;
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_AP));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP, &wc));
    ESP_ERROR_CHECK(esp_wifi_start());
    ESP_LOGI(TAG, "Wi-Fi AP \"%s\" started, IP 192.168.4.1", AP_SSID);
}

void app_main(void)
{
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    ESP_ERROR_CHECK(err);
    init_clock();
    wifi_ap_start();
    mount_files();
    ESP_ERROR_CHECK(dns_server_start());
    ESP_ERROR_CHECK(sntp_server_start());
    ESP_ERROR_CHECK(http_server_start());
    ESP_LOGI(TAG, "all servers started");
}
