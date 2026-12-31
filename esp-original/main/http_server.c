// Original HTTP server written for this project.
// "/" serves a built-in guidance page. Any other path is served as a
// static file from the SPIFFS partition mounted at /files, so payload
// files placed in the project's files/ folder at build time (or later
// written into that partition) are delivered exactly as stored.
// A request for "/files/<name>" is treated the same as "/<name>".
#include "http_server.h"
#include <string.h>
#include <stdio.h>
#include <sys/stat.h>
#include "esp_log.h"
#include "esp_http_server.h"

static const char *TAG = "http";

static const char *INDEX_HTML =
"<!DOCTYPE html><html><head><meta charset=\"utf-8\">"
"<title>PSPortalJailbreak</title></head><body>"
"<h1>PSPortalJailbreak</h1>"
"<p>Connection OK. This access point is running the original firmware "
"built for the Windows 10 + ESP software.</p>"
"<p>Static files are served from the /files partition. "
"Example: /hello.txt</p>"
"</body></html>";

static const char *content_type(const char *path)
{
    if (strstr(path, ".html")) return "text/html";
    if (strstr(path, ".js")) return "application/javascript";
    if (strstr(path, ".css")) return "text/css";
    if (strstr(path, ".json")) return "application/json";
    if (strstr(path, ".txt")) return "text/plain";
    if (strstr(path, ".png")) return "image/png";
    if (strstr(path, ".jpg")) return "image/jpeg";
    return "application/octet-stream";
}

static esp_err_t root_handler(httpd_req_t *req)
{
    httpd_resp_set_type(req, "text/html");
    return httpd_resp_send(req, INDEX_HTML, HTTPD_RESP_USE_STRLEN);
}

static esp_err_t file_handler(httpd_req_t *req)
{
    char rel[1024];
    const char *uri = req->uri;
    if (strncmp(uri, "/files/", 7) == 0) uri += 7;
    else if (uri[0] == '/') uri += 1;
    // Reject path traversal.
    if (strstr(uri, "..")) {
        httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "bad path");
        return ESP_OK;
    }
    snprintf(rel, sizeof(rel), "/files/%s", uri);
    FILE *f = fopen(rel, "rb");
    if (!f) {
        httpd_resp_send_err(req, HTTPD_404_NOT_FOUND, "not found");
        return ESP_OK;
    }
    httpd_resp_set_type(req, content_type(rel));
    char buf[1024];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
        if (httpd_resp_send_chunk(req, buf, n) != ESP_OK) { fclose(f); return ESP_FAIL; }
    }
    fclose(f);
    return httpd_resp_send_chunk(req, NULL, 0);
}

esp_err_t http_server_start(void)
{
    httpd_handle_t server = NULL;
    httpd_config_t config = HTTPD_DEFAULT_CONFIG();
    config.uri_match_fn = httpd_uri_match_wildcard;
    config.max_uri_handlers = 4;
    esp_err_t err = httpd_start(&server, &config);
    if (err != ESP_OK) return err;
    httpd_uri_t root = { .uri = "/", .method = HTTP_GET, .handler = root_handler };
    httpd_register_uri_handler(server, &root);
    httpd_uri_t files = { .uri = "/*", .method = HTTP_GET, .handler = file_handler };
    httpd_register_uri_handler(server, &files);
    ESP_LOGI(TAG, "HTTP server listening on port 80");
    return ESP_OK;
}
