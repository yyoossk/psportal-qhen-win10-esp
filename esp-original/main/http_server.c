// Original HTTP server written for this project.
// "/" serves a built-in guidance page. Any other path is served as a
// static file from the SPIFFS partition mounted at /files, so payload
// files placed in the project's files/ folder at build time (or later
// written into that partition) are delivered exactly as stored.
// A request for "/files/<name>" is treated the same as "/<name>".
#include "http_server.h"
#include <string.h>
#include <strings.h>
#include <stdbool.h>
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

// Case-insensitive suffix test, so a type is chosen only by the real
// extension at the end of the name (".json" must not match ".js",
// and a ".js" appearing mid-name must not win over the true suffix).
static bool ends_with_ci(const char *path, const char *suffix)
{
    size_t plen = strlen(path), slen = strlen(suffix);
    if (plen < slen) return false;
    return strcasecmp(path + plen - slen, suffix) == 0;
}

static const char *content_type(const char *path)
{
    if (ends_with_ci(path, ".html") || ends_with_ci(path, ".htm")) return "text/html";
    if (ends_with_ci(path, ".js")) return "application/javascript";
    if (ends_with_ci(path, ".css")) return "text/css";
    if (ends_with_ci(path, ".json")) return "application/json";
    if (ends_with_ci(path, ".txt")) return "text/plain";
    if (ends_with_ci(path, ".png")) return "image/png";
    if (ends_with_ci(path, ".jpg") || ends_with_ci(path, ".jpeg")) return "image/jpeg";
    return "application/octet-stream";
}

static int hex_val(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static esp_err_t root_handler(httpd_req_t *req)
{
    httpd_resp_set_type(req, "text/html");
    return httpd_resp_send(req, INDEX_HTML, HTTPD_RESP_USE_STRLEN);
}

static esp_err_t file_handler(httpd_req_t *req)
{
    char rel[1024];
    // req->uri carries any query string, which is not part of the file
    // name: work on a mutable copy, drop everything from '?' on, then
    // percent-decode in place (decoding only ever shrinks the string),
    // so escaped names find their file. Invalid escapes are kept as-is.
    char path[1024];
    snprintf(path, sizeof(path), "%s", req->uri);
    char *query = strchr(path, '?');
    if (query) *query = '\0';
    for (char *r = path, *w = path; ; r++, w++) {
        if (r[0] == '%' && hex_val(r[1]) >= 0 && hex_val(r[2]) >= 0) {
            *w = (char)(hex_val(r[1]) * 16 + hex_val(r[2]));
            r += 2;
        } else {
            *w = *r;
        }
        if (*r == '\0') break;
    }
    const char *uri = path;
    if (strncmp(uri, "/files/", 7) == 0) uri += 7;
    else if (uri[0] == '/') uri += 1;
    // Reject path traversal. Checked after decoding, so an escaped
    // "%2e%2e" cannot slip past.
    if (strstr(uri, "..")) {
        httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "bad path");
        return ESP_OK;
    }
    if (snprintf(rel, sizeof(rel), "/files/%s", uri) >= (int)sizeof(rel)) {
        httpd_resp_send_err(req, HTTPD_404_NOT_FOUND, "not found");
        return ESP_OK;
    }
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
