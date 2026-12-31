idf_component_register(SRCS "main.c" "dns_server.c" "sntp_server.c" "http_server.c"
                       INCLUDE_DIRS ".")
spiffs_create_partition_image(storage ../files FLASH_IN_PROJECT)
