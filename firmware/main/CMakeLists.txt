idf_component_register(
    SRCS "main.c" "device_nvs.c" "net.c" "portal.c" "esp_io.c" "peers.c" "magic.c" "tls_io.c" "derp_task.c" "tun.c" "ota.c" "logbuf.c" "events.c"
    INCLUDE_DIRS "."
    REQUIRES tsesp esp_timer mbedtls nvs_flash esp_wifi esp_netif
             esp_event esp_http_server lwip esp-tls app_update spi_flash
    EMBED_FILES "apple_touch_icon.png"
)
