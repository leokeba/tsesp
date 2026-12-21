// tsesp: a Tailscale node on an ESP32-WROOM-32U.
//
// Boot order is deliberate. Wi-Fi first, because without it nothing else can
// happen and because the setup portal is how credentials get in. Then the
// clock, then the node engine (node.c), which does everything Tailscale.
#include <stdio.h>
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_system.h"
#include "esp_log.h"
#include "esp_heap_caps.h"
#include "esp_timer.h"
#include <time.h>
#include "nvs_flash.h"
#include "esp_sntp.h"

#include "tsesp_selftest.h"
#include "net.h"
#include "device_nvs.h"
#include "node.h"
#include "logbuf.h"
#include "events.h"
#include "ota.h"

static const char *TAG = "tsesp";

// How often the setup portal gives the stored network another try, and how
// recently someone must have loaded the page for that to be put off.
#define PORTAL_RETRY_MS 120000
#define PORTAL_BUSY_MS  300000
// Nothing is retried during the first few minutes. Somebody who has just
// carried the device somewhere new needs the setup network to sit still long
// enough to join it and open the page; a power cut has nobody waiting, and
// does not care whether it heals in two minutes or five.
#define PORTAL_GRACE_MS 300000

static uint32_t now_ms(void) { return (uint32_t)(esp_timer_get_time() / 1000); }

// -------------------------------------------------------------------- boot

void app_main(void) {
    esp_err_t err;

    // Before anything that might fail: a log nobody can read is no log.
    logbuf_start();
    events_init();

    err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    ESP_ERROR_CHECK(err);

    printf("\n=== tsesp ===\n");

    // Said before anything else can fail: an image on trial goes back to the
    // previous one at the next boot unless it earns its place, and knowing
    // which of the two is running is the first thing to know.
    if (ota_running_state() == OTA_IMG_TRIAL)
        ESP_LOGW(TAG, "running %s ON TRIAL - it becomes permanent once the "
                      "tailnet is reachable again", ota_running_slot());
    else
        ESP_LOGI(TAG, "running %s", ota_running_slot());
    if (tsesp_crypto_selftest() != 0) {
        // Refusing to run is the right answer: a device whose crypto is wrong
        // would fail in ways that look like network problems.
        ESP_LOGE(TAG, "crypto self-test failed; refusing to continue");
        while (1) vTaskDelay(pdMS_TO_TICKS(10000));
    }

    if (!net_start()) {
        char ssid[24], p_ssid[WIFI_SSID_MAX], p_pass[WIFI_PASS_MAX];
        net_get_ap_ssid(ssid, sizeof(ssid));
        portal_start(true);
        ESP_LOGW(TAG, "");
        ESP_LOGW(TAG, "  ==> join wifi \"%s\" and the setup page should open", ssid);
        ESP_LOGW(TAG, "      or browse to http://192.168.4.1/");
        ESP_LOGW(TAG, "");

        // Not being able to join is not always permanent. After a power cut
        // this board is running in two seconds and the router takes a minute,
        // so the first attempt fails and the portal opens with nobody there to
        // see it. Retry by rebooting into the same join the boot path already
        // does, unless someone is at the setup page - a reboot would drop the
        // password they are halfway through typing.
        //
        // With no network stored there is nothing to retry, and the portal is
        // where the device belongs. Same when it has been carried somewhere
        // the stored network cannot reach: the retry simply never succeeds,
        // which costs one join attempt every two minutes and no more.
        for (;;) {
            vTaskDelay(pdMS_TO_TICKS(PORTAL_RETRY_MS));
            if (now_ms() < PORTAL_GRACE_MS) continue;
            if (!device_wifi_get(p_ssid, sizeof(p_ssid), p_pass, sizeof(p_pass)))
                continue;
            if (portal_idle_ms() < PORTAL_BUSY_MS) continue;
            ESP_LOGW(TAG, "retrying %s; rebooting into the join", p_ssid);
            esp_restart();
        }
    }

    portal_start(false);

    // WireGuard timestamps need a real clock, and so does certificate
    // validation. Both fail quietly with a 1970 date.
    esp_sntp_setoperatingmode(ESP_SNTP_OPMODE_POLL);
    esp_sntp_setservername(0, "pool.ntp.org");
    esp_sntp_init();
    {
        int tries;
        time_t t = 0;
        for (tries = 0; tries < 20; tries++) {
            time(&t);
            if (t > 1700000000) break;
            vTaskDelay(pdMS_TO_TICKS(500));
        }
        ESP_LOGI(TAG, "clock: %s", t > 1700000000 ? "set from ntp" : "NOT SET");
    }

    ESP_LOGI(TAG, "free heap before the tailnet: %u",
             (unsigned)heap_caps_get_free_size(MALLOC_CAP_8BIT));
    node_start();
}
