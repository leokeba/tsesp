// Persistent device state: the node engine's identity, and the Wi-Fi
// credentials the user typed into the setup page.
//
// The keys must survive reboots. Losing them turns the device into a
// different machine that has to be approved again.
#ifndef DEVICE_NVS_H
#define DEVICE_NVS_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "esp_err.h"

#define WIFI_SSID_MAX 33
#define WIFI_PASS_MAX 65

// The node engine's state blob (keys, registration, a relay that worked):
// its length, 0 if there is none, -1 if it cannot be read. Saving len 0
// erases it.
int       device_node_state_get(uint8_t *buf, size_t cap);
esp_err_t device_node_state_set(const uint8_t *buf, size_t len);

// The identity the firmware kept before the engine: machine and node keys.
// Read once, to carry the device over as the same node, and left in place
// so an image rolled back by OTA still finds it. False if there is none.
bool      device_legacy_keys_get(uint8_t machine[32], uint8_t node[32]);

// Forgets the identity, so the next boot registers as a new device.
esp_err_t device_keys_erase(void);

bool      device_wifi_get(char *ssid, size_t ssid_cap, char *pass, size_t pass_cap);
esp_err_t device_wifi_set(const char *ssid, const char *pass);
esp_err_t device_wifi_erase(void);

bool      device_is_registered(void);
esp_err_t device_set_registered(bool yes);

// The panel's language, once someone has actually picked one: 0 Turkish,
// 1 English. Returns false - leaving *en untouched - until that first pick,
// so the caller can tell "never chosen" apart from "chose Turkish" and fall
// back to the browser's own Accept-Language for that first request instead
// of guessing.
bool      device_lang_pref(bool *en);
esp_err_t device_set_lang_en(bool en);

// The relay region that last carried a packet from a peer to this device.
// Choosing the relay afresh at every boot can land on one that peers cannot
// reach us through; one that has demonstrably worked is the better bet.
bool      device_relay_get(uint16_t *region);
esp_err_t device_relay_set(uint16_t region);

#endif
