// tsesp: a Tailscale node on an ESP32-WROOM-32U.
//
// Boot order is deliberate. Wi-Fi first, because without it nothing else can
// happen and because the setup portal is how credentials get in. Then the
// identity from flash, then the control plane, driven by the same state
// machine the host tests exercise.
#include <stdio.h>
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_system.h"
#include "esp_log.h"
#include "esp_heap_caps.h"
#include "esp_timer.h"
#include "esp_random.h"
#include <time.h>
#include "nvs_flash.h"
#include "esp_sntp.h"

#include "tscrypto.h"
#include "ts2021.h"
#include "ts_control.h"
#include "ts_client.h"
#include "tsesp_selftest.h"
#include "esp_io.h"
#include "net.h"
#include "device_nvs.h"
#include "peers.h"
#include "magic.h"
#include "derp_task.h"
#include "tun.h"
#include "logbuf.h"
#include "events.h"
#include "ota.h"
#include "esp_netif.h"
#include "lwip/inet.h"

static const char *TAG = "tsesp";

#define CONTROL_HOST "controlplane.tailscale.com"
#define CONTROL_PORT "80"
// Experiment: what the request body claims, separate from the Noise
// handshake version. Lower values ask control to behave like it would
// for a client that cannot exchange endpoints over DERP.
#ifndef TSESP_MAP_CAPVER
#define TSESP_MAP_CAPVER 0    /* 0 = use the protocol version */
#endif
// A streaming map session sits idle between updates; the server sends a
// keep-alive well inside this.
#define SOCKET_TIMEOUT_S 120
// How often the setup portal gives the stored network another try, and how
// recently someone must have loaded the page for that to be put off.
#define PORTAL_RETRY_MS 120000
#define PORTAL_BUSY_MS  300000
// Nothing is retried during the first few minutes. Somebody who has just
// carried the device somewhere new needs the setup network to sit still long
// enough to join it and open the page; a power cut has nobody waiting, and
// does not care whether it heals in two minutes or five.
#define PORTAL_GRACE_MS 300000
// How long a freshly uploaded image has to stay up before it is made
// permanent. Reaching the netmap is the proof that it can still be reached at
// all; the two minutes are the second half of the test, because an image that
// registers and then panics would otherwise confirm itself and leave the
// device rebooting in a house where nobody can intervene.
#define OTA_TRIAL_MS 120000

static uint8_t s_machine[32], s_node_priv[32], s_disco_priv[32];
static uint8_t s_node_pub[32], s_disco_pub[32], s_control_pub[32];

static ts_control     *s_tc;          // 13.5 KB: heap, never the stack
static esp_io          s_io;
static ts_netmap_parser s_netmap;
static ts_client       s_client;

static char s_tailnet_addr[48];
static char s_magic_name[TS_NAME_STR];
static char s_login_url[TS_AUTH_URL_MAX];
static bool s_stun_done;
static volatile bool s_push_wanted;
static uint32_t s_last_push_ms;
static char s_local_ep[32];      // 192.168.x.y:41641
static char s_route[24];         // the LAN we offer to route for
static uint32_t s_lan_addr;      // the address the route below was derived from
// The same LAN for the netmap parser, which forgets it on every init.
static uint8_t s_lan_v4[4], s_lan_prefix;
static int s_route_approved = -1;   // -1 until a netmap restates our own record
static char s_public_ep[52];     // what STUN told us, if anything

static void log_request_body(const char *body, size_t len) {
    // Split across lines: the log macro truncates long messages.
    size_t i;
    ESP_LOGI(TAG, "MapRequest (%u bytes):", (unsigned)len);
    for (i = 0; i < len; i += 120)
        ESP_LOGI(TAG, "  %.*s", (int)(len - i > 120 ? 120 : len - i), body + i);
}

static uint32_t now_ms(void) { return (uint32_t)(esp_timer_get_time() / 1000); }

static void publish_status(const char *state) {
    portal_status st = {
        .state = state,
        .tailnet_addr = s_tailnet_addr,
        .name = s_magic_name,
        .login_url = s_login_url,
        .route = s_route,
        .route_approved = s_route_approved,
        .peers = peers_count(),
        .paths_up = magic_paths_up(),
        .free_heap = (unsigned)heap_caps_get_free_size(MALLOC_CAP_8BIT),
    };
    portal_set_status(&st);
}

// ------------------------------------------------------------ control plane

static void on_peer(void *ctx, const ts_peer *p) {
    peer_entry *e;
    (void)ctx;

    // Merge rather than replace: an incremental update carries the peer's
    // identity and little else, and overwriting would drop its endpoints.
    e = peers_upsert(p);
    if (!e) return;
    ESP_LOGI(TAG, "peer %-36s %s  %-19s endpoints=%d%s",
             e->name[0] ? e->name : "(unnamed)",
             e->online ? "online " : "offline",
             e->addr[0] ? e->addr : "-",
             e->nendpoints, p->from_changed ? "  (update)" : "");
}

static void on_peer_removed(void *ctx, uint64_t id) {
    (void)ctx;
    ESP_LOGI(TAG, "peer %llu left the tailnet", (unsigned long long)id);
    peers_remove(id);
}

static int on_netmap_message(void *ctx, const ts_netmap_info *info) {
    (void)ctx;

    // The map request carries our home relay, and it was not known when this
    // session opened. Ending the session makes the next one report it.
    // Once the relay is up we know our home region, which is part of what
    // control needs. Ending this session is the simplest way to get back to
    // a point where a second connection can be opened safely.
    if (derp_task_take_changed() && derp_task_region()) {
        ESP_LOGI(TAG, "relay up; will report our endpoints");
        s_push_wanted = true;
        return 1;
    }
    if (info->self_naddrs)
        snprintf(s_tailnet_addr, sizeof(s_tailnet_addr), "%s", info->self_addrs[0]);
    if (info->self_name[0]) {
        // Drop the trailing dot the control plane includes; it is correct DNS
        // and looks like a typo to everyone else.
        size_t n = strlen(info->self_name);
        snprintf(s_magic_name, sizeof(s_magic_name), "%.*s",
                 (int)(n && info->self_name[n - 1] == '.' ? n - 1 : n), info->self_name);
    }
    // The relay hostnames only exist inside the netmap, so this is the first
    // moment the device knows where to connect.
    //
    // Which region to use is chosen by looking at the peers: they are the
    // machines this device actually talks to, and they have already measured
    // their own latencies. Following the majority lands on a relay that is
    // near them, and near us, without probing anything - which matters here
    // because this ISP blackholes the UDP that probing would use.
    //
    // The majority is not stable, though: it is taken from whichever peers
    // the first netmap happens to describe, and it has come out as Amsterdam
    // on one boot and Frankfurt on the next. On the Amsterdam boot a peer
    // that can only reach this device through a relay (this ISP's NAT gives
    // it no direct path) never got a packet through, for twenty minutes,
    // while Frankfurt worked at once - before and after. So a region that
    // has actually delivered a peer's packet is remembered (see derp_task.c)
    // and preferred over a fresh count, as long as the netmap still lists it.
    if (info->nderp > 0 && !derp_task_region()) {
        int counts[TS_MAX_DERP_REGIONS];
        int i, j, best = 0, n = peers_count();
        uint16_t saved = 0;
        bool remembered = false;

        memset(counts, 0, sizeof(counts));
        for (i = 0; i < n; i++) {
            peer_entry *e = peers_at(i);
            if (!e || !e->home_derp) continue;
            for (j = 0; j < info->nderp; j++)
                if (info->derp[j].region_id == e->home_derp) counts[j]++;
        }
        for (j = 1; j < info->nderp; j++)
            if (counts[j] > counts[best]) best = j;

        if (device_relay_get(&saved)) {
            for (j = 0; j < info->nderp; j++) {
                if (info->derp[j].region_id == saved && info->derp[j].host[0]) {
                    best = j;
                    remembered = true;
                    break;
                }
            }
        }

        if (info->derp[best].host[0]) {
            if (remembered)
                ESP_LOGI(TAG, "relay region %u (%s) chosen; it delivered last time "
                              "(%d of %d peers use it)",
                         info->derp[best].region_id, info->derp[best].code,
                         counts[best], n);
            else
                ESP_LOGI(TAG, "relay region %u (%s) chosen; %d of %d peers use it",
                         info->derp[best].region_id, info->derp[best].code,
                         counts[best], n);
            events_add(EV_RELAY_CHOSEN, info->derp[best].region_id,
                       remembered ? -1 : counts[best]);
            derp_task_set_region(info->derp[best].region_id,
                                 info->derp[best].host, info->derp[best].code);
        }
    }

    // Hand the freshly merged table to path discovery, then let it probe.
    magic_sync_peers();

    // Only a message that restates our own record says anything about this;
    // an incremental update carries peers only.
    // Our own tailnet address arrives with the netmap, and the interface
    // cannot exist before we know it.
    if (info->self_naddrs && !tun_is_up()) {
        unsigned a, b, c, d;
        if (sscanf(info->self_addrs[0], "%u.%u.%u.%u", &a, &b, &c, &d) == 4) {
            uint32_t ip = (uint32_t)a | ((uint32_t)b << 8) |
                          ((uint32_t)c << 16) | ((uint32_t)d << 24);
            tun_start(ip, magic_tun_sender());
        }
    }

    if (info->self_naddrs) {
        int i;
        for (i = 0; i < info->self_nendpoints; i++)
            ESP_LOGI(TAG, "control plane lists us at %s", info->self_endpoints[i]);
        if (!info->self_nendpoints)
            ESP_LOGW(TAG, "control plane lists no endpoints for us; peers have "
                          "no address to reach this device at");
    }

    // The approval for our subnet route lives in the admin console, and the
    // netmap is where the answer comes back. Worth saying out loud in both
    // directions: somebody may click approve days after the device shipped,
    // and a route can be revoked just as quietly.
    if (info->self_naddrs && s_route[0] && info->self_has_allowed_ips) {
        int approved = 0, i;
        for (i = 0; i < info->self_nroutes; i++)
            if (strcmp(info->self_routes[i], s_route) == 0) approved = 1;
        if (approved != s_route_approved) {
            if (approved)
                ESP_LOGI(TAG, "route %s approved; peers can reach that network "
                              "through this device", s_route);
            else
                ESP_LOGW(TAG, "route %s advertised but NOT approved; approve it in "
                              "the admin console or no peer will send LAN traffic "
                              "here", s_route);
            s_route_approved = approved;
        }
    }

    ESP_LOGI(TAG, "netmap #%d: %s, %d peers known, heap %u",
             info->message_count,
             info->self_name[0] ? info->self_name : "(no name yet)",
             peers_count(),
             (unsigned)heap_caps_get_free_size(MALLOC_CAP_8BIT));

    // One STUN lookup, from the same socket DISCO uses, so the address we
    // learn is the mapping that socket actually has.
    if (!s_stun_done) {
        s_stun_done = true;
        magic_request_stun();
    }

    // Whatever else this message was for, it is proof that this image can
    // reach the tailnet. Together with the clock, that is everything a
    // freshly uploaded image has to show before it stops being provisional.
    if (now_ms() > OTA_TRIAL_MS) ota_confirm();

    publish_status("running");
    return 0;      // keep the session open
}

static int open_control(void) {
    uint8_t eph[32];

    esp_io_close(&s_io);
    if (esp_io_connect(&s_io, CONTROL_HOST, CONTROL_PORT, SOCKET_TIMEOUT_S) != 0)
        return -1;

    esp_fill_random(eph, sizeof(eph));
    if (ts_control_connect(s_tc, &s_io.io, CONTROL_HOST,
                           s_machine, s_control_pub, eph) != 0) {
        esp_io_close(&s_io);
        return -1;
    }
    return 0;
}

static ts_result do_register(const char *followup) {
    ts_register_req req = {0};
    ts_register_resp resp;
    int rc;

    req.node_pub = s_node_pub;
    req.hostname = "tsesp";
    req.followup = followup;

    rc = ts_control_register(s_tc, &req, &resp);
    if (rc != 0) {
        if (resp.http_status == 429) return TS_ERR_RATE_LIMITED;
        if (resp.error[0]) ESP_LOGW(TAG, "register: %s", resp.error);
        return TS_ERR_TRANSPORT;
    }
    if (resp.auth_url[0]) {
        snprintf(s_login_url, sizeof(s_login_url), "%s", resp.auth_url);
        return TS_ERR_NEEDS_LOGIN;
    }
    if (resp.machine_authorized) {
        s_login_url[0] = '\0';
        ESP_LOGI(TAG, "registered as %s", resp.login_name);
        device_set_registered(true);
        return TS_OK;
    }
    return TS_ERR_AUTH;
}

// Our own addresses, as peers should try them: the one on this LAN, and the
// one the world sees. Without these the control plane hands peers nothing and
// no one can start a conversation with this device.
static void collect_endpoints(ts_map_req *req) {
    esp_netif_ip_info_t ip;
    esp_netif_t *nif = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");

    req->nendpoints = 0;
    if (nif && esp_netif_get_ip_info(nif, &ip) == ESP_OK && ip.ip.addr) {
        snprintf(s_local_ep, sizeof(s_local_ep), IPSTR ":%d",
                 IP2STR(&ip.ip), MAGIC_PORT);
        req->endpoints[req->nendpoints++] = s_local_ep;
    }
    if (magic_get_public(s_public_ep, sizeof(s_public_ep)) && s_public_ep[0])
        req->endpoints[req->nendpoints++] = s_public_ep;
}

// Tells control where we are, on its own short-lived connection. The
// streaming session stays open; this is the request shape tailcfg documents
// for exactly that.
static void push_endpoints(void) {
    ts_map_req req;
    ts_control *tc;
    esp_io io;
    uint8_t eph[32];
    int status = 0, rc;

    tc = calloc(1, sizeof(*tc));
    if (!tc) return;
    io.fd = -1;

    if (esp_io_connect(&io, CONTROL_HOST, CONTROL_PORT, 20) != 0) { free(tc); return; }
    esp_fill_random(eph, sizeof(eph));
    if (ts_control_connect(tc, &io.io, CONTROL_HOST, s_machine, s_control_pub, eph) != 0) {
        esp_io_close(&io);
        free(tc);
        return;
    }

    memset(&req, 0, sizeof(req));
    req.node_pub = s_node_pub;
    req.disco_pub = s_disco_pub;
    req.hostname = "tsesp";
    req.preferred_derp = derp_task_region();
    req.working_udp = 1;
    collect_endpoints(&req);
    if (s_route[0]) {
        req.routes[0] = s_route;
        req.nroutes = 1;
    }

    rc = ts_control_update_endpoints(tc, &req, &status);
    ESP_LOGI(TAG, "endpoint update: rc=%d http=%d, %d endpoint(s), derp %u, routes %s",
             rc, status, req.nendpoints, derp_task_region(),
             req.nroutes ? req.routes[0] : "none");

    esp_io_close(&io);
    free(tc);
}

static ts_result do_map(void) {
    ts_map_req req = {0};
    int rc, status = 0;

    req.node_pub = s_node_pub;
    req.disco_pub = s_disco_pub;
    req.hostname = "tsesp";
    req.stream = 1;
    // Region 4 is what every other node in this tailnet uses. We cannot
    // actually relay through it yet, so this is provisional: it exists to
    // make the control plane treat us as a reachable node and hand our disco
    // key to peers. Once DERP is implemented this becomes a measured value.
    req.capver = TSESP_MAP_CAPVER;
    req.preferred_derp = derp_task_region();
    req.working_udp = 1;
    if (s_route[0]) {
        req.routes[0] = s_route;
        req.nroutes = 1;
    }
    collect_endpoints(&req);
    if (s_route[0]) {
        req.routes[0] = s_route;
        req.nroutes = 1;
    }
    if (req.nendpoints)
        ESP_LOGI(TAG, "advertising %d endpoint(s): %s%s%s", req.nendpoints,
                 req.endpoints[0],
                 req.nendpoints > 1 ? ", " : "",
                 req.nendpoints > 1 ? req.endpoints[1] : "");

    ts_netmap_parser_init(&s_netmap, on_peer, NULL);
    ts_netmap_parser_on_message(&s_netmap, on_netmap_message);
    ts_netmap_parser_on_removed(&s_netmap, on_peer_removed);
    if (s_lan_prefix) ts_netmap_set_local_v4(&s_netmap, s_lan_v4, s_lan_prefix);

    rc = ts_control_map(s_tc, &req, &s_netmap, &status);
    ESP_LOGW(TAG, "map session ended rc=%d http=%d", rc, status);
    events_add(EV_MAP_ENDED, rc, status);
    if (status == 401 || status == 403) return TS_ERR_AUTH;
    return rc == 0 ? TS_OK : TS_ERR_TRANSPORT;
}

static void control_task(void *arg) {
    (void)arg;

    for (;;) {
        ts_action act = ts_client_next(&s_client, now_ms());
        ts_result res = TS_OK;

        switch (act.kind) {
        case TS_ACT_WAIT:
            publish_status(ts_client_state_name(s_client.state));
            // Real clients re-announce as their addresses change; doing it
            // on a timer also covers a relay that came up after the last one.
            if (s_push_wanted ||
                (uint32_t)(now_ms() - s_last_push_ms) > 60000) {
                s_push_wanted = false;
                s_last_push_ms = now_ms();
                push_endpoints();
            }
            vTaskDelay(pdMS_TO_TICKS(act.wait_ms ? act.wait_ms : 200));
            continue;

        case TS_ACT_CONNECT:
            publish_status("connecting");
            ESP_LOGI(TAG, "connecting to %s:%s", CONTROL_HOST, CONTROL_PORT);
            res = open_control() == 0 ? TS_OK : TS_ERR_TRANSPORT;
            if (res == TS_OK) ESP_LOGI(TAG, "control channel up (noise + http/2)");
            break;

        case TS_ACT_REGISTER:
            publish_status("registering");
            res = do_register(NULL);
            break;

        case TS_ACT_SHOW_LOGIN:
            ESP_LOGW(TAG, "");
            ESP_LOGW(TAG, "  ==> approve this device:  %s", act.login_url);
            ESP_LOGW(TAG, "      (also on the device's own status page)");
            ESP_LOGW(TAG, "");
            publish_status("waiting for login");
            continue;                       // no result to report

        case TS_ACT_POLL_LOGIN:
            // Followup re-opens the request and blocks server-side until a
            // human clicks, so the connection has to be fresh each time.
            if (open_control() != 0) { res = TS_ERR_TRANSPORT; break; }
            res = do_register(act.login_url);
            break;

        case TS_ACT_MAP:
            publish_status("fetching netmap");
            res = do_map();
            break;

        case TS_ACT_STOP:
            publish_status("stopped");
            ESP_LOGE(TAG, "stopped; fix the problem and reboot");
            vTaskDelay(pdMS_TO_TICKS(10000));
            continue;
        }

        ts_client_report(&s_client, act.kind, res, s_login_url, now_ms());
        if (res != TS_OK) esp_io_close(&s_io);
    }
}

// --------------------------------------------------------------- local net

// Everything this device derives from the address its own router gave it.
//
// Called again whenever that address changes, which is what a modem reboot
// can do: a stale route is advertised for a network that no longer exists,
// and NAPT keeps rewriting to an address the interface no longer holds, so
// subnet routing goes quiet with nothing in the log to say why.
static void apply_lan_config(void) {
    esp_netif_ip_info_t ip;
    esp_netif_t *nif = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
    uint32_t host_order, mask;
    uint8_t v4[4], net[4];
    char was[sizeof(s_route)];
    int prefix = 0;

    if (!nif || esp_netif_get_ip_info(nif, &ip) != ESP_OK || !ip.ip.addr) return;
    if (s_lan_addr == ip.ip.addr) return;          // same address, nothing to redo

    host_order = ntohl(ip.ip.addr);
    mask = ntohl(ip.netmask.addr);
    v4[0] = (uint8_t)(host_order >> 24); v4[1] = (uint8_t)(host_order >> 16);
    v4[2] = (uint8_t)(host_order >> 8);  v4[3] = (uint8_t)host_order;

    // Read the prefix length off the interface rather than assuming
    // /24. Plenty of routers hand out something else, and a wrong
    // prefix means advertising a route that does not match the LAN.
    while (prefix < 32 && (mask & (0x80000000u >> prefix))) prefix++;
    if (prefix == 0 || prefix > 30) prefix = 24;   // nothing sane: fall back

    // Picked up by the next map session; the one running keeps the old LAN.
    memcpy(s_lan_v4, v4, 4);
    s_lan_prefix = (uint8_t)prefix;

    snprintf(was, sizeof(was), "%s", s_route);
    {
        uint32_t network = host_order & mask;
        net[0] = (uint8_t)(network >> 24); net[1] = (uint8_t)(network >> 16);
        net[2] = (uint8_t)(network >> 8);  net[3] = (uint8_t)network;
        snprintf(s_route, sizeof(s_route), "%u.%u.%u.%u/%d",
                 net[0], net[1], net[2], net[3], prefix);
    }
    ESP_LOGI(TAG, "local network %s (this device is %u.%u.%u.%u)",
             s_route, v4[0], v4[1], v4[2], v4[3]);

    // Masquerading lives on the tunnel interface, not here - see tun_start()
    // for why that is the only side it can live on. Nothing about it needs
    // redoing when the router hands out a different address either: lwIP takes
    // the address it rewrites to from the outgoing interface at forward time,
    // which is this one, whatever it happens to be by then.
    s_lan_addr = ip.ip.addr;
    ESP_LOGI(TAG, "offering %s as a route "
                  "(approve it in the admin console)", s_route);

    // Peers were handed our old address and the old route. Neither is true
    // any more, so say so now rather than at the next sixty-second tick.
    if (was[0] && strcmp(was, s_route) != 0) {
        ESP_LOGW(TAG, "route changed: %s -> %s; re-approve it in the admin console",
                 was, s_route);
        s_route_approved = -1;      // the old answer was about the old network
    }
    s_push_wanted = true;
}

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

    // Scoring a peer's endpoints needs to know which network we are on: an
    // address on this same LAN is worth more than any public one. The route
    // we offer comes from the same place. Both have to be re-derived if the
    // router ever hands this device a different address.
    apply_lan_config();
    net_on_ip_change(apply_lan_config);

    ESP_ERROR_CHECK(device_keys_load(s_machine, s_node_priv, s_disco_priv));
    x25519_base(s_node_pub, s_node_priv);
    x25519_base(s_disco_pub, s_disco_priv);
    if (ts2021_parse_hex32(s_control_pub, TS2021_TAILSCALE_CONTROL_KEY) != 0) {
        ESP_LOGE(TAG, "bad pinned control key");
        return;
    }

    s_tc = calloc(1, sizeof(*s_tc));
    if (!s_tc) {
        ESP_LOGE(TAG, "out of memory for the control channel");
        return;
    }
    s_io.fd = -1;
    if (0) ts_control_debug_body = log_request_body;  /* flip to trace requests */

    // Seed the retry jitter from our own node key so two devices on the same
    // network do not retry in lockstep.
    ts_client_init(&s_client, device_is_registered(),
                   ((uint32_t)s_node_pub[0] << 24) | ((uint32_t)s_node_pub[1] << 16) |
                   ((uint32_t)s_node_pub[2] << 8) | s_node_pub[3]);

    ESP_LOGI(TAG, "identity ready, %s",
             device_is_registered() ? "already registered" : "not yet registered");
    if (magic_start(s_disco_priv, s_node_pub, s_node_priv) != 0)
        ESP_LOGE(TAG, "could not open the udp socket; no direct paths possible");
    derp_task_start(s_node_priv, s_node_pub);

    ESP_LOGI(TAG, "free heap before control plane: %u",
             (unsigned)heap_caps_get_free_size(MALLOC_CAP_8BIT));

    // The status page reported 1 KB of headroom left here: this task runs
    // X25519, HTTP/2 and the JSON parser on one stack, and a kilobyte is
    // one deep call away from the overflow we already hit once.
    xTaskCreate(control_task, "control", 12288, NULL, 5, NULL);
}
