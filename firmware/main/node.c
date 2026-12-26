// The ESP-IDF half of the node engine: sockets, TLS, flash and the tunnel
// interface, behind the callbacks include/ts_node.h asks for.
//
// One task drives the engine and is the only one that calls into it, apart
// from the status page's snapshots, which take the same lock. lwIP hands
// outbound tunnel packets over on its own thread; they are queued and the
// task is woken through an eventfd, because the engine must not be entered
// from there and lwIP's socket calls must not be made from there either.
//
// Before the engine, this was four tasks (control, path discovery, relay and
// the receive loop) sharing a peer table under a lock. What they learned the
// hard way lives on in the engine now: a relay region that delivered is
// remembered, the home relay is reported only once it is up, endpoints are
// re-announced when the network changes, keepalives are 120 s apart, and a
// relay is idle for whole minutes between keepalives without being dead.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/select.h>
#include <time.h>
#include <unistd.h>
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "esp_crt_bundle.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "esp_tls.h"
#include "esp_vfs_eventfd.h"
#include "lwip/inet.h"
#include "lwip/netdb.h"
#include "lwip/sockets.h"

#include "device_nvs.h"
#include "events.h"
#include "net.h"
#include "node.h"
#include "ota.h"
#include "tun.h"

static const char *TAG = "node";

#define HOSTNAME "tsesp"

// What this chip can afford. A peer record is cheap (~190 B); a session is
// about 1 KB and only peers that actually exchange traffic get one, so four
// is plenty for a device that a handful of machines talk to. One relay: a
// second TLS session costs ~40 KB of heap this chip does not have.
#define LIMIT_PEERS     16
#define LIMIT_SESSIONS  4
#define LIMIT_FILTER    32
#define LIMIT_FLOWS     8
#define LIMIT_RELAYS    1
#define LIMIT_STAGED    2

#define MAX_STREAMS (1 + LIMIT_RELAYS)

// How long a freshly uploaded image has to stay up before it is made
// permanent. Reaching the netmap is the proof that it can still be reached at
// all; the two minutes are the second half of the test, because an image that
// registers and then panics would otherwise confirm itself and leave the
// device rebooting in a house where nobody can intervene.
#define OTA_TRIAL_MS 120000

// The task runs X25519, the Noise and HTTP/2 framing, the JSON parser and
// TLS on one stack. The old control task had 12 KB and was down to 1 KB of
// headroom; the engine adds WireGuard and the relay to the same stack.
#define TASK_STACK 16384

typedef enum { S_FREE = 0, S_CONNECTING, S_UP, S_DEAD } sstate;

typedef struct {
    sstate              state;
    ts_node_stream_kind kind;
    int                 fd;      // plain TCP for control; esp-tls's socket for a relay
    esp_tls_t          *tls;
    char                host[64];
    uint16_t            port;
} stream;

typedef struct {
    uint8_t *data;
    uint16_t len;
} tun_pkt;

static SemaphoreHandle_t s_lock;
static ts_node          *s_node;
static void             *s_mem;
static size_t            s_mem_size;
static ts_node_config    s_cfg;
static stream            s_streams[MAX_STREAMS];
static esp_tls_cfg_t     s_tls_cfg;
static int               s_udp = -1;
static int               s_wake = -1;
static QueueHandle_t     s_txq;

// The LAN we are on and the route we offer for it. A route change means a
// new engine configuration, so the task re-creates the engine for it.
static volatile bool s_lan_changed;
static char          s_route[24];
static const char   *s_routes[1];
static ts_node_link  s_link;
static bool          s_link_up;

// For the status page, which keeps pointers to these.
static char s_state_name[24] = "starting";
static char s_tailnet_addr[20];
static char s_magic_name[TS_NODE_NAME_MAX];
static char s_login_url[160];
static bool s_ota_confirmed;
static ts_node_state s_last_state;
static uint32_t s_relay_up_ms;

static uint32_t now_ms(void) { return (uint32_t)(esp_timer_get_time() / 1000); }

#define LOCK()   xSemaphoreTake(s_lock, portMAX_DELAY)
#define UNLOCK() xSemaphoreGive(s_lock)

void node_ip_text(const ts_node_ip *ip, char *out, size_t cap) {
    static const uint8_t v4pre[12] = {0,0,0,0,0,0,0,0,0,0,0xff,0xff};
    if (memcmp(ip->b, v4pre, 12) == 0)
        snprintf(out, cap, "%u.%u.%u.%u", ip->b[12], ip->b[13], ip->b[14], ip->b[15]);
    else
        inet_ntop(AF_INET6, ip->b, out, (socklen_t)cap);
}

static void ip_from_v4(ts_node_ip *ip, const uint8_t v4[4]) {
    memset(ip, 0, sizeof(*ip));
    ip->b[10] = 0xff;
    ip->b[11] = 0xff;
    memcpy(ip->b + 12, v4, 4);
}

// ---------------------------------------------------------------- streams

static void stream_free(stream *s) {
    if (s->tls) esp_tls_conn_destroy(s->tls);       // closes its socket too
    else if (s->fd >= 0) close(s->fd);
    memset(s, 0, sizeof(*s));
    s->fd = -1;
}

static int cb_stream_open(void *ctx, ts_node_stream_kind kind, const char *host, uint16_t port) {
    stream *s = NULL;
    int h;
    (void)ctx;
    for (h = 0; h < MAX_STREAMS; h++)
        if (s_streams[h].state == S_FREE) { s = &s_streams[h]; break; }
    if (!s || strlen(host) >= sizeof(s->host)) return -1;

    memset(s, 0, sizeof(*s));
    s->fd = -1;
    s->kind = kind;
    s->port = port;
    snprintf(s->host, sizeof(s->host), "%s", host);

    if (kind == TS_NODE_STREAM_RELAY) {
        // esp-tls connects in steps when asked to; the first step resolves
        // the name, which blocks for as long as DNS takes.
        s->tls = esp_tls_init();
        if (!s->tls) return -1;
    } else {
        struct addrinfo hints, *res = NULL;
        char portstr[8];
        int fd;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        snprintf(portstr, sizeof(portstr), "%u", (unsigned)port);
        if (getaddrinfo(host, portstr, &hints, &res) != 0 || !res) {
            ESP_LOGW(TAG, "cannot resolve %s", host);
            return -1;
        }
        fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
        if (fd < 0) { freeaddrinfo(res); return -1; }
        fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
        if (connect(fd, res->ai_addr, res->ai_addrlen) < 0 && errno != EINPROGRESS) {
            close(fd);
            freeaddrinfo(res);
            return -1;
        }
        freeaddrinfo(res);
        s->fd = fd;
    }
    s->state = S_CONNECTING;
    return h;
}

// Moves a connecting stream along. 1 when it is up, 0 while it is not yet,
// -1 when it failed.
static int stream_advance(stream *s) {
    if (s->state == S_UP) return 1;
    if (s->state != S_CONNECTING) return -1;
    if (s->tls) {
        int r = esp_tls_conn_new_async(s->host, (int)strlen(s->host), s->port, &s_tls_cfg, s->tls);
        if (s->fd < 0) esp_tls_get_conn_sockfd(s->tls, &s->fd);
        if (r == 0) return 0;
        if (r < 0) {
            ESP_LOGW(TAG, "TLS to %s failed", s->host);
            s->state = S_DEAD;
            return -1;
        }
    } else {
        fd_set w;
        struct timeval tv = { 0, 0 };
        int err = 0;
        socklen_t el = sizeof(err);
        FD_ZERO(&w);
        FD_SET(s->fd, &w);
        if (select(s->fd + 1, NULL, &w, NULL, &tv) <= 0) return 0;
        if (getsockopt(s->fd, SOL_SOCKET, SO_ERROR, &err, &el) < 0 || err) {
            ESP_LOGW(TAG, "connect to %s failed (%d)", s->host, err);
            s->state = S_DEAD;
            return -1;
        }
    }
    s->state = S_UP;
    return 1;
}

static bool tcp_connected(int fd) {
    struct sockaddr_in peer;
    socklen_t pl = sizeof(peer);
    return getpeername(fd, (struct sockaddr *)&peer, &pl) == 0;
}

static stream *stream_at(int h) {
    if (h < 0 || h >= MAX_STREAMS || s_streams[h].state == S_FREE) return NULL;
    return &s_streams[h];
}

static int cb_stream_read(void *ctx, int h, uint8_t *buf, size_t len) {
    stream *s = stream_at(h);
    int a;
    (void)ctx;
    if (!s) return TS_IO_ERROR;
    a = stream_advance(s);
    if (a <= 0) return a < 0 ? TS_IO_ERROR : TS_IO_WOULDBLOCK;
    if (s->tls) {
        ssize_t r = esp_tls_conn_read(s->tls, buf, len);
        if (r > 0) return (int)r;
        if (r == 0) return 0;
        if (r == ESP_TLS_ERR_SSL_WANT_READ || r == ESP_TLS_ERR_SSL_WANT_WRITE) return TS_IO_WOULDBLOCK;
    } else {
        int r = recv(s->fd, buf, len, 0);
        if (r > 0) return r;
        if (r == 0) return 0;
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return TS_IO_WOULDBLOCK;
    }
    s->state = S_DEAD;
    return TS_IO_ERROR;
}

static int cb_stream_write(void *ctx, int h, const uint8_t *buf, size_t len) {
    stream *s = stream_at(h);
    int a;
    (void)ctx;
    if (!s) return TS_IO_ERROR;
    a = stream_advance(s);
    if (a <= 0) return a < 0 ? TS_IO_ERROR : TS_IO_WOULDBLOCK;
    if (s->tls) {
        ssize_t w = esp_tls_conn_write(s->tls, buf, len);
        if (w > 0) return (int)w;
        if (w == ESP_TLS_ERR_SSL_WANT_READ || w == ESP_TLS_ERR_SSL_WANT_WRITE) return TS_IO_WOULDBLOCK;
    } else {
        int w = send(s->fd, buf, len, 0);
        if (w >= 0) return w;
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return TS_IO_WOULDBLOCK;
    }
    s->state = S_DEAD;
    return TS_IO_ERROR;
}

static void cb_stream_close(void *ctx, int h) {
    stream *s = stream_at(h);
    (void)ctx;
    if (s) stream_free(s);
}

// -------------------------------------------------------------------- UDP

static int cb_udp_send(void *ctx, const ts_node_ip *ip, uint16_t port,
                       const uint8_t *buf, size_t len) {
    static const uint8_t v4pre[12] = {0,0,0,0,0,0,0,0,0,0,0xff,0xff};
    struct sockaddr_in sa;
    (void)ctx;
    if (s_udp < 0 || memcmp(ip->b, v4pre, 12) != 0) return -1;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    memcpy(&sa.sin_addr, ip->b + 12, 4);
    return sendto(s_udp, buf, len, 0, (struct sockaddr *)&sa, sizeof(sa)) == (int)len ? 0 : -1;
}

static int udp_open(void) {
    struct sockaddr_in sa;
    int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (fd < 0) return -1;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(NODE_UDP_PORT);
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        close(fd);
        return -1;
    }
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
    return fd;
}

// ----------------------------------------------------------------- tunnel

static void cb_tun_output(void *ctx, const uint8_t *pkt, size_t len) {
    (void)ctx;
    tun_input(pkt, len);
}

// lwIP's thread, for a packet to a tailnet address. Copied and queued; the
// engine task picks it up. Never blocks the stack: a full queue drops, as a
// congested link would.
static int tun_send_cb(const uint8_t *ip_packet, size_t len, uint32_t dst_be) {
    tun_pkt p;
    uint64_t one = 1;
    (void)dst_be;
    if (!s_txq || len == 0 || len > TS_NODE_MTU) return -1;
    p.data = malloc(len);
    if (!p.data) return -1;
    memcpy(p.data, ip_packet, len);
    p.len = (uint16_t)len;
    if (xQueueSend(s_txq, &p, 0) != pdTRUE) {
        free(p.data);
        return -1;
    }
    if (s_wake >= 0) write(s_wake, &one, sizeof(one));
    return 0;
}

static void drain_tun_queue(void) {
    tun_pkt p;
    while (xQueueReceive(s_txq, &p, 0) == pdTRUE) {
        LOCK();
        if (s_node) ts_node_tun_input(s_node, now_ms(), p.data, p.len);
        UNLOCK();
        free(p.data);
    }
}

// --------------------------------------------------------- state and time

// The engine's own blob, or - the first time this firmware runs on a device
// that registered under the one before it - the identity that one kept,
// imported so the device does not come back as a new node.
static int cb_state_load(void *ctx, uint8_t *buf, size_t cap) {
    uint8_t machine[32], node[32];
    uint16_t region = 0;
    int len;
    (void)ctx;
    len = device_node_state_get(buf, cap);
    if (len != 0) return len;
    if (!device_legacy_keys_get(machine, node)) return 0;
    (void)device_relay_get(&region);
    len = ts_node_state_import(buf, cap, machine, node, device_is_registered(), region);
    memset(machine, 0, sizeof(machine));
    memset(node, 0, sizeof(node));
    ESP_LOGI(TAG, "carrying over the identity from the previous firmware (%s)",
             device_is_registered() ? "registered" : "not registered yet");
    return len;
}

static int cb_state_save(void *ctx, const uint8_t *buf, size_t len) {
    (void)ctx;
    return device_node_state_set(buf, len) == ESP_OK ? 0 : -1;
}

static void cb_random(void *ctx, uint8_t *buf, size_t n) {
    (void)ctx;
    esp_fill_random(buf, n);
}

static int64_t cb_unix_time(void *ctx) {
    time_t t = time(NULL);
    (void)ctx;
    return t > 1700000000 ? (int64_t)t : 0;      // a 1970 clock is no clock
}

static void cb_log(void *ctx, ts_node_log_level level, const char *msg) {
    (void)ctx;
    switch (level) {
    case TS_NODE_LOG_ERROR: ESP_LOGE("ts_node", "%s", msg); break;
    case TS_NODE_LOG_WARN:  ESP_LOGW("ts_node", "%s", msg); break;
    case TS_NODE_LOG_INFO:  ESP_LOGI("ts_node", "%s", msg); break;
    default:                ESP_LOGD("ts_node", "%s", msg); break;
    }
}

// ----------------------------------------------------------------- events

static const char *state_key(ts_node_state s) {
    switch (s) {
    case TS_NODE_STOPPED:     return "stopped";
    case TS_NODE_NO_LINK:     return "no-link";
    case TS_NODE_CONNECTING:  return "connecting";
    case TS_NODE_REGISTERING: return "registering";
    case TS_NODE_NEEDS_LOGIN: return "awaiting-login";
    case TS_NODE_RUNNING:     return "running";
    case TS_NODE_BACKOFF:     return "backoff";
    case TS_NODE_KEY_EXPIRED: return "key-expired";
    case TS_NODE_LOGGED_OUT:  return "logged-out";
    case TS_NODE_FAILED:      return "failed";
    }
    return "?";
}

// Called with the lock held, from inside the engine or right after it.
static void publish_status(void) {
    ts_node_status st;
    portal_status ps;
    ts_node_get_status(s_node, &st);
    snprintf(s_state_name, sizeof(s_state_name), "%s", state_key(st.state));
    snprintf(s_magic_name, sizeof(s_magic_name), "%s", st.name);
    memset(&ps, 0, sizeof(ps));
    ps.state = s_state_name;
    ps.tailnet_addr = s_tailnet_addr;
    ps.name = s_magic_name;
    ps.login_url = s_login_url;
    ps.route = s_route;
    ps.route_approved = s_route[0] ? st.route_approved[0] : -1;
    ps.peers = st.peers_known;
    ps.paths_up = st.peers_direct;
    ps.free_heap = (unsigned)heap_caps_get_free_size(MALLOC_CAP_8BIT);
    portal_set_status(&ps);
}

static void cb_event(void *ctx, const ts_node_event *ev) {
    (void)ctx;
    switch (ev->kind) {
    case TS_NODE_EV_STATE:
        if (ev->state != TS_NODE_NEEDS_LOGIN) s_login_url[0] = '\0';
        if (s_last_state == TS_NODE_RUNNING && ev->state != TS_NODE_RUNNING) {
            ts_node_status st;
            ts_node_get_status(s_node, &st);
            events_add(EV_MAP_ENDED, (int32_t)ev->state, (int32_t)st.last_error);
        }
        s_last_state = ev->state;
        break;
    case TS_NODE_EV_ADDRESS:
        if (ev->has_addr) {
            uint32_t ip_be;
            node_ip_text(&ev->addr, s_tailnet_addr, sizeof(s_tailnet_addr));
            memcpy(&ip_be, ev->addr.b + 12, 4);
            if (!tun_is_up()) tun_start(ip_be, tun_send_cb);
            else ESP_LOGW(TAG, "tailnet address is now %s; the interface keeps the old "
                               "one until a restart", s_tailnet_addr);
        } else {
            s_tailnet_addr[0] = '\0';
        }
        break;
    case TS_NODE_EV_LOGIN_URL:
        snprintf(s_login_url, sizeof(s_login_url), "%s", ts_node_login_url(s_node));
        // The engine keeps login URLs out of its log. This device has no
        // other way to show one than the console and its own status page,
        // so it does print it, as it always has.
        ESP_LOGW(TAG, "");
        ESP_LOGW(TAG, "  ==> approve this device:  %s", s_login_url);
        ESP_LOGW(TAG, "      (also on the device's own status page)");
        ESP_LOGW(TAG, "");
        break;
    case TS_NODE_EV_RELAY:
        if (ev->region) {
            s_relay_up_ms = now_ms();
            events_add(EV_RELAY_BACK, ev->region, 0);
        } else if (s_relay_up_ms) {
            events_add(EV_RELAY_LOST, (int32_t)((now_ms() - s_relay_up_ms) / 1000), 0);
            s_relay_up_ms = 0;
        }
        break;
    case TS_NODE_EV_KEY_EXPIRY:
        if (ev->key_expiry)
            ESP_LOGI(TAG, "node key expires at %lld (unix time)", (long long)ev->key_expiry);
        break;
    case TS_NODE_EV_PEERS:
    case TS_NODE_EV_ROUTES:         // max_routes is 0 here: never raised
    case TS_NODE_EV_LOGGED_OUT:
        break;
    }
    publish_status();
}

// -------------------------------------------------------------- local net

// Everything derived from the address the router gave us: the link the
// engine scores peers' endpoints against, and the route offered for the LAN.
// Called again whenever that address changes, which is what a modem reboot
// can do - see net_on_ip_change().
static bool read_lan(ts_node_link *link, char *route, size_t route_cap) {
    esp_netif_ip_info_t ip;
    esp_netif_t *nif = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
    uint32_t host_order, mask, network;
    uint8_t v4[4];
    int prefix = 0;

    if (!nif || esp_netif_get_ip_info(nif, &ip) != ESP_OK || !ip.ip.addr) return false;
    host_order = ntohl(ip.ip.addr);
    mask = ntohl(ip.netmask.addr);
    // The prefix comes off the interface rather than an assumed /24: plenty
    // of routers hand out something else, and a wrong prefix advertises a
    // route that does not match the LAN.
    while (prefix < 32 && (mask & (0x80000000u >> prefix))) prefix++;
    if (prefix == 0 || prefix > 30) prefix = 24;
    v4[0] = (uint8_t)(host_order >> 24); v4[1] = (uint8_t)(host_order >> 16);
    v4[2] = (uint8_t)(host_order >> 8);  v4[3] = (uint8_t)host_order;
    memset(link, 0, sizeof(*link));
    ip_from_v4(&link->addr, v4);
    link->prefix_len = (uint8_t)prefix;
    network = host_order & (prefix ? 0xffffffffu << (32 - prefix) : 0);
    snprintf(route, route_cap, "%u.%u.%u.%u/%d",
             (unsigned)(network >> 24), (unsigned)((network >> 16) & 0xff),
             (unsigned)((network >> 8) & 0xff), (unsigned)(network & 0xff), prefix);
    return true;
}

static void on_ip_change(void) {
    uint64_t one = 1;
    s_lan_changed = true;
    if (s_wake >= 0) write(s_wake, &one, sizeof(one));
}

// (Re)creates the engine for the current route. Masquerading for that route
// lives on the tunnel interface (see tun_start), and needs nothing redone
// here when the address changes: lwIP takes the address it rewrites to from
// the outgoing interface at forward time.
static bool engine_create(void) {
    if (s_node) ts_node_stop(s_node);
    s_node = NULL;
    s_cfg.advertise_routes = s_route[0] ? s_routes : NULL;
    s_cfg.nroutes = s_route[0] ? 1 : 0;
    s_node = ts_node_init(s_mem, s_mem_size, &s_cfg);
    if (!s_node) {
        ESP_LOGE(TAG, "the engine refused its configuration");
        return false;
    }
    ts_node_start(s_node, now_ms());
    if (s_link_up) ts_node_set_link(s_node, now_ms(), &s_link);
    publish_status();
    return true;
}

static void apply_lan(void) {
    ts_node_link link;
    char route[sizeof(s_route)];
    bool up = net_is_connected() && read_lan(&link, route, sizeof(route));

    if (!up) {
        if (s_link_up) {
            s_link_up = false;
            if (s_node) ts_node_set_link(s_node, now_ms(), NULL);
        }
        return;
    }
    if (strcmp(route, s_route) != 0) {
        if (s_route[0])
            ESP_LOGW(TAG, "route changed: %s -> %s; re-approve it in the admin console",
                     s_route, route);
        else
            ESP_LOGI(TAG, "offering %s as a route (approve it in the admin console)", route);
        snprintf(s_route, sizeof(s_route), "%s", route);
        s_link = link;
        s_link_up = true;
        engine_create();
        return;
    }
    if (!s_link_up || memcmp(&link, &s_link, sizeof(link)) != 0) {
        s_link = link;
        s_link_up = true;
        if (s_node) ts_node_set_link(s_node, now_ms(), &s_link);
    }
}

// ------------------------------------------------------------------- task

static void node_task(void *arg) {
    // Static, not on the stack: the stack is for the engine's own frames.
    static uint8_t buf[1500];
    uint32_t last_report = 0;
    bool was_connected = net_is_connected();
    (void)arg;

    LOCK();
    apply_lan();
    if (!s_node) engine_create();
    UNLOCK();

    for (;;) {
        uint32_t now = now_ms(), next;
        int32_t wait;
        fd_set rfds, wfds;
        struct timeval tv;
        int maxfd = -1, i, busy = 0;

        drain_tun_queue();

        LOCK();
        if (s_lan_changed || net_is_connected() != was_connected) {
            s_lan_changed = false;
            was_connected = net_is_connected();
            apply_lan();
        }
        next = s_node ? ts_node_tick(s_node, now) : now + 1000;
        if (s_node && !s_ota_confirmed && now > OTA_TRIAL_MS) {
            ts_node_status st;
            ts_node_get_status(s_node, &st);
            // Reaching the netmap is the proof that this image can still be
            // reached at all; the two minutes are the other half.
            if (st.state == TS_NODE_RUNNING) {
                ota_confirm();
                s_ota_confirmed = true;
            }
        }
        UNLOCK();

        if ((uint32_t)(now - last_report) > 300000) {
            last_report = now;
            ESP_LOGI(TAG, "heap %u free (%u at worst), stack headroom %u",
                     (unsigned)heap_caps_get_free_size(MALLOC_CAP_8BIT),
                     (unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT),
                     (unsigned)uxTaskGetStackHighWaterMark(NULL));
        }

        FD_ZERO(&rfds);
        FD_ZERO(&wfds);
        FD_SET(s_udp, &rfds);
        maxfd = s_udp;
        FD_SET(s_wake, &rfds);
        if (s_wake > maxfd) maxfd = s_wake;
        for (i = 0; i < MAX_STREAMS; i++) {
            stream *s = &s_streams[i];
            if (s->state == S_FREE || s->state == S_DEAD || s->fd < 0) continue;
            FD_SET(s->fd, &rfds);
            // Writability says a TCP connect finished, and nothing more: once
            // the socket is connected it stays writable, and waiting on it
            // through a TLS handshake would spin this task for the seconds
            // the handshake takes. Writes the engine could not finish make
            // it ask for a short deadline instead.
            if (s->state == S_CONNECTING && !tcp_connected(s->fd)) FD_SET(s->fd, &wfds);
            if (s->fd > maxfd) maxfd = s->fd;
            // mbedTLS may hold decrypted bytes the socket no longer shows.
            if (s->tls && s->state == S_UP && esp_tls_get_bytes_avail(s->tls) > 0) busy = 1;
        }
        wait = (int32_t)(next - now_ms());
        if (wait < 0 || busy) wait = 0;
        if (wait > 1000) wait = 1000;
        tv.tv_sec = 0;
        tv.tv_usec = wait * 1000;
        if (select(maxfd + 1, &rfds, &wfds, NULL, &tv) <= 0) continue;

        if (FD_ISSET(s_wake, &rfds)) {
            uint64_t v;
            read(s_wake, &v, sizeof(v));
        }
        if (FD_ISSET(s_udp, &rfds)) {
            for (i = 0; i < 16; i++) {
                struct sockaddr_in from;
                socklen_t fl = sizeof(from);
                ts_node_ip src;
                int r = recvfrom(s_udp, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fl);
                if (r <= 0) break;
                ip_from_v4(&src, (const uint8_t *)&from.sin_addr);
                LOCK();
                if (s_node) ts_node_udp_input(s_node, now_ms(), &src, ntohs(from.sin_port), buf, (size_t)r);
                UNLOCK();
            }
        }
    }
}

void node_start(void) {
    ts_node_limits lim = {
        .max_peers = LIMIT_PEERS,
        .max_sessions = LIMIT_SESSIONS,
        .max_filter_entries = LIMIT_FILTER,
        .max_flows = LIMIT_FLOWS,
        .max_relays = LIMIT_RELAYS,
        .staged_packets = LIMIT_STAGED,
    };
    esp_vfs_eventfd_config_t efd = ESP_VFS_EVENTD_CONFIG_DEFAULT();
    int i;

    s_lock = xSemaphoreCreateMutex();
    s_txq = xQueueCreate(12, sizeof(tun_pkt));
    for (i = 0; i < MAX_STREAMS; i++) s_streams[i].fd = -1;
    s_tls_cfg.crt_bundle_attach = esp_crt_bundle_attach;
    s_tls_cfg.non_block = true;
    s_tls_cfg.timeout_ms = 30000;
    s_routes[0] = s_route;

    if (esp_vfs_eventfd_register(&efd) != ESP_OK || (s_wake = eventfd(0, 0)) < 0) {
        ESP_LOGE(TAG, "no eventfd; the tunnel cannot wake the engine");
        return;
    }
    s_udp = udp_open();
    if (s_udp < 0) {
        ESP_LOGE(TAG, "could not open UDP port %d; no direct paths possible", NODE_UDP_PORT);
        return;
    }

    memset(&s_cfg, 0, sizeof(s_cfg));
    s_cfg.hostname = HOSTNAME;
    s_cfg.auth_key = NULL;              // interactive: the login URL is on the status page
    s_cfg.udp_port = NODE_UDP_PORT;
    s_cfg.limits = lim;
    s_cfg.cb.stream_open = cb_stream_open;
    s_cfg.cb.stream_read = cb_stream_read;
    s_cfg.cb.stream_write = cb_stream_write;
    s_cfg.cb.stream_close = cb_stream_close;
    s_cfg.cb.udp_send = cb_udp_send;
    s_cfg.cb.tun_output = cb_tun_output;
    s_cfg.cb.on_event = cb_event;
    s_cfg.cb.state_load = cb_state_load;
    s_cfg.cb.state_save = cb_state_save;
    s_cfg.cb.random = cb_random;
    s_cfg.cb.unix_time = cb_unix_time;
    s_cfg.cb.log = cb_log;

    s_mem_size = ts_node_mem_size(&lim);
    s_mem = heap_caps_malloc(s_mem_size, MALLOC_CAP_8BIT);
    if (!s_mem) {
        ESP_LOGE(TAG, "no memory for the engine (%u bytes)", (unsigned)s_mem_size);
        return;
    }
    ESP_LOGI(TAG, "engine: %u bytes for %d peers, %d sessions; heap %u free",
             (unsigned)s_mem_size, LIMIT_PEERS, LIMIT_SESSIONS,
             (unsigned)heap_caps_get_free_size(MALLOC_CAP_8BIT));

    net_on_ip_change(on_ip_change);
    xTaskCreate(node_task, "tsnode", TASK_STACK, NULL, 5, NULL);
}

// --------------------------------------------------------------- snapshots

void node_get_status(ts_node_status *st) {
    memset(st, 0, sizeof(*st));
    if (!s_lock) return;
    LOCK();
    if (s_node) ts_node_get_status(s_node, st);
    UNLOCK();
}

int node_get_peer(int i, ts_node_peer_info *pi) {
    int r = -1;
    if (!s_lock) return -1;
    LOCK();
    if (s_node) r = ts_node_peer_at(s_node, i, pi);
    UNLOCK();
    return r;
}

bool node_public_addr(char *out, size_t cap) {
    ts_node_status st;
    char a[48];
    node_get_status(&st);
    if (!st.has_public) return false;
    node_ip_text(&st.public_ip, a, sizeof(a));
    snprintf(out, cap, "%s:%u", a, (unsigned)st.public_port);
    return true;
}
