// The node engine: lifecycle, memory, persistent state, status and lookups.
// The control plane is driven from ts_node_ctl.c, the data path (peers,
// sessions, relays, STUN) from ts_node_net.c.
#include <string.h>
#include <stdio.h>
#include "ts_node_int.h"
#include "ts2021.h"

// ---------------------------------------------------------------- defaults

static void fill_limits(ts_node_limits *l, const ts_node_limits *in) {
    memset(l, 0, sizeof(*l));
    if (in) *l = *in;
    if (!l->max_peers) l->max_peers = 32;
    if (!l->max_sessions) l->max_sessions = 8;
    if (!l->max_filter_entries) l->max_filter_entries = 64;
    if (!l->max_flows) l->max_flows = 16;
    if (!l->max_relays) l->max_relays = 1;
    if (!l->staged_packets) l->staged_packets = 4;
}

static int limits_ok(const ts_node_limits *l) {
    return l->max_peers <= 4096 && l->max_sessions <= 256 &&
           l->max_sessions <= l->max_peers && l->max_relays <= 8 &&
           l->max_filter_entries <= 4096 && l->max_flows <= 4096 &&
           l->max_routes <= 1024;
}

#define ALIGN8(x) (((x) + 7u) & ~(size_t)7u)

// Offsets of each table inside the block, in the order they are laid out.
typedef struct {
    size_t peers, sessions, path_peers, wg_peers, staged, filter, flows, relays, routes, total;
} node_layout;

static void layout(const ts_node_limits *l, node_layout *o) {
    size_t at = ALIGN8(sizeof(struct ts_node));
    o->peers = at;      at += ALIGN8(sizeof(node_peer) * l->max_peers);
    o->sessions = at;   at += ALIGN8(sizeof(node_session) * l->max_sessions);
    o->path_peers = at; at += ALIGN8(sizeof(ts_path_peer) * l->max_sessions);
    o->wg_peers = at;   at += ALIGN8(sizeof(wg_peer) * l->max_sessions);
    o->staged = at;     at += ALIGN8(sizeof(node_staged) * l->staged_packets);
    o->filter = at;     at += ALIGN8(sizeof(ts_filter_entry) * l->max_filter_entries);
    o->flows = at;      at += ALIGN8(sizeof(ts_filter_flow) * l->max_flows);
    o->relays = at;     at += ALIGN8(sizeof(node_relay) * l->max_relays);
    o->routes = at;     at += ALIGN8(sizeof(node_route) * l->max_routes);
    o->total = at;
}

size_t ts_node_mem_size(const ts_node_limits *limits) {
    ts_node_limits l;
    node_layout o;
    fill_limits(&l, limits);
    if (!limits_ok(&l)) return 0;
    layout(&l, &o);
    return o.total;
}

// ----------------------------------------------------------------- helpers

void node_log(ts_node *n, ts_node_log_level lvl, const char *fmt, ...) {
    char line[160];
    va_list ap;
    if (!n->cfg.cb.log) return;
    va_start(ap, fmt);
    vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    n->cfg.cb.log(n->cfg.cb.ctx, lvl, line);
}

void node_event(ts_node *n, const ts_node_event *ev) {
    if (n->cfg.cb.on_event) n->cfg.cb.on_event(n->cfg.cb.ctx, ev);
}

void node_want(ts_node *n, uint32_t at_ms) {
    if ((int32_t)(at_ms - n->next) < 0) n->next = at_ms;
}

void node_set_error(ts_node *n, ts_node_error err, const char *fmt, ...) {
    va_list ap;
    n->last_error = err;
    va_start(ap, fmt);
    vsnprintf(n->last_error_msg, sizeof(n->last_error_msg), fmt, ap);
    va_end(ap);
    node_log(n, TS_NODE_LOG_WARN, "%s", n->last_error_msg);
}

int64_t node_unix_time(ts_node *n) {
    return n->cfg.cb.unix_time ? n->cfg.cb.unix_time(n->cfg.cb.ctx) : 0;
}

static void copy_str(char *dst, size_t cap, const char *src) {
    size_t len = src ? strlen(src) : 0;
    if (len >= cap) len = cap - 1;
    if (len) memcpy(dst, src, len);
    dst[len] = '\0';
}

// ------------------------------------------------------------------- state
//
// The blob: "tsn1", a flags byte, the remembered relay region, then the
// machine and node private keys. The disco key is made fresh at each start,
// as Tailscale's own clients do. Never the auth key.
// A device that registered asking for tags has them behind the keys, without
// a terminator; without tags the blob is the one older engines read.

#define BLOB_LEN (4 + 1 + 2 + 32 + 32)
#define BLOB_REGISTERED 1

static void blob_write(uint8_t b[BLOB_LEN], const uint8_t machine_priv[32],
                       const uint8_t node_priv[32], int registered, uint16_t region) {
    memcpy(b, "tsn1", 4);
    b[4] = registered ? BLOB_REGISTERED : 0;
    b[5] = (uint8_t)region;
    b[6] = (uint8_t)(region >> 8);
    memcpy(b + 7, machine_priv, 32);
    memcpy(b + 39, node_priv, 32);
}

int ts_node_state_import(uint8_t *out, size_t cap, const uint8_t machine_priv[32],
                         const uint8_t node_priv[32], int registered, uint16_t relay_region) {
    if (!out || !machine_priv || !node_priv || cap < BLOB_LEN) return -1;
    blob_write(out, machine_priv, node_priv, registered, relay_region);
    return BLOB_LEN;
}

int node_save_state(ts_node *n) {
    uint8_t b[BLOB_LEN + TS_TAGS_MAX];
    size_t tags = n->registered ? strlen(n->joined_tags) : 0;
    int rc;
    blob_write(b, n->machine_priv, n->node_priv, n->registered, n->saved_region);
    memcpy(b + BLOB_LEN, n->joined_tags, tags);
    rc = n->cfg.cb.state_save ? n->cfg.cb.state_save(n->cfg.cb.ctx, b, BLOB_LEN + tags) : -1;
    memset(b, 0, sizeof(b));
    if (rc != 0) {
        node_set_error(n, TS_NODE_ERR_STATE_SAVE, "state could not be saved (%d)", rc);
        return -1;
    }
    return 0;
}

static int tags_ok(const char *t);

static void new_key(ts_node *n, uint8_t priv[32]) {
    n->cfg.cb.random(n->cfg.cb.ctx, priv, 32);
    x25519_clamp(priv);
}

static void load_state(ts_node *n) {
    uint8_t b[TS_NODE_STATE_MAX];
    int len = n->cfg.cb.state_load ? n->cfg.cb.state_load(n->cfg.cb.ctx, b, sizeof(b)) : 0;

    n->joined_tags[0] = '\0';
    if (len >= BLOB_LEN && len < BLOB_LEN + TS_TAGS_MAX && memcmp(b, "tsn1", 4) == 0) {
        size_t tags = (size_t)len - BLOB_LEN;
        memcpy(n->joined_tags, b + BLOB_LEN, tags);
        n->joined_tags[tags] = '\0';
        if (!tags_ok(n->joined_tags)) n->joined_tags[0] = '\0';
        n->registered = (b[4] & BLOB_REGISTERED) != 0;
        n->saved_region = (uint16_t)(b[5] | (b[6] << 8));
        memcpy(n->machine_priv, b + 7, 32);
        memcpy(n->node_priv, b + 39, 32);
    } else {
        if (len != 0)
            node_log(n, TS_NODE_LOG_WARN, "stored state unusable (%d bytes); "
                     "starting as a new device", len);
        new_key(n, n->machine_priv);
        new_key(n, n->node_priv);
        n->registered = 0;
        n->saved_region = 0;
        node_save_state(n);
    }
    memset(b, 0, sizeof(b));
    x25519_base(n->node_pub, n->node_priv);
    new_key(n, n->disco_priv);
    x25519_base(n->disco_pub, n->disco_priv);
    n->have_keys = 1;
}

void node_make_next_key(ts_node *n) {
    if (n->have_next) return;
    new_key(n, n->next_priv);
    x25519_base(n->next_pub, n->next_priv);
    n->have_next = 1;
}

void node_drop_next_key(ts_node *n) {
    memset(n->next_priv, 0, 32);
    memset(n->next_pub, 0, 32);
    n->have_next = 0;
    n->use_next = 0;
}

void node_take_next_key(ts_node *n) {
    memcpy(n->node_priv, n->next_priv, 32);
    memcpy(n->node_pub, n->next_pub, 32);
    node_drop_next_key(n);
    node_net_rekeyed(n);
    n->have_netmap = 0;
}

// ----------------------------------------------------------------- lifecycle

// "tag:" and a letter, then letters, digits and dashes, comma-separated, as
// Tailscale's own check has it.
static int tags_ok(const char *t) {
    if (strlen(t) >= TS_TAGS_MAX) return 0;
    while (*t) {
        size_t len = strcspn(t, ","), i;
        if (len < 5 || strncmp(t, "tag:", 4) != 0) return 0;
        for (i = 4; i < len; i++) {
            char c = t[i];
            int alpha = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
            if (!alpha && (i == 4 || ((c < '0' || c > '9') && c != '-'))) return 0;
        }
        t += len;
        if (*t == ',' && !*++t) return 0;
    }
    return 1;
}

ts_node *ts_node_init(void *mem, size_t size, const ts_node_config *cfg) {
    ts_node_limits l;
    node_layout o;
    ts_node *n;
    uint8_t *base = (uint8_t *)mem;
    int i;

    if (!mem || !cfg) return NULL;
    if (!cfg->cb.stream_open || !cfg->cb.stream_read || !cfg->cb.stream_write ||
        !cfg->cb.stream_close || !cfg->cb.udp_send || !cfg->cb.random)
        return NULL;
    if (cfg->nroutes < 0 || cfg->nroutes > TS_NODE_MAX_ROUTES) return NULL;
    if (cfg->nwanted < 0 || cfg->nwanted > NODE_MAX_WANTED) return NULL;
    if (cfg->auth_key && strlen(cfg->auth_key) >= NODE_AUTH_KEY_MAX) return NULL;
    if (cfg->tags && !tags_ok(cfg->tags)) return NULL;
    fill_limits(&l, &cfg->limits);
    if (!limits_ok(&l)) return NULL;
    layout(&l, &o);
    if (size < o.total) return NULL;

    memset(mem, 0, o.total);
    n = (ts_node *)mem;
    n->cfg = *cfg;
    n->lim = l;
    n->cfg.limits = l;

    copy_str(n->hostname, sizeof(n->hostname),
             cfg->hostname && cfg->hostname[0] ? cfg->hostname : "tsesp");
    copy_str(n->auth_key, sizeof(n->auth_key), cfg->auth_key);
    copy_str(n->tags, sizeof(n->tags), cfg->tags);
    copy_str(n->control_host, sizeof(n->control_host),
             cfg->control_host && cfg->control_host[0] ? cfg->control_host
                                                       : "controlplane.tailscale.com");
    if (!cfg->control_port) n->cfg.control_port = 80;
    if (cfg->control_key) memcpy(n->control_key, cfg->control_key, 32);
    else if (ts2021_parse_hex32(n->control_key, TS2021_TAILSCALE_CONTROL_KEY) != 0)
        return NULL;
    if (!cfg->udp_port) n->cfg.udp_port = 41641;
    for (i = 0; i < cfg->nroutes; i++) {
        if (!cfg->advertise_routes[i] || strlen(cfg->advertise_routes[i]) >= NODE_ROUTE_STR)
            return NULL;
        copy_str(n->routes[i], NODE_ROUTE_STR, cfg->advertise_routes[i]);
        n->route_approved[i] = -1;
    }
    n->nroutes = cfg->nroutes;
    for (i = 0; i < cfg->nwanted; i++) {
        size_t k, len;
        if (!cfg->wanted_peers[i]) return NULL;
        copy_str(n->wanted[i], TS_NODE_NAME_MAX, cfg->wanted_peers[i]);
        len = strlen(n->wanted[i]);
        for (k = 0; k < len; k++)
            if (n->wanted[i][k] >= 'A' && n->wanted[i][k] <= 'Z') n->wanted[i][k] += 32;
    }
    n->nwanted = cfg->nwanted;
    // Pointers into the caller's strings must not outlive this call.
    n->cfg.hostname = n->hostname;
    n->cfg.auth_key = n->auth_key[0] ? n->auth_key : NULL;
    n->cfg.tags = n->tags[0] ? n->tags : NULL;
    n->cfg.control_host = n->control_host;
    n->cfg.control_key = n->control_key;
    n->cfg.advertise_routes = NULL;
    n->cfg.wanted_peers = NULL;

    n->peers = (node_peer *)(base + o.peers);
    n->sessions = (node_session *)(base + o.sessions);
    n->path_peers = (ts_path_peer *)(base + o.path_peers);
    n->wg_peers = (wg_peer *)(base + o.wg_peers);
    n->staged = (node_staged *)(base + o.staged);
    n->filter_entries = (ts_filter_entry *)(base + o.filter);
    n->flows = (ts_filter_flow *)(base + o.flows);
    n->relays = (node_relay *)(base + o.relays);
    n->rt = (node_route *)(base + o.routes);

    n->ctl_handle = -1;
    n->reported_state = TS_NODE_STOPPED;
    return n;
}

static ts_node_state derive_state(const ts_node *n) {
    if (n->logged_out) return TS_NODE_LOGGED_OUT;
    if (!n->started) return TS_NODE_STOPPED;
    if (!n->have_link) return TS_NODE_NO_LINK;
    switch (n->client.state) {
    case TS_STATE_STOPPED:        return TS_NODE_FAILED;
    case TS_STATE_AWAITING_LOGIN: return TS_NODE_NEEDS_LOGIN;
    case TS_STATE_BACKOFF:        return TS_NODE_BACKOFF;
    case TS_STATE_REGISTERING:
        return n->was_registered ? TS_NODE_KEY_EXPIRED : TS_NODE_REGISTERING;
    case TS_STATE_RUNNING:
        return n->have_netmap && n->has_addr ? TS_NODE_RUNNING : TS_NODE_CONNECTING;
    default:                      return TS_NODE_CONNECTING;
    }
}

// Raises whatever events the call that is ending owes.
static void settle(ts_node *n) {
    ts_node_state s = derive_state(n);
    if (s != n->reported_state) {
        ts_node_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.kind = TS_NODE_EV_STATE;
        ev.state = s;
        n->reported_state = s;
        node_event(n, &ev);
    }
    if (n->peers_changed) {
        ts_node_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.kind = TS_NODE_EV_PEERS;
        n->peers_changed = 0;
        node_event(n, &ev);
    }
    if (n->routes_changed) {
        ts_node_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.kind = TS_NODE_EV_ROUTES;
        n->routes_changed = 0;
        node_event(n, &ev);
    }
}

static uint32_t client_seed(const ts_node *n) {
    return (uint32_t)n->node_pub[0] | ((uint32_t)n->node_pub[1] << 8) |
           ((uint32_t)n->node_pub[2] << 16) | ((uint32_t)n->node_pub[3] << 24);
}

int ts_node_start(ts_node *n, uint32_t now_ms) {
    if (!n) return -1;
    if (n->started) return 0;
    n->now = now_ms;
    if (n->logged_out) {
        // A fresh registration, as the header promises.
        n->logged_out = 0;
        n->have_keys = 0;
    }
    if (!n->have_keys) load_state(n);
    n->was_registered = 0;
    n->use_next = 0;
    n->old_vouched = 0;
    ts_client_init(&n->client, n->registered, client_seed(n));
    node_net_init(n);
    n->started = 1;
    node_log(n, TS_NODE_LOG_INFO, "started as %s (%s)", n->hostname,
             n->registered ? "registered" : "not registered yet");
    settle(n);
    return 0;
}

static void lose_address(ts_node *n) {
    ts_node_event ev;
    if (!n->has_addr) return;
    n->has_addr = 0;
    memset(&ev, 0, sizeof(ev));
    ev.kind = TS_NODE_EV_ADDRESS;
    node_event(n, &ev);
}

void ts_node_stop(ts_node *n) {
    if (!n || !n->started) return;
    node_ctl_close(n);
    node_net_close(n);
    n->started = 0;
    n->have_netmap = 0;
    lose_address(n);
    node_log(n, TS_NODE_LOG_INFO, "stopped");
    settle(n);
}

void ts_node_set_link(ts_node *n, uint32_t now_ms, const ts_node_link *link) {
    uint8_t v4[4] = {0};
    int up = link && disco_is_ipv4_mapped(link->addr.b, v4);

    if (!n) return;
    n->now = now_ms;
    if (!up) {
        if (n->have_link) {
            node_log(n, TS_NODE_LOG_INFO, "link down");
            n->have_link = 0;
            node_ctl_close(n);
            node_net_close(n);
            n->have_netmap = 0;
        }
        settle(n);
        return;
    }
    if (n->have_link && memcmp(n->lan_v4, v4, 4) == 0 &&
        n->lan_prefix == link->prefix_len) {
        settle(n);
        return;
    }
    if (n->have_link) {
        node_ctl_close(n);
        node_net_close(n);
        n->have_netmap = 0;
    }
    memcpy(n->lan_v4, v4, 4);
    n->lan_prefix = link->prefix_len;
    n->have_link = 1;
    node_log(n, TS_NODE_LOG_INFO, "link up as %u.%u.%u.%u/%u",
             v4[0], v4[1], v4[2], v4[3], link->prefix_len);
    if (n->started) {
        // A new network: whatever was failing may work now.
        ts_client_init(&n->client, n->registered, client_seed(n));
        n->ctl_act = CTL_ACT_NONE;
        node_net_link_changed(n);
    }
    settle(n);
}

int ts_node_logout(ts_node *n, uint32_t now_ms) {
    if (!n || !n->started) return -1;
    n->now = now_ms;
    n->logout_wanted = 1;
    node_log(n, TS_NODE_LOG_INFO, "logging out");
    settle(n);
    return 0;
}

// Called by ts_node_ctl.c once control has the logout, or gave up on it.
void node_finish_logout(ts_node *n) {
    ts_node_event ev;
    int i;
    node_ctl_close(n);
    node_net_close(n);
    if (n->cfg.cb.state_save) n->cfg.cb.state_save(n->cfg.cb.ctx, NULL, 0);
    memset(n->machine_priv, 0, 32);
    memset(n->node_priv, 0, 32);
    memset(n->disco_priv, 0, 32);
    memset(n->node_pub, 0, 32);
    memset(n->disco_pub, 0, 32);
    node_drop_next_key(n);
    n->have_keys = 0;
    n->registered = 0;
    n->joined_tags[0] = '\0';
    n->logout_wanted = 0;
    n->logged_out = 1;
    n->started = 0;
    n->have_netmap = 0;
    lose_address(n);
    // The peers, relays, name and expiry belonged to the identity that just
    // left; status and resolve must not keep answering for it.
    node_net_init(n);
    n->name[0] = '\0';
    n->tailnet[0] = '\0';
    n->key_expiry = 0;
    for (i = 0; i < n->nroutes; i++) n->route_approved[i] = -1;
    memset(&ev, 0, sizeof(ev));
    ev.kind = TS_NODE_EV_LOGGED_OUT;
    node_event(n, &ev);
}

uint32_t ts_node_tick(ts_node *n, uint32_t now_ms) {
    if (!n) return now_ms + 1000;
    n->now = now_ms;
    n->next = now_ms + 60000;
    n->again = 0;
    if (n->started && n->have_link) {
        node_ctl_tick(n);
        if (n->started) node_net_tick(n);
    }
    settle(n);
    if (n->again) return now_ms;
    return n->next;
}

// ------------------------------------------------------------------- lookups

static int name_eq(const char *a, const char *b, size_t blen) {
    size_t i;
    for (i = 0; i < blen; i++) {
        char ca = a[i], cb = b[i];
        if (!ca) return 0;
        if (ca >= 'A' && ca <= 'Z') ca += 32;
        if (cb >= 'A' && cb <= 'Z') cb += 32;
        if (ca != cb) return 0;
    }
    return a[blen] == '\0';
}

int ts_node_resolve(const ts_node *n, const char *name, ts_node_ip *out) {
    size_t len, label;
    const char *dot;
    int i;

    if (!n || !name || !out) return -1;
    len = strlen(name);
    if (len && name[len - 1] == '.') len--;
    if (!len) return -1;
    dot = memchr(name, '.', len);
    label = dot ? (size_t)(dot - name) : len;
    // A full name must be in our tailnet; the short one is enough after that.
    if (dot) {
        size_t tl = strlen(n->tailnet);
        if (!tl || len - label - 1 != tl || !name_eq(n->tailnet, dot + 1, tl)) return -1;
    }

    if (n->has_addr && n->name[0]) {
        const char *ourdot = strchr(n->name, '.');
        size_t ourlabel = ourdot ? (size_t)(ourdot - n->name) : strlen(n->name);
        if (ourlabel == label) {
            char tmp[TS_NODE_NAME_MAX];
            memcpy(tmp, n->name, ourlabel);
            tmp[ourlabel] = '\0';
            if (name_eq(tmp, name, label)) {
                memset(out, 0, sizeof(*out));
                disco_ipv4_mapped(out->b, n->addr);
                return 0;
            }
        }
    }
    for (i = 0; i < n->lim.max_peers; i++) {
        const node_peer *p = &n->peers[i];
        if (!p->in_use || !p->addr[0]) continue;
        if (name_eq(p->name, name, label)) {
            memset(out, 0, sizeof(*out));
            disco_ipv4_mapped(out->b, p->addr);
            return 0;
        }
    }
    return -1;
}

const char *ts_node_login_url(const ts_node *n) {
    if (!n || n->client.state != TS_STATE_AWAITING_LOGIN || !n->client.have_login_url)
        return "";
    return n->client.login_url;
}

static ts_node_path session_path(const ts_node *n, const node_session *s,
                                 const ts_path **best) {
    *best = NULL;
    if (s->path >= 0) *best = ts_path_best(&n->path, s->path);
    if (*best) return TS_NODE_PATH_DIRECT;
    if (s->wg >= 0 && wg_is_established((wg_device *)&n->wg, s->wg))
        return TS_NODE_PATH_RELAY;
    return TS_NODE_PATH_NONE;
}

void ts_node_get_status(const ts_node *n, ts_node_status *out) {
    int i;
    memset(out, 0, sizeof(*out));
    if (!n) return;
    out->state = derive_state(n);
    out->last_error = n->last_error;
    memcpy(out->last_error_msg, n->last_error_msg, sizeof(out->last_error_msg));
    if (n->has_addr) {
        disco_ipv4_mapped(out->addr.b, n->addr);
        out->has_addr = 1;
    }
    memcpy(out->name, n->name, sizeof(out->name));
    memcpy(out->tailnet, n->tailnet, sizeof(out->tailnet));
    out->key_expiry = n->key_expiry;
    for (i = 0; i < n->lim.max_relays; i++) {
        const node_relay *r = &n->relays[i];
        if (r->state == RELAY_UP && r->region == n->home_region) {
            int j;
            out->relay_region = r->region;
            for (j = 0; j < n->nderp; j++)
                if (n->derp[j].region_id == r->region)
                    memcpy(out->relay_code, n->derp[j].code, sizeof(out->relay_code));
        }
    }
    if (n->has_public) {
        disco_ipv4_mapped(out->public_ip.b, n->public_v4);
        out->public_port = n->public_port;
        out->has_public = 1;
    }
    for (i = 0; i < n->lim.max_peers; i++) {
        const node_peer *p = &n->peers[i];
        if (!p->in_use) continue;
        out->peers_known++;
        if (p->online) out->peers_online++;
        out->routes_dropped = (uint16_t)(out->routes_dropped + p->routes_left_out);
    }
    for (i = 0; i < n->nrt; i++) out->routes = (uint16_t)(out->routes + node_route_listed(n, i));
    out->peers_dropped = n->peers_dropped;
    for (i = 0; i < n->lim.max_sessions; i++) {
        const node_session *s = &n->sessions[i];
        const ts_path *best;
        if (s->peer < 0) continue;
        out->sessions++;
        switch (session_path(n, s, &best)) {
        case TS_NODE_PATH_DIRECT: out->peers_direct++; break;
        case TS_NODE_PATH_RELAY:  out->peers_relayed++; break;
        default: break;
        }
    }
    for (i = 0; i < n->nroutes; i++) out->route_approved[i] = n->route_approved[i];
    out->tx_packets = n->tx_packets;
    out->rx_packets = n->rx_packets;
    out->filter_dropped = n->filter_dropped;
    out->staged_dropped = n->staged_dropped;
    out->no_route = n->no_route;
    out->control_sessions = n->control_sessions;
    out->relay_reconnects = n->relay_reconnects;
    out->handshakes = n->handshakes;
}

int ts_node_route_at(const ts_node *n, int index, ts_node_route *out) {
    int i, k = 0;
    if (!n || index < 0) return -1;
    for (i = 0; i < n->nrt; i++) {
        const node_route *t = &n->rt[i];
        uint8_t v4[4];
        if (!node_route_listed(n, i) || k++ != index) continue;
        memset(out, 0, sizeof(*out));
        v4[0] = (uint8_t)(t->net >> 24); v4[1] = (uint8_t)(t->net >> 16);
        v4[2] = (uint8_t)(t->net >> 8);  v4[3] = (uint8_t)t->net;
        disco_ipv4_mapped(out->net.b, v4);
        out->prefix_len = t->bits;
        out->peer_id = n->peers[t->peer].id;
        out->online = n->peers[t->peer].online;
        return 0;
    }
    return -1;
}

int ts_node_peer_at(const ts_node *n, int index, ts_node_peer_info *out) {
    int i, k = 0;
    if (!n || index < 0) return -1;
    for (i = 0; i < n->lim.max_peers; i++) {
        const node_peer *p = &n->peers[i];
        if (!p->in_use) continue;
        if (k++ != index) continue;
        memset(out, 0, sizeof(*out));
        out->id = p->id;
        memcpy(out->name, p->name, sizeof(out->name));
        memcpy(out->os, p->os, sizeof(out->os));
        if (p->addr[0]) disco_ipv4_mapped(out->addr.b, p->addr);
        out->online = p->online;
        out->home_region = p->home_derp;
        if (p->session >= 0) {
            const node_session *s = &n->sessions[p->session];
            const ts_path *best;
            out->has_session = 1;
            out->path = session_path(n, s, &best);
            if (best) {
                memcpy(out->direct_ip.b, best->ip, 16);
                out->direct_port = best->port;
                out->latency_ms = best->latency_ms;
            }
            if (s->wg >= 0) {
                const wg_peer *w = &n->wg_peers[s->wg];
                out->last_handshake_ms = w->established_ms;
                out->tx_packets = w->tx_packets;
                out->rx_packets = w->rx_packets;
            }
        }
        return 0;
    }
    return -1;
}
