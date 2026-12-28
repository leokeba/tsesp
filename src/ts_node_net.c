// The node engine's data path: the peer table, lazy sessions, relays, STUN,
// and the packets that move between UDP, the relays and the tunnel.
//
// A peer in the netmap costs a record. Path discovery and a WireGuard slot -
// a session - are given only to peers that send or receive traffic, and the
// least recently used one is reclaimed when the table is full. That is what
// lets a big tailnet fit: the device pays for the peers it talks to, not for
// the ones it could.
#include <string.h>
#include <stdio.h>
#include "ts_node_int.h"

#define RELAY_BACKOFF_MIN_MS   2000u
#define RELAY_BACKOFF_MAX_MS  60000u
#define RELAY_CONNECT_MS      30000u
// A relay opened to reach one peer's region is closed when idle this long.
#define RELAY_IDLE_MS         60000u
// A relay sends a keepalive at least every two minutes. One that has said
// nothing for longer is gone, though TCP, with nothing to send, can't tell.
#define RELAY_SILENCE_MS     180000u
#define STUN_TIMEOUT_MS        3000u
#define STUN_TRIES                6
#define STUN_REFRESH_MS      300000u
// A session that sent nothing for this long is left to lapse: no rekeying
// on behalf of a peer nobody is talking to.
#define SESSION_ACTIVE_MS    120000u
#define STAGED_MAX_AGE_MS     10000u

static const uint8_t kZero16[16];

// ---------------------------------------------------------------- helpers

static int parse_ep(const char *s, uint8_t v4[4], uint16_t *port) {
    unsigned a, b, c, d, p;
    if (s[0] == '[') return -1;
    if (sscanf(s, "%u.%u.%u.%u:%u", &a, &b, &c, &d, &p) != 5) return -1;
    if (a > 255 || b > 255 || c > 255 || d > 255 || p == 0 || p > 65535) return -1;
    v4[0] = (uint8_t)a; v4[1] = (uint8_t)b; v4[2] = (uint8_t)c; v4[3] = (uint8_t)d;
    *port = (uint16_t)p;
    return 0;
}

static int is_public_v4(const uint8_t v4[4]) {
    if (v4[0] == 0 || v4[0] == 10 || v4[0] == 127 || v4[0] >= 224) return 0;
    if (v4[0] == 192 && v4[1] == 168) return 0;
    if (v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31) return 0;
    if (v4[0] == 169 && v4[1] == 254) return 0;
    if (v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127) return 0;   // CGNAT
    return 1;
}

static int send_udp4(ts_node *n, const uint8_t ip[16], uint16_t port,
                     const uint8_t *pkt, size_t len) {
    ts_node_ip dst;
    uint8_t v4[4];
    // IPv6 candidates and the empty source of a relayed packet are not
    // addresses to send to.
    if (!port || !disco_is_ipv4_mapped(ip, v4) || !v4[0]) return -1;
    memcpy(dst.b, ip, 16);
    return n->cfg.cb.udp_send(n->cfg.cb.ctx, &dst, port, pkt, len) == 0 ? 0 : -1;
}

// ------------------------------------------------------- engine callbacks

static uint32_t cb_now(void *ctx) { return ((ts_node *)ctx)->now; }

static void cb_random(void *ctx, uint8_t *out, size_t len) {
    ts_node *n = (ts_node *)ctx;
    n->cfg.cb.random(n->cfg.cb.ctx, out, len);
}

static uint64_t cb_unix(void *ctx) {
    int64_t t = node_unix_time((ts_node *)ctx);
    return t > 0 ? (uint64_t)t : 0;
}

static int cb_send_udp(void *ctx, const uint8_t ip[16], uint16_t port,
                       const uint8_t *pkt, size_t len) {
    return send_udp4((ts_node *)ctx, ip, port, pkt, len);
}

static void cb_path_change(void *ctx, const ts_path_peer *peer, const ts_path *best) {
    ts_node *n = (ts_node *)ctx;
    uint8_t v4[4];
    if (best && disco_is_ipv4_mapped(best->ip, v4))
        node_log(n, TS_NODE_LOG_INFO, "peer %llu: direct path %u.%u.%u.%u:%u (%u ms)",
                 (unsigned long long)peer->id, v4[0], v4[1], v4[2], v4[3],
                 best->port, best->latency_ms);
    else if (!best)
        node_log(n, TS_NODE_LOG_INFO, "peer %llu: no direct path",
                 (unsigned long long)peer->id);
}

static int cb_unknown_peer(void *ctx, const uint8_t remote_static[32]);

// ------------------------------------------------------------------ relays

static int relay_read(void *ctx, uint8_t *buf, size_t len) {
    node_relay *r = (node_relay *)ctx;
    int got = r->node->cfg.cb.stream_read(r->node->cfg.cb.ctx, r->handle, buf, len);
    if (got > 0) r->rx_ms = r->node->now;
    return got;
}

static int relay_write(void *ctx, const uint8_t *buf, size_t len) {
    node_relay *r = (node_relay *)ctx;
    return r->node->cfg.cb.stream_write(r->node->cfg.cb.ctx, r->handle, buf, len);
}

static const ts_derp_region *region_by_id(const ts_node *n, uint16_t id) {
    int i;
    for (i = 0; i < n->nderp; i++)
        if (n->derp[i].region_id == id) return &n->derp[i];
    return NULL;
}

static void relay_event(ts_node *n, uint16_t region) {
    ts_node_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.kind = TS_NODE_EV_RELAY;
    ev.region = region;
    node_event(n, &ev);
}

static void relay_close(ts_node *n, node_relay *r) {
    int was_home_up = r->state == RELAY_UP && r->region == n->home_region;
    if (r->handle >= 0) n->cfg.cb.stream_close(n->cfg.cb.ctx, r->handle);
    r->handle = -1;
    r->state = RELAY_IDLE;
    if (was_home_up) {
        relay_event(n, 0);
        node_ctl_endpoints_changed(n);
    }
}

static void relay_free(ts_node *n, node_relay *r) {
    relay_close(n, r);
    r->region = 0;
    r->host[0] = '\0';
}

static void relay_server(node_relay *r, const ts_derp_region *reg) {
    snprintf(r->host, sizeof(r->host), "%s", reg->host);
    r->port = reg->derp_port ? reg->derp_port : 443;
}

static void relay_assign(ts_node *n, node_relay *r, const ts_derp_region *reg) {
    relay_free(n, r);
    r->region = reg->region_id;
    relay_server(r, reg);
    r->retry_at_ms = n->now;
    r->backoff_ms = RELAY_BACKOFF_MIN_MS;
    r->last_used_ms = n->now;
    r->delivered = 0;
}

static void relay_failed(ts_node *n, node_relay *r, const char *why, int rc) {
    if (r->state == RELAY_UP) n->relay_reconnects++;
    relay_close(n, r);
    node_set_error(n, TS_NODE_ERR_RELAY, "relay %u (%s): %s (%d)", r->region, r->host, why, rc);
    r->retry_at_ms = n->now + r->backoff_ms;
    r->backoff_ms = r->backoff_ms * 2 > RELAY_BACKOFF_MAX_MS ? RELAY_BACKOFF_MAX_MS
                                                              : r->backoff_ms * 2;
}

// A relay for this region, if one is up or coming up; with `want`, the next
// tick gives it a slot if it has none. Slot 0 is the home region's. Slots
// change only in the tick, so the input calls never close a stream.
static node_relay *relay_for(ts_node *n, uint16_t region, int want) {
    int i;
    if (!region) return NULL;
    for (i = 0; i < n->lim.max_relays; i++)
        if (n->relays[i].region == region) return &n->relays[i];
    if (want && n->lim.max_relays > 1) n->relay_wanted = region;
    return NULL;
}

static void relay_open_wanted(ts_node *n) {
    uint16_t region = n->relay_wanted;
    const ts_derp_region *reg;
    int i, idle = -1;

    n->relay_wanted = 0;
    if (!region || relay_for(n, region, 0)) return;
    reg = region_by_id(n, region);
    if (!reg || !reg->host[0]) return;
    for (i = 1; i < n->lim.max_relays; i++) {
        node_relay *r = &n->relays[i];
        if (!r->region) { idle = i; break; }
        if ((uint32_t)(n->now - r->last_used_ms) > RELAY_IDLE_MS) idle = i;
    }
    if (idle < 0) return;
    relay_assign(n, &n->relays[idle], reg);
    node_log(n, TS_NODE_LOG_INFO, "opening relay %u (%s) to reach a peer there",
             reg->region_id, reg->code);
}

static const uint8_t *source_for(const ts_node *n, int pi, const uint8_t *pkt, size_t len);
static void handle_packet(ts_node *n, const uint8_t src_ip[16], uint16_t src_port,
                          node_relay *via, const uint8_t src_key[32],
                          uint8_t *pkt, size_t len);

static void on_relay_packet(void *ctx, const uint8_t src[32], uint8_t *pkt, size_t len) {
    node_relay *r = (node_relay *)ctx;
    ts_node *n = r->node;
    // The first packet a peer gets through the home region is what makes it
    // the one to come back to after a reboot. Saved only when it changes.
    if (!r->delivered) {
        r->delivered = 1;
        if (r->region == n->home_region && n->saved_region != r->region) {
            n->saved_region = r->region;
            node_save_state(n);
        }
    }
    r->last_used_ms = n->now;
    handle_packet(n, NULL, 0, r, src, pkt, len);
}

static void relay_tick(ts_node *n, node_relay *r) {
    int i, rc;

    if (!r->region) return;
    if (r->state == RELAY_IDLE) {
        derp_opts opts;
        uint8_t nonce[DERP_NONCE_LEN];
        const ts_derp_region *reg;
        int h;
        if ((int32_t)(n->now - r->retry_at_ms) < 0) { node_want(n, r->retry_at_ms); return; }
        // The map may name another server for the region by now.
        reg = region_by_id(n, r->region);
        if (reg && reg->host[0]) relay_server(r, reg);
        h = n->cfg.cb.stream_open(n->cfg.cb.ctx, TS_NODE_STREAM_RELAY, r->host, r->port);
        if (h < 0) { relay_failed(n, r, "no stream", h); return; }
        r->handle = h;
        n->cfg.cb.random(n->cfg.cb.ctx, nonce, sizeof(nonce));
        memset(&opts, 0, sizeof(opts));
        opts.host = r->host;
        opts.node_priv = n->node_priv;
        opts.node_pub = n->node_pub;
        opts.nonce = nonce;
        opts.preferred = r->region == n->home_region;
        if (derp_init(&r->conn, &r->io, &opts) != 0) { relay_failed(n, r, "init", -1); return; }
        r->state = RELAY_CONNECTING;
        r->retry_at_ms = n->now;          // when the attempt started
    }

    for (i = 0; i < 4; i++) {
        rc = derp_pump(&r->conn, on_relay_packet, r, 8);
        if (rc < 0) { relay_failed(n, r, "connection lost", rc); return; }
        if (rc == 0) break;
    }
    if (i == 4) n->again = 1;

    if (r->state == RELAY_CONNECTING) {
        if (derp_ready(&r->conn)) {
            r->state = RELAY_UP;
            if (n->last_error == TS_NODE_ERR_RELAY) n->last_error = TS_NODE_ERR_NONE;
            r->backoff_ms = RELAY_BACKOFF_MIN_MS;
            r->last_used_ms = n->now;
            node_log(n, TS_NODE_LOG_INFO, "relay %u (%s) connected", r->region, r->host);
            if (r->region == n->home_region) {
                relay_event(n, r->region);
                node_ctl_endpoints_changed(n);
            }
        } else if ((uint32_t)(n->now - r->retry_at_ms) > RELAY_CONNECT_MS) {
            relay_failed(n, r, "timed out", 0);
            return;
        }
    }
    if (r->state == RELAY_UP && (uint32_t)(n->now - r->rx_ms) > RELAY_SILENCE_MS) {
        relay_failed(n, r, "went silent", 0);
        return;
    }
    if (r->region != n->home_region && r->state == RELAY_UP &&
        (uint32_t)(n->now - r->last_used_ms) > RELAY_IDLE_MS) {
        node_log(n, TS_NODE_LOG_INFO, "closing idle relay %u", r->region);
        relay_free(n, r);
        return;
    }
    node_want(n, n->now + (derp_wants_write(&r->conn) ? 10 : 200));
}

// --------------------------------------------------------------- DERP map

static void set_home(ts_node *n, uint16_t region) {
    const ts_derp_region *reg = region_by_id(n, region);
    if (!n->lim.max_relays || !reg) return;
    if (n->home_region == region && n->relays[0].region == region) return;
    n->home_region = region;
    relay_assign(n, &n->relays[0], reg);
    node_log(n, TS_NODE_LOG_INFO, "home relay: region %u (%s)", reg->region_id, reg->code);
}

static int region_usable(const ts_derp_region *r) {
    return r && r->host[0] && !r->avoid;
}

// The region that delivered last time, if it is still offered; otherwise
// the one most of our peers call home - they are the machines this device
// talks to, and they have measured their own latencies - and failing that,
// the lowest-numbered one.
static uint16_t choose_home(const ts_node *n) {
    int i, j, best = -1, best_count = 0;

    if (n->saved_region && region_usable(region_by_id(n, n->saved_region)))
        return n->saved_region;
    for (i = 0; i < n->nderp; i++) {
        int count = 0;
        if (!region_usable(&n->derp[i])) continue;
        for (j = 0; j < n->lim.max_peers; j++)
            if (n->peers[j].in_use && n->peers[j].home_derp == n->derp[i].region_id) count++;
        if (best < 0 || count > best_count ||
            (count == best_count && n->derp[i].region_id < n->derp[best].region_id)) {
            best = i;
            best_count = count;
        }
    }
    return best >= 0 ? n->derp[best].region_id : 0;
}

void node_derp_map(ts_node *n, const ts_netmap_info *info) {
    int i;
    n->nderp = info->nderp < TS_MAX_DERP_REGIONS ? info->nderp : TS_MAX_DERP_REGIONS;
    memcpy(n->derp, info->derp, sizeof(n->derp[0]) * (size_t)n->nderp);
    // Relays for regions that are gone close; the home one is chosen again.
    for (i = 0; i < n->lim.max_relays; i++) {
        node_relay *r = &n->relays[i];
        if (r->region && !region_usable(region_by_id(n, r->region))) relay_free(n, r);
    }
    if (!n->home_region || !region_usable(region_by_id(n, n->home_region)))
        n->home_region = 0;
    if (!n->home_region) {
        uint16_t h = choose_home(n);
        if (h) set_home(n, h);
    }
}

// -------------------------------------------------------------- endpoints

static void add_ep(node_ep4 *eps, int *k, const uint8_t v4[4], uint16_t port) {
    memcpy(eps[*k].v4, v4, 4);
    eps[*k].port = port;
    (*k)++;
}

// Runs every tick, so it compares addresses and writes the text control
// wants only when one of them changed.
void node_update_endpoints(ts_node *n) {
    node_ep4 eps[TS_MAX_SELF_ENDPOINTS];
    int k = 0, i, changed;

    if (n->have_link) add_ep(eps, &k, n->lan_v4, n->cfg.udp_port);
    if (n->has_public) add_ep(eps, &k, n->public_v4, n->public_port);
    // A peer's pong says where our packet appeared from: on networks that
    // block STUN, the only way to learn the public mapping.
    {
        uint8_t ip[16], v4[4];
        uint16_t port;
        if (ts_path_observed_address(&n->path, ip, &port) &&
            disco_is_ipv4_mapped(ip, v4) && is_public_v4(v4) &&
            !(n->has_public && memcmp(v4, n->public_v4, 4) == 0 && port == n->public_port))
            add_ep(eps, &k, v4, port);
    }

    changed = k != n->neps;
    for (i = 0; i < k && !changed; i++)
        changed = eps[i].port != n->eps_addr[i].port ||
                  memcmp(eps[i].v4, n->eps_addr[i].v4, 4) != 0;
    if (!changed) return;
    for (i = 0; i < k; i++) {
        n->eps_addr[i] = eps[i];
        snprintf(n->eps[i], NODE_EP_STR, "%u.%u.%u.%u:%u", eps[i].v4[0], eps[i].v4[1],
                 eps[i].v4[2], eps[i].v4[3], eps[i].port);
    }
    n->neps = k;
    node_ctl_endpoints_changed(n);
}

// ------------------------------------------------------------------- STUN

static void stun_tick(ts_node *n) {
    const ts_derp_region *pick = NULL;
    uint8_t req[STUN_REQUEST_LEN], ip[16];
    int i, k = 0;

    if (n->stun_inflight) {
        if ((uint32_t)(n->now - n->stun_sent_ms) < STUN_TIMEOUT_MS) {
            node_want(n, n->stun_sent_ms + STUN_TIMEOUT_MS);
            return;
        }
        n->stun_inflight = 0;
        if (++n->stun_tries >= STUN_TRIES) {
            node_log(n, TS_NODE_LOG_WARN, "no STUN answer; peers off this network can "
                     "reach us only through the relay");
            n->stun_tries = 0;
            n->stun_next_ms = n->now + STUN_REFRESH_MS;
        }
    }
    if ((int32_t)(n->now - n->stun_next_ms) < 0) { node_want(n, n->stun_next_ms); return; }

    // The home region first, then the others in turn.
    {
        const ts_derp_region *home = region_by_id(n, n->home_region);
        int want = n->stun_tries;
        if (home && home->stun_port && home->ipv4[0]) {
            if (want == 0) pick = home;
            k = 1;
        }
        for (i = 0; i < n->nderp && !pick; i++) {
            const ts_derp_region *r = &n->derp[i];
            if (r == home || !r->stun_port || !r->ipv4[0]) continue;
            if (k++ == want) pick = r;
        }
        if (!pick && home && home->stun_port && home->ipv4[0]) pick = home;
    }
    if (!pick) return;

    n->cfg.cb.random(n->cfg.cb.ctx, n->stun_txid, sizeof(n->stun_txid));
    stun_build_request(req, n->stun_txid);
    disco_ipv4_mapped(ip, pick->ipv4);
    send_udp4(n, ip, pick->stun_port, req, sizeof(req));
    n->stun_inflight = 1;
    n->stun_sent_ms = n->now;
    node_want(n, n->now + STUN_TIMEOUT_MS);
}

static int stun_input(ts_node *n, const uint8_t *buf, size_t len) {
    uint8_t addr[16];
    int is6 = 0;
    uint16_t port = 0;
    if (!n->stun_inflight || !stun_looks_like_stun(buf, len)) return 0;
    if (stun_parse_response(buf, len, n->stun_txid, addr, &is6, &port) != 0) return 1;
    n->stun_inflight = 0;
    n->stun_tries = 0;
    n->stun_next_ms = n->now + STUN_REFRESH_MS;
    if (is6) return 1;
    if (!n->has_public || memcmp(n->public_v4, addr, 4) != 0 || n->public_port != port) {
        memcpy(n->public_v4, addr, 4);
        n->public_port = port;
        n->has_public = 1;
        node_log(n, TS_NODE_LOG_INFO, "seen from outside as %u.%u.%u.%u:%u",
                 addr[0], addr[1], addr[2], addr[3], port);
        node_update_endpoints(n);
    }
    return 1;
}

// --------------------------------------------------------------- staging

static void staged_drop_session(ts_node *n, int si) {
    int i;
    for (i = 0; i < n->lim.staged_packets; i++)
        if (n->staged[i].session == si) {
            n->staged[i].session = -1;
            n->staged_dropped++;
        }
}

static int staged_has(const ts_node *n, int si) {
    int i;
    for (i = 0; i < n->lim.staged_packets; i++)
        if (n->staged[i].session == si) return 1;
    return 0;
}

// ---------------------------------------------------------------- sessions

static void session_add_candidates(ts_node *n, node_session *s, const node_peer *p) {
    int i;
    if (s->path < 0) return;
    for (i = 0; i < p->neps; i++) {
        uint8_t ip[16];
        disco_ipv4_mapped(ip, p->ep_ip[i]);
        ts_path_add_candidate(&n->path, s->path, ip, p->ep_port[i], p->ep_score[i]);
    }
}

static void session_free(ts_node *n, int si) {
    node_session *s = &n->sessions[si];
    node_peer *p;
    if (s->peer < 0) return;
    p = &n->peers[s->peer];
    if (s->wg >= 0) {
        memcpy(p->last_ts, n->wg_peers[s->wg].last_timestamp, 12);
        wg_remove_peer(&n->wg, s->wg);
    }
    if (s->path >= 0) ts_path_remove_peer(&n->path, p->id);
    staged_drop_session(n, si);
    p->session = -1;
    s->peer = -1;
    s->path = -1;
    s->wg = -1;
}

// The peer's session, made if `create` and there is none: from a free slot,
// or the least recently used one.
static int session_for(ts_node *n, int pi, int create) {
    node_peer *p = &n->peers[pi];
    node_session *s;
    int i, si = -1;

    if (p->session >= 0) return p->session;
    if (!create || p->expired) return -1;
    for (i = 0; i < n->lim.max_sessions; i++)
        if (n->sessions[i].peer < 0) { si = i; break; }
    if (si < 0) {
        for (i = 0; i < n->lim.max_sessions; i++)
            // By age: the times themselves can be too far apart to compare.
            if (si < 0 || (uint32_t)(n->now - n->sessions[i].last_used_ms) >
                          (uint32_t)(n->now - n->sessions[si].last_used_ms))
                si = i;
        node_log(n, TS_NODE_LOG_DEBUG, "reclaiming the session of peer %llu",
                 (unsigned long long)n->peers[n->sessions[si].peer].id);
        session_free(n, si);
    }

    s = &n->sessions[si];
    memset(s, 0, sizeof(*s));
    s->wg = (int16_t)wg_add_peer(&n->wg, p->node_key);
    if (s->wg < 0) { s->peer = -1; s->path = -1; return -1; }
    memcpy(n->wg_peers[s->wg].last_timestamp, p->last_ts, 12);
    s->path = -1;
    if (p->has_disco) {
        int pathi = ts_path_add_peer(&n->path, p->id, p->disco_key, p->node_key, p->home_derp);
        s->path = (int16_t)pathi;
    }
    s->peer = (int16_t)pi;
    s->last_used_ms = n->now;
    p->session = (int16_t)si;
    session_add_candidates(n, s, p);
    return si;
}

static int session_by_wg(const ts_node *n, int wg) {
    int i;
    for (i = 0; i < n->lim.max_sessions; i++)
        if (n->sessions[i].peer >= 0 && n->sessions[i].wg == wg) return i;
    return -1;
}

static int relay_send(ts_node *n, const node_peer *p, const uint8_t *pkt, size_t len) {
    uint16_t region = p->home_derp ? p->home_derp : n->home_region;
    node_relay *r = relay_for(n, region, 1);
    if (!r || r->state != RELAY_UP) return -1;
    if (derp_queue(&r->conn, p->node_key, pkt, len) != 0) return -1;
    r->last_used_ms = n->now;
    return 0;
}

static int send_to_session(ts_node *n, int si, const uint8_t *pkt, size_t len) {
    node_session *s = &n->sessions[si];
    const ts_path *best = s->path >= 0 ? ts_path_best(&n->path, s->path) : NULL;
    if (best && send_udp4(n, best->ip, best->port, pkt, len) == 0) return 0;
    return relay_send(n, &n->peers[s->peer], pkt, len);
}

static int session_reachable(ts_node *n, int si) {
    node_session *s = &n->sessions[si];
    const node_peer *p = &n->peers[s->peer];
    node_relay *r;
    if (s->path >= 0 && ts_path_best(&n->path, s->path)) return 1;
    r = relay_for(n, p->home_derp ? p->home_derp : n->home_region, 1);
    return r && r->state == RELAY_UP;
}

static void flush_staged(ts_node *n, int si) {
    for (;;) {
        int i, oldest = -1;
        size_t out_len = 0;
        for (i = 0; i < n->lim.staged_packets; i++)
            if (n->staged[i].session == si &&
                (oldest < 0 || (int32_t)(n->staged[i].at_ms - n->staged[oldest].at_ms) < 0))
                oldest = i;
        if (oldest < 0) return;
        if (wg_encrypt(&n->wg, n->sessions[si].wg, n->staged[oldest].data,
                       n->staged[oldest].len, n->scratch, sizeof(n->scratch), &out_len) == 0 &&
            send_to_session(n, si, n->scratch, out_len) == 0)
            n->tx_packets++;
        else
            n->staged_dropped++;
        n->staged[oldest].session = -1;
    }
}

// Notices a session that has just come up, and sends what was waiting.
static void check_established(ts_node *n, int si) {
    node_session *s = &n->sessions[si];
    int up = wg_is_established(&n->wg, s->wg);
    if (up && !s->established) {
        n->handshakes++;
        node_log(n, TS_NODE_LOG_INFO, "session with peer %llu is up",
                 (unsigned long long)n->peers[s->peer].id);
        flush_staged(n, si);
    }
    s->established = (uint8_t)up;
}

static int cb_unknown_peer(void *ctx, const uint8_t remote_static[32]) {
    ts_node *n = (ts_node *)ctx;
    int i, si;
    for (i = 0; i < n->lim.max_peers; i++) {
        node_peer *p = &n->peers[i];
        if (!p->in_use || p->expired || memcmp(p->node_key, remote_static, 32) != 0) continue;
        si = session_for(n, i, 1);
        return si >= 0 ? n->sessions[si].wg : -1;
    }
    return -1;
}

// A DISCO message from a peer without a session is a peer that wants to
// talk: it gets one, so the message can be opened and answered.
static void disco_session(ts_node *n, const uint8_t *pkt, size_t len) {
    const uint8_t *sender = disco_sender_key(pkt, len);
    int i;
    if (!sender) return;
    for (i = 0; i < n->lim.max_peers; i++) {
        node_peer *p = &n->peers[i];
        if (p->in_use && p->has_disco && memcmp(p->disco_key, sender, 32) == 0) {
            session_for(n, i, 1);
            return;
        }
    }
}

// Transport data for a session we do not have: a peer still using keys we
// dropped (we reclaimed its session, or the link changed). WireGuard alone
// would leave it talking into silence until its 15-second timer runs out;
// a peer we can recognise gets a session and a handshake on the next tick.
static void stale_session(ts_node *n, const uint8_t src_ip[16], uint16_t src_port,
                          const uint8_t src_key[32]) {
    uint8_t v4[4] = {0};
    int i, k;
    if (src_ip && !disco_is_ipv4_mapped(src_ip, v4)) return;
    for (i = 0; i < n->lim.max_peers; i++) {
        node_peer *p = &n->peers[i];
        int match = 0, si;
        if (!p->in_use || p->expired) continue;
        if (src_key) match = memcmp(p->node_key, src_key, 32) == 0;
        else
            for (k = 0; k < p->neps && !match; k++)
                match = memcmp(p->ep_ip[k], v4, 4) == 0 && p->ep_port[k] == src_port;
        if (!match) continue;
        if (p->session >= 0 && n->sessions[p->session].established) return;
        si = session_for(n, i, 1);
        if (si < 0) return;
        if (!n->sessions[si].last_tx_ms) {
            node_log(n, TS_NODE_LOG_DEBUG, "peer %llu is using a session we dropped; "
                     "handshaking", (unsigned long long)p->id);
        }
        n->sessions[si].last_tx_ms = n->now;
        return;
    }
}

static void handle_packet(ts_node *n, const uint8_t src_ip[16], uint16_t src_port,
                          node_relay *via, const uint8_t src_key[32],
                          uint8_t *pkt, size_t len) {
    size_t plain_len = 0, reply_len = 0;
    int idx, si;

    if (disco_looks_like_disco(pkt, len)) {
        disco_session(n, pkt, len);
        ts_path_on_datagram(&n->path, src_ip ? src_ip : kZero16, src_port, pkt, len);
        return;
    }

    idx = wg_handle(&n->wg, pkt, len, n->scratch, sizeof(n->scratch), &plain_len,
                    n->reply, sizeof(n->reply), &reply_len);
    if (idx < 0) {
        if (idx == -1 && pkt[0] == WG_MSG_TRANSPORT && len >= WG_TRANSPORT_HEADER + WG_TAG_LEN)
            stale_session(n, src_ip, src_port, src_key);
        return;
    }
    si = session_by_wg(n, idx);

    if (reply_len) {
        // Back the way the initiation came.
        if (src_ip) send_udp4(n, src_ip, src_port, n->reply, reply_len);
        else if (via && via->state == RELAY_UP) derp_queue(&via->conn, src_key, n->reply, reply_len);
    }
    if (si < 0) return;
    n->sessions[si].last_used_ms = n->now;
    if (plain_len) {
        int pi = n->sessions[si].peer;
        const node_peer *p = &n->peers[pi];
        switch (ts_filter_in(&n->filter, n->scratch, plain_len,
                             source_for(n, pi, n->scratch, plain_len), p->jailed, n->now)) {
        case TS_FILTER_ACCEPT:
            n->rx_packets++;
            if (n->cfg.cb.tun_output) n->cfg.cb.tun_output(n->cfg.cb.ctx, n->scratch, plain_len);
            break;
        case TS_FILTER_TSMP:
            break;
        case TS_FILTER_DROP:
            // One line now and then: a port scan must not become a log flood.
            if (!n->filter_dropped++ || (uint32_t)(n->now - n->filter_log_ms) >= 10000) {
                n->filter_log_ms = n->now;
                node_log(n, TS_NODE_LOG_DEBUG, "packet filter dropped a packet from peer %llu "
                         "(protocol %u, %u dropped so far)", (unsigned long long)p->id,
                         plain_len > 9 ? n->scratch[9] : 0u, (unsigned)n->filter_dropped);
            }
            break;
        }
    }
    // After delivery: flushing reuses the scratch buffer.
    check_established(n, si);
}

// --------------------------------------------------------------- handshakes

// One handshake per tick at most: an initiation is two X25519s.
static void handshake_tick(ts_node *n) {
    int k, max = n->lim.max_sessions;
    uint8_t init[WG_INITIATION_SIZE];

    if (n->last_error == TS_NODE_ERR_CLOCK && node_unix_time(n) > 0) n->last_error = TS_NODE_ERR_NONE;
    for (k = 0; k < max; k++) {
        int si = (n->hs_cursor + k) % max;
        node_session *s = &n->sessions[si];
        int wants;

        if (s->peer < 0) continue;
        wants = staged_has(n, si) ||
                (s->last_tx_ms && (uint32_t)(n->now - s->last_tx_ms) < SESSION_ACTIVE_MS);
        if (!wants || !wg_needs_handshake(&n->wg, s->wg)) continue;
        if (!session_reachable(n, si)) continue;
        if (node_unix_time(n) <= 0 && n->last_error != TS_NODE_ERR_CLOCK)
            node_set_error(n, TS_NODE_ERR_CLOCK, "the clock is not set; peers may refuse "
                           "our handshakes");
        if (wg_create_initiation(&n->wg, s->wg, init) != 0) continue;
        send_to_session(n, si, init, sizeof(init));
        n->hs_cursor = (si + 1) % max;
        node_want(n, n->now + 20);
        return;
    }
}

// --------------------------------------------------------------- peers

static void peer_name(char *out, const char *fqdn) {
    size_t i;
    for (i = 0; fqdn[i] && fqdn[i] != '.' && i < TS_NODE_NAME_MAX - 1; i++) {
        char c = fqdn[i];
        out[i] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
    }
    out[i] = '\0';
}

static int is_wanted(const ts_node *n, const char *name) {
    int i;
    for (i = 0; i < n->nwanted; i++)
        if (strcmp(n->wanted[i], name) == 0) return 1;
    return 0;
}

static int find_peer(const ts_node *n, uint64_t id) {
    int i;
    for (i = 0; i < n->lim.max_peers; i++)
        if (n->peers[i].in_use && n->peers[i].id == id) return i;
    return -1;
}

// ----------------------------------------------------------------- subnets
//
// Other networks behind peers: control lists them in a peer's AllowedIPs
// beside its own address, once an admin has approved them. They decide two
// things that must agree: which peer a packet goes to, and which sources that
// peer may use. A peer that could claim an address routed to another one
// would get that one's place in the ACLs.

static uint32_t v4_u32(const uint8_t v4[4]) {
    return ((uint32_t)v4[0] << 24) | ((uint32_t)v4[1] << 16) | ((uint32_t)v4[2] << 8) | v4[3];
}

static uint32_t prefix_mask(unsigned bits) {
    return bits ? 0xffffffffu << (32 - bits) : 0;
}

static int route_has(const node_route *t, uint32_t ip) {
    return ((ip ^ t->net) & prefix_mask(t->bits)) == 0;
}

// Tailscale's own range. Only single addresses are routed inside it (a
// Tailscale service, say): a wider route would take in other devices.
static int in_tailnet_range(uint32_t ip) {
    return (ip & prefix_mask(10)) == 0x64400000u;
}

// Addresses we reach, or serve, without any peer: these win.
static int is_local(const ts_node *n, uint32_t lo, uint32_t hi) {
    int i;
    if (n->have_link && n->lan_prefix) {
        uint32_t lan = v4_u32(n->lan_v4), mask = prefix_mask(n->lan_prefix);
        if (((lo ^ lan) & mask) == 0 && ((hi ^ lan) & mask) == 0) return 1;
    }
    for (i = 0; i < n->filter.nlocal; i++)
        if (lo >= n->filter.local[i].lo && hi <= n->filter.local[i].hi) return 1;
    return 0;
}

static int peer_usable(const ts_node *n, int pi) {
    return n->peers[pi].online && !n->peers[pi].expired;
}

// Between two peers offering the same subnet.
static int route_beats(const ts_node *n, const node_route *a, const node_route *b) {
    int ua = peer_usable(n, a->peer), ub = peer_usable(n, b->peer);
    return ua != ub ? ua : a->peer < b->peer;
}

// The peer whose subnet has this address, the narrowest subnet first, or -1.
// Two may offer that same subnet: `from` is then preferred if it is one of
// them (-1: whichever is better to send to).
static int route_peer(const ts_node *n, const uint8_t v4[4], int from) {
    uint32_t ip = v4_u32(v4);
    const node_route *best = NULL;
    int i;

    if (!n->nrt || is_local(n, ip, ip)) return -1;
    for (i = 0; i < n->nrt; i++) {
        const node_route *t = &n->rt[i];
        if (!route_has(t, ip) || (t->bits < 32 && in_tailnet_range(ip))) continue;
        if (!best || t->bits > best->bits) { best = t; continue; }
        if (t->bits < best->bits) continue;
        if (from >= 0 ? t->peer == from : route_beats(n, t, best)) best = t;
    }
    return best ? best->peer : -1;
}

int node_route_listed(const ts_node *n, int ri) {
    const node_route *t = &n->rt[ri];
    int i;
    if (is_local(n, t->net, t->net | ~prefix_mask(t->bits))) return 0;
    for (i = 0; i < n->nrt; i++)
        if (i != ri && n->rt[i].net == t->net && n->rt[i].bits == t->bits &&
            route_beats(n, &n->rt[i], t)) return 0;
    return 1;
}

static int route_usable(const node_peer *p, const ts_route4 *t) {
    uint8_t top = (uint8_t)(t->net >> 24);
    if (t->bits == 0) return 0;                        // an exit node
    if (t->bits == 32 && t->net == v4_u32(p->addr)) return 0;
    if (top == 0 || top == 127 || top >= 224 || (t->net >> 16) == 0xa9fe) return 0;
    return t->bits == 32 || !in_tailnet_range(t->net);
}

static void routes_remove(ts_node *n, int ri) {
    n->rt[ri] = n->rt[--n->nrt];
    n->routes_changed = 1;
}

static void peer_routes(ts_node *n, int pi, const ts_peer *pe) {
    node_peer *p = &n->peers[pi];
    int i, k, left_out = pe->dropped_routes;

    if (!n->lim.max_routes) return;
    for (i = n->nrt - 1; i >= 0; i--) {
        if (n->rt[i].peer != pi) continue;
        for (k = 0; k < pe->nroutes; k++)
            if (pe->routes[k].net == n->rt[i].net && pe->routes[k].bits == n->rt[i].bits &&
                route_usable(p, &pe->routes[k])) break;
        if (k == pe->nroutes) routes_remove(n, i);
    }
    for (k = 0; k < pe->nroutes; k++) {
        if (!route_usable(p, &pe->routes[k])) continue;
        for (i = 0; i < n->nrt; i++)
            if (n->rt[i].peer == pi && n->rt[i].net == pe->routes[k].net &&
                n->rt[i].bits == pe->routes[k].bits) break;
        if (i < n->nrt) continue;
        if (n->nrt == n->lim.max_routes) { left_out++; continue; }
        n->rt[n->nrt].net = pe->routes[k].net;
        n->rt[n->nrt].bits = pe->routes[k].bits;
        n->rt[n->nrt++].peer = (int16_t)pi;
        n->routes_changed = 1;
    }
    if (left_out && !p->routes_left_out)
        node_log(n, TS_NODE_LOG_WARN, "%d subnet(s) behind %s left out: no room", left_out, p->name);
    p->routes_left_out = (uint8_t)(left_out > 255 ? 255 : left_out);
}

static void peer_free(ts_node *n, int pi) {
    int i;
    for (i = n->nrt - 1; i >= 0; i--)
        if (n->rt[i].peer == pi) routes_remove(n, i);
    if (n->peers[pi].session >= 0) session_free(n, n->peers[pi].session);
    memset(&n->peers[pi], 0, sizeof(n->peers[pi]));
    n->peers[pi].session = -1;
    n->peers_changed = 1;
}

// Room for a new peer. A full table gives way only to a peer that matters
// more - wanted, or online - and only at the expense of one that is neither
// and has no session.
static int peer_slot(ts_node *n, int important) {
    int i;
    for (i = 0; i < n->lim.max_peers; i++)
        if (!n->peers[i].in_use) return i;
    if (!important) return -1;
    for (i = 0; i < n->lim.max_peers; i++) {
        node_peer *p = &n->peers[i];
        if (!p->wanted && !p->online && p->session < 0) {
            peer_free(n, i);
            n->peers_dropped++;
            return i;
        }
    }
    return -1;
}

// The best few IPv4 endpoints, by the parser's score.
static void peer_endpoints(node_peer *p, const ts_peer *pe) {
    int i;
    p->neps = 0;
    for (i = 0; i < pe->nendpoints; i++) {
        uint8_t v4[4];
        uint16_t port;
        int k, worst = -1;
        if (parse_ep(pe->endpoints[i], v4, &port) != 0) continue;
        if (p->neps < NODE_PEER_EPS) {
            k = p->neps++;
        } else {
            for (k = 0; k < NODE_PEER_EPS; k++)
                if (worst < 0 || p->ep_score[k] < p->ep_score[worst]) worst = k;
            if (p->ep_score[worst] >= pe->endpoint_score[i]) continue;
            k = worst;
        }
        memcpy(p->ep_ip[k], v4, 4);
        p->ep_port[k] = port;
        p->ep_score[k] = pe->endpoint_score[i];
    }
}

// Brings the peer's session, if it has one, in line with its record.
static void peer_refresh(ts_node *n, int pi, int key_changed) {
    node_peer *p = &n->peers[pi];
    node_session *s;

    n->peers_changed = 1;
    if (p->session < 0) return;
    if (key_changed || p->expired) { session_free(n, p->session); return; }
    if (!p->has_disco) return;
    s = &n->sessions[p->session];
    if (s->path < 0)
        s->path = (int16_t)ts_path_add_peer(&n->path, p->id, p->disco_key,
                                            p->node_key, p->home_derp);
    else
        ts_path_add_peer(&n->path, p->id, p->disco_key, p->node_key, p->home_derp);
    session_add_candidates(n, s, p);
}

void node_peer_from_netmap(ts_node *n, const ts_peer *pe) {
    char name[TS_NODE_NAME_MAX];
    node_peer *p;
    int pi, i, wanted, key_changed;

    if (!pe->has_node_key) return;
    peer_name(name, pe->name);
    wanted = is_wanted(n, name);

    pi = find_peer(n, pe->id);
    if (pi < 0) {
        pi = peer_slot(n, wanted || (pe->has_online && pe->online));
        if (pi < 0) {
            // Counted per full map only: a delta cannot tell a peer already
            // left out from a new one.
            if (!pe->from_changed) n->full_dropped++;
            if (n->last_error != TS_NODE_ERR_TABLE_FULL)
                node_set_error(n, TS_NODE_ERR_TABLE_FULL, "peer table full (%u); some peers "
                               "are left out", n->lim.max_peers);
            return;
        }
        memset(&n->peers[pi], 0, sizeof(n->peers[pi]));
        n->peers[pi].session = -1;
        n->peers[pi].in_use = 1;
        n->peers[pi].id = pe->id;
    }
    p = &n->peers[pi];
    key_changed = memcmp(p->node_key, pe->node_key, 32) != 0;
    memcpy(p->node_key, pe->node_key, 32);
    if (key_changed) memset(p->last_ts, 0, sizeof(p->last_ts));
    p->has_disco = (uint8_t)pe->has_disco_key;
    if (pe->has_disco_key) memcpy(p->disco_key, pe->disco_key, 32);
    if (pe->has_online) p->online = (uint8_t)pe->online;
    p->expired = (uint8_t)pe->expired;
    p->jailed = (uint8_t)pe->jailed;
    p->home_derp = pe->home_derp;
    p->wanted = (uint8_t)wanted;
    if (!pe->from_changed) p->seen = 1;
    memcpy(p->name, name, sizeof(p->name));
    memcpy(p->os, pe->os, sizeof(p->os));
    memset(p->addr, 0, 4);
    for (i = 0; i < pe->naddrs; i++) {
        unsigned a, b, c, d, bits;
        if (sscanf(pe->addrs[i], "%u.%u.%u.%u/%u", &a, &b, &c, &d, &bits) == 5 &&
            bits == 32 && a <= 255 && b <= 255 && c <= 255 && d <= 255) {
            p->addr[0] = (uint8_t)a; p->addr[1] = (uint8_t)b;
            p->addr[2] = (uint8_t)c; p->addr[3] = (uint8_t)d;
            break;
        }
    }
    peer_endpoints(p, pe);
    peer_routes(n, pi, pe);
    peer_refresh(n, pi, key_changed);
}

// A change to a peer we know. One we do not is ignored: control may be
// talking about a peer the table had no room for, and a patch does not say
// enough to add it.
void node_peer_patch(ts_node *n, const ts_peer *pe) {
    int pi = find_peer(n, pe->id), key_changed = 0;
    node_peer *p;

    if (pi < 0) return;
    if (!pe->has_node_key && !pe->has_disco_key && !pe->has_online && !pe->has_endpoints &&
        !pe->has_key_expiry && !pe->home_derp)
        return;                         // LastSeen, capabilities: nothing we keep
    p = &n->peers[pi];
    if (pe->has_node_key && memcmp(p->node_key, pe->node_key, 32) != 0) {
        memcpy(p->node_key, pe->node_key, 32);
        memset(p->last_ts, 0, sizeof(p->last_ts));
        key_changed = 1;
    }
    if (pe->has_disco_key) {
        memcpy(p->disco_key, pe->disco_key, 32);
        p->has_disco = 1;
    }
    if (pe->has_online) p->online = (uint8_t)pe->online;
    if (pe->home_derp) p->home_derp = pe->home_derp;
    if (pe->has_endpoints) peer_endpoints(p, pe);
    if (pe->has_key_expiry) {
        // A whole record says Expired; a patch only gives the time.
        int64_t t = node_unix_time(n);
        p->expired = pe->key_expiry && t > 0 && pe->key_expiry <= t;
    }
    peer_refresh(n, pi, key_changed);
}

void node_peer_removed(ts_node *n, uint64_t id) {
    int pi = find_peer(n, id);
    if (pi >= 0) peer_free(n, pi);
}

// A map session begins with the whole map. What an earlier one said before it
// was cut short must not keep a peer that has been removed since.
void node_peers_new_session(ts_node *n) {
    int i;
    for (i = 0; i < n->lim.max_peers; i++) n->peers[i].seen = 0;
    n->full_dropped = 0;
}

void node_peers_sweep(ts_node *n) {
    int i;
    for (i = 0; i < n->lim.max_peers; i++) {
        node_peer *p = &n->peers[i];
        if (!p->in_use) continue;
        if (!p->seen) peer_free(n, i);
        else p->seen = 0;
    }
    n->peers_dropped = n->full_dropped;
    n->full_dropped = 0;
    if (!n->peers_dropped && n->last_error == TS_NODE_ERR_TABLE_FULL)
        n->last_error = TS_NODE_ERR_NONE;
}

// The one source address peer `pi` may use for this packet: the packet's own
// if it lies in a subnet routed to that peer, else the peer's address.
static const uint8_t *source_for(const ts_node *n, int pi, const uint8_t *pkt, size_t len) {
    const uint8_t *own = n->peers[pi].addr;
    if (!n->nrt || len < 20 || memcmp(pkt + 12, own, 4) == 0) return own;
    if (node_find_peer_by_addr(n, pkt + 12) >= 0) return own;
    return route_peer(n, pkt + 12, pi) == pi ? pkt + 12 : own;
}

int node_find_peer_by_addr(const ts_node *n, const uint8_t v4[4]) {
    int i;
    for (i = 0; i < n->lim.max_peers; i++)
        if (n->peers[i].in_use && memcmp(n->peers[i].addr, v4, 4) == 0) return i;
    return -1;
}

// ------------------------------------------------------------- lifecycle

static void reset_data_path(ts_node *n) {
    ts_path_env env;
    uint8_t sent_ts[12];
    int i;

    // Replay protection outlives the sessions, so save it before the table goes.
    for (i = 0; i < n->lim.max_sessions; i++)
        if (n->sessions[i].peer >= 0 && n->sessions[i].wg >= 0)
            memcpy(n->peers[n->sessions[i].peer].last_ts,
                   n->wg_peers[n->sessions[i].wg].last_timestamp, 12);

    // So is the last timestamp we sent: a handshake in the same second as
    // one before the reset must still be newer, or the peer refuses it.
    memcpy(sent_ts, n->wg.last_sent_ts, sizeof(sent_ts));
    wg_device_init_pub(&n->wg, n->node_priv, n->node_pub, n->wg_peers, n->lim.max_sessions);
    memcpy(n->wg.last_sent_ts, sent_ts, sizeof(sent_ts));
    n->wg.now_ms = cb_now;
    n->wg.random = cb_random;
    n->wg.unix_time = cb_unix;
    n->wg.on_unknown_peer = cb_unknown_peer;
    n->wg.ctx = n;

    memset(&env, 0, sizeof(env));
    env.send_udp = cb_send_udp;
    env.now_ms = cb_now;
    env.random = cb_random;
    env.on_path_change = cb_path_change;
    env.ctx = n;
    ts_path_init_pub(&n->path, &env, n->disco_priv, n->disco_pub, n->node_pub,
                     n->path_peers, n->lim.max_sessions);

    for (i = 0; i < n->lim.max_sessions; i++) {
        n->sessions[i].peer = -1;
        n->sessions[i].path = -1;
        n->sessions[i].wg = -1;
    }
    for (i = 0; i < n->lim.max_peers; i++) n->peers[i].session = -1;
    for (i = 0; i < n->lim.staged_packets; i++) n->staged[i].session = -1;
    n->hs_cursor = 0;
}

void node_net_init(ts_node *n) {
    int i;
    if (n->nrt) n->routes_changed = 1;
    n->nrt = 0;
    memset(n->peers, 0, sizeof(node_peer) * n->lim.max_peers);
    for (i = 0; i < n->lim.max_peers; i++) n->peers[i].session = -1;
    memset(n->sessions, 0, sizeof(node_session) * n->lim.max_sessions);
    for (i = 0; i < n->lim.max_sessions; i++) n->sessions[i].peer = -1;
    reset_data_path(n);
    ts_filter_init(&n->filter, n->filter_entries, n->lim.max_filter_entries,
                   n->flows, n->lim.max_flows);
    for (i = 0; i < n->lim.max_relays; i++) {
        node_relay *r = &n->relays[i];
        memset(r, 0, sizeof(*r));
        r->node = n;
        r->handle = -1;
        r->io.read = relay_read;
        r->io.write = relay_write;
        r->io.ctx = r;
    }
    n->nderp = 0;
    n->home_region = 0;
    n->stun_inflight = 0;
    n->stun_tries = 0;
    n->stun_next_ms = n->now;
    n->has_public = 0;
    n->neps = 0;
    n->announced_region = 0;
    n->peers_dropped = 0;
    n->full_dropped = 0;
}

void node_net_close(ts_node *n) {
    int i;
    for (i = 0; i < n->lim.max_relays; i++) {
        node_relay *r = &n->relays[i];
        relay_close(n, r);
        r->retry_at_ms = n->now;
        r->backoff_ms = RELAY_BACKOFF_MIN_MS;
    }
    n->stun_inflight = 0;
}

void node_net_link_changed(ts_node *n) {
    // Every path was learned on the old network, and our public mapping
    // with it. WireGuard keys would survive, but a session without a path
    // is cheaper to rebuild than to nurse.
    reset_data_path(n);
    if (n->nrt) n->routes_changed = 1;      // the local network hides some
    n->has_public = 0;
    n->stun_tries = 0;
    n->stun_inflight = 0;
    n->stun_next_ms = n->now;
    node_update_endpoints(n);
}

void node_net_rekeyed(ts_node *n) {
    // Relays and peers know us by our node key, so nothing agreed under the
    // old one is of use. The network is the same: our mapping still holds.
    node_net_close(n);
    reset_data_path(n);
    n->stun_next_ms = n->now;
    node_update_endpoints(n);
}

void node_net_tick(ts_node *n) {
    int i;

    relay_open_wanted(n);
    for (i = 0; i < n->lim.max_relays; i++) relay_tick(n, &n->relays[i]);
    stun_tick(n);
    ts_path_tick(&n->path);
    handshake_tick(n);

    for (i = 0; i < n->lim.staged_packets; i++) {
        node_staged *st = &n->staged[i];
        if (st->session >= 0 && (uint32_t)(n->now - st->at_ms) > STAGED_MAX_AGE_MS) {
            st->session = -1;
            n->staged_dropped++;
        }
    }
    for (i = 0; i < n->lim.max_sessions; i++) {
        node_session *s = &n->sessions[i];
        size_t out_len = 0;
        if (s->peer < 0) continue;
        check_established(n, i);
        // A peer sending to us hears back within ten seconds, or it starts
        // to wonder whether we still have its keys.
        if (wg_keepalive_due(&n->wg, s->wg) &&
            wg_keepalive(&n->wg, s->wg, n->scratch, sizeof(n->scratch), &out_len) == 0)
            send_to_session(n, i, n->scratch, out_len);
        node_want(n, n->now + 250);
    }
    node_update_endpoints(n);
}

// ------------------------------------------------------------------ input

void ts_node_udp_input(ts_node *n, uint32_t now_ms, const ts_node_ip *src,
                       uint16_t src_port, uint8_t *buf, size_t len) {
    uint8_t v4[4];
    if (!n || !n->started || !n->have_link || !src || !buf || !len) return;
    n->now = now_ms;
    if (!disco_is_ipv4_mapped(src->b, v4)) return;
    if (stun_input(n, buf, len)) return;
    handle_packet(n, src->b, src_port, NULL, NULL, buf, len);
    if (n->peers_changed) {
        ts_node_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.kind = TS_NODE_EV_PEERS;
        n->peers_changed = 0;
        node_event(n, &ev);
    }
}

ts_node_tx ts_node_tun_input(ts_node *n, uint32_t now_ms, const uint8_t *pkt, size_t len) {
    node_session *s;
    size_t out_len = 0;
    int pi, si, i;

    if (!n || !n->started || !n->have_link || !n->has_addr) return TS_NODE_TX_DROPPED;
    n->now = now_ms;
    if (len < 20 || len > TS_NODE_MTU || (pkt[0] >> 4) != 4) return TS_NODE_TX_DROPPED;

    pi = node_find_peer_by_addr(n, pkt + 16);
    if (pi < 0) pi = route_peer(n, pkt + 16, -1);
    if (pi < 0) { n->no_route++; return TS_NODE_TX_NO_ROUTE; }
    if (n->peers[pi].expired) return TS_NODE_TX_NO_PATH;
    si = session_for(n, pi, 1);
    if (si < 0) return TS_NODE_TX_DROPPED;
    s = &n->sessions[si];
    s->last_used_ms = s->last_tx_ms = n->now;
    ts_filter_out(&n->filter, pkt, len, n->peers[pi].jailed, n->now);

    if (wg_is_established(&n->wg, s->wg)) {
        if (wg_encrypt(&n->wg, s->wg, pkt, len, n->scratch, sizeof(n->scratch), &out_len) != 0)
            return TS_NODE_TX_DROPPED;
        if (send_to_session(n, si, n->scratch, out_len) != 0) return TS_NODE_TX_NO_PATH;
        n->tx_packets++;
        return TS_NODE_TX_SENT;
    }

    // Held for the handshake the next tick starts.
    for (i = 0; i < n->lim.staged_packets; i++) {
        node_staged *st = &n->staged[i];
        if (st->session >= 0) continue;
        st->session = (int16_t)si;
        st->len = (uint16_t)len;
        st->at_ms = n->now;
        memcpy(st->data, pkt, len);
        return TS_NODE_TX_STAGED;
    }
    n->staged_dropped++;
    return TS_NODE_TX_DROPPED;
}
