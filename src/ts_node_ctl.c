// The node engine's control plane: ts_client decides what to do next, and
// this file does it over one non-blocking ts_ctl connection, reporting each
// action's outcome back when it ends instead of waiting for it.
//
// The map long-poll runs on the connection's first HTTP/2 stream; endpoint
// updates go out on the second, so telling control where we are never costs
// another connection.
#include <string.h>
#include <stdio.h>
#include "ts_node_int.h"

// How long an action may take before the connection is given up on. A login
// poll is held open by the server until someone approves, so it gets as long
// as the URL itself lives.
#define CTL_CONNECT_MS     30000u
#define CTL_REGISTER_MS    60000u
#define CTL_LOGOUT_MS      15000u
// Control sends a keep-alive on the map stream about once a minute.
#define CTL_MAP_SILENCE_MS 150000u
// Endpoint updates no more often than this.
#define CTL_UPDATE_GAP_MS  5000u

// ------------------------------------------------------------------ stream

static int ctl_read(void *ctx, uint8_t *buf, size_t len) {
    ts_node *n = (ts_node *)ctx;
    return n->cfg.cb.stream_read(n->cfg.cb.ctx, n->ctl_handle, buf, len);
}

static int ctl_write(void *ctx, const uint8_t *buf, size_t len) {
    ts_node *n = (ts_node *)ctx;
    return n->cfg.cb.stream_write(n->cfg.cb.ctx, n->ctl_handle, buf, len);
}

// Drops the connection without telling ts_client anything.
static void ctl_drop(ts_node *n) {
    if (n->ctl_up) {
        if (n->req_id) ts_ctl_cancel(&n->ctl, n->req_id);
        if (n->upd_id) ts_ctl_cancel(&n->ctl, n->upd_id);
        ts_ctl_close(&n->ctl);
        n->ctl_up = 0;
    }
    if (n->ctl_handle >= 0) {
        n->cfg.cb.stream_close(n->cfg.cb.ctx, n->ctl_handle);
        n->ctl_handle = -1;
    }
    n->req_id = 0;
    n->upd_id = 0;
    n->req_done = 0;
    n->ctl_sent = 0;
}

void node_ctl_close(ts_node *n) {
    ctl_drop(n);
    n->ctl_act = CTL_ACT_NONE;
}

static int ctl_open(ts_node *n) {
    uint8_t eph[32];
    int h;

    ctl_drop(n);
    h = n->cfg.cb.stream_open(n->cfg.cb.ctx, TS_NODE_STREAM_CONTROL,
                              n->control_host, n->cfg.control_port);
    if (h < 0) return -1;
    n->ctl_handle = h;
    n->ctl_io.read = ctl_read;
    n->ctl_io.write = ctl_write;
    n->ctl_io.ctx = n;
    n->cfg.cb.random(n->cfg.cb.ctx, eph, sizeof(eph));
    if (ts_ctl_init(&n->ctl, &n->ctl_io, n->control_host, n->machine_priv,
                    n->control_key, eph) != 0) {
        memset(eph, 0, sizeof(eph));
        ctl_drop(n);
        return -1;
    }
    memset(eph, 0, sizeof(eph));
    n->ctl_up = 1;
    n->control_sessions++;
    return 0;
}

// Moves the connection along. A bounded amount per tick: if more is waiting,
// the tick asks to be called again at once.
static int ctl_pump(ts_node *n) {
    int i, rc;
    for (i = 0; i < 4; i++) {
        rc = ts_ctl_pump(&n->ctl, 2);
        if (rc < 0) return rc;
        if (rc == 0) break;
    }
    if (i == 4) n->again = 1;
    if (ts_ctl_wants_write(&n->ctl)) node_want(n, n->now + 10);
    else node_want(n, n->now + 200);
    return 0;
}

// --------------------------------------------------------------- requests

// The status is needed before the body: it says whether that is a netmap.
static void req_on_header(void *ctx, const char *name, size_t name_len,
                          const char *value, size_t value_len) {
    ts_node *n = (ts_node *)ctx;
    if (name_len == 7 && memcmp(name, ":status", 7) == 0 && value_len == 3)
        n->req_status = (value[0] - '0') * 100 + (value[1] - '0') * 10 + (value[2] - '0');
}

// A refusal's body is a line of text for people. It comes from the network
// and goes to the log, so only printable characters are kept.
static void keep_refusal(ts_node *n, const uint8_t *data, size_t len) {
    size_t i, at = strlen(n->refusal);
    for (i = 0; i < len && at + 1 < sizeof(n->refusal); i++)
        if (data[i] >= 0x20 && data[i] < 0x7f) n->refusal[at++] = (char)data[i];
    n->refusal[at] = '\0';
}

static int req_on_data(void *ctx, const uint8_t *data, size_t len) {
    ts_node *n = (ts_node *)ctx;
    if (n->ctl_act == CTL_ACT_MAP) {
        int rc;
        n->map_rx_ms = n->now;
        if (n->req_status != 200) { keep_refusal(n, data, len); return 0; }
        if (n->map_failed) return 1;
        rc = ts_netmap_feed(&n->parser, data, len);
        if (rc < 0) { n->map_failed = 1; return 1; }
        return 0;
    }
    ts_register_parser_feed(&n->reg_parser, data, len);
    return 0;
}

static void req_on_end(void *ctx, int status, int err) {
    ts_node *n = (ts_node *)ctx;
    n->req_done = 1;
    n->req_status = status;
    n->req_err = err;
    n->req_id = 0;
}

static int upd_on_data(void *ctx, const uint8_t *data, size_t len) {
    (void)ctx; (void)data; (void)len;
    return 0;
}

static void upd_on_end(void *ctx, int status, int err) {
    ts_node *n = (ts_node *)ctx;
    n->upd_id = 0;
    if (err || status != 200)
        node_log(n, TS_NODE_LOG_WARN, "endpoint update failed (http %d, %d)", status, err);
}

static int send_request(ts_node *n, const char *path, int len) {
    h2_stream_cbs cb;
    int id;
    if (len < 0) return -1;
    cb.on_header = req_on_header;
    cb.on_data = req_on_data;
    cb.on_end = req_on_end;
    cb.ctx = n;
    n->req_done = 0;
    n->req_status = 0;
    n->req_err = 0;
    id = ts_ctl_request(&n->ctl, path, (const uint8_t *)n->req_body, (size_t)len, &cb);
    if (id < 0) return -1;
    n->req_id = (uint32_t)id;
    n->ctl_sent = 1;
    return 0;
}

// Our home relay, once we are actually connected to it. Control reads this
// as our HomeDERP, and appears to withhold our disco key and endpoints from
// peers until it has one.
static int home_relay_up(const ts_node *n) {
    int i;
    for (i = 0; i < n->lim.max_relays; i++)
        if (n->relays[i].state == RELAY_UP && n->relays[i].region == n->home_region)
            return n->home_region;
    return 0;
}

// The tags to name to control. Once registered, those it registered with,
// whatever the configuration says now: control expires the node key of a
// device that asks for others, at once, and one it may not have then stays
// out of the tailnet. New ones wait for a logout.
static const char *node_tags(const ts_node *n) {
    if (n->registered) return n->joined_tags[0] ? n->joined_tags : NULL;
    return n->cfg.tags;
}

static void fill_map_req(ts_node *n, ts_map_req *req) {
    int i;
    memset(req, 0, sizeof(*req));
    req->node_pub = n->node_pub;
    req->disco_pub = n->disco_pub;
    req->hostname = n->hostname;
    req->tags = node_tags(n);
    req->working_udp = 1;
    req->preferred_derp = home_relay_up(n);
    for (i = 0; i < n->neps && i < TS_MAX_SELF_ENDPOINTS; i++)
        req->endpoints[req->nendpoints++] = n->eps[i];
    for (i = 0; i < n->nroutes; i++) req->routes[req->nroutes++] = n->routes[i];
}

// ------------------------------------------------------------------ netmap

static void on_peer(void *ctx, const ts_peer *pe) {
    node_peer_from_netmap((ts_node *)ctx, pe);
}

static void on_patch(void *ctx, const ts_peer *pe) {
    node_peer_patch((ts_node *)ctx, pe);
}

static void on_removed(void *ctx, uint64_t id) {
    node_peer_removed((ts_node *)ctx, id);
}

static int parse_v4_prefix(const char *s, uint8_t v4[4]) {
    unsigned a, b, c, d, bits;
    if (sscanf(s, "%u.%u.%u.%u/%u", &a, &b, &c, &d, &bits) != 5) return -1;
    if (a > 255 || b > 255 || c > 255 || d > 255 || bits != 32) return -1;
    v4[0] = (uint8_t)a; v4[1] = (uint8_t)b; v4[2] = (uint8_t)c; v4[3] = (uint8_t)d;
    return 0;
}

static int self_v4(const ts_netmap_info *info, uint8_t v4[4]) {
    int i;
    for (i = 0; i < info->self_naddrs; i++)
        if (parse_v4_prefix(info->self_addrs[i], v4) == 0) return 1;
    return 0;
}

// What packets from peers may be addressed to: us, and the subnets we offer.
static void node_filter_local(ts_node *n, const uint8_t v4[4]) {
    ts_filter_range r[1 + TS_NODE_MAX_ROUTES];
    int i, k = 1;
    r[0].lo = r[0].hi = ((uint32_t)v4[0] << 24) | ((uint32_t)v4[1] << 16) |
                        ((uint32_t)v4[2] << 8) | v4[3];
    for (i = 0; i < n->nroutes; i++)
        if (ts_filter_parse_range(n->routes[i], strlen(n->routes[i]), &r[k].lo, &r[k].hi) == 0)
            k++;
    ts_filter_set_local(&n->filter, r, k);
}

static void on_filter(void *ctx, const ts_pf_event *ev) {
    ts_node *n = (ts_node *)ctx;
    // Our record usually comes first in the message that brings the filter,
    // but is acted on at its end: the rules are sorted by our address, so
    // the filter is told now.
    if (ev->kind == TS_PF_BEGIN && n->parser.info.has_self) {
        uint8_t v4[4];
        if (self_v4(&n->parser.info, v4)) node_filter_local(n, v4);
    }
    ts_filter_event(&n->filter, ev);
}

static void filter_after_message(ts_node *n, const ts_netmap_info *info) {
    if (info->has_self) ts_filter_session_ready(&n->filter);
    if (n->filter.full) {
        if (n->last_error != TS_NODE_ERR_FILTER_FULL)
            node_set_error(n, TS_NODE_ERR_FILTER_FULL, "packet filter does not fit in %u "
                           "entries; refusing what it would allow", n->lim.max_filter_entries);
    } else if (n->last_error == TS_NODE_ERR_FILTER_FULL) {
        n->last_error = TS_NODE_ERR_NONE;
    }
    if (n->parser.pf_skipped || n->filter.unsupported)
        node_log(n, TS_NODE_LOG_WARN, "packet filter: left out %d source(s) given by "
                 "capability, %d rule(s) not understood", n->parser.pf_skipped,
                 n->filter.unsupported);
    n->filter.unsupported = 0;
}

static void read_self(ts_node *n, const ts_netmap_info *info) {
    uint8_t v4[4];
    int i, have = self_v4(info, v4);

    if (have) node_filter_local(n, v4);
    if (have && (!n->has_addr || memcmp(v4, n->addr, 4) != 0)) {
        ts_node_event ev;
        memcpy(n->addr, v4, 4);
        n->has_addr = 1;
        memset(&ev, 0, sizeof(ev));
        ev.kind = TS_NODE_EV_ADDRESS;
        disco_ipv4_mapped(ev.addr.b, v4);
        ev.has_addr = 1;
        ev.prefix_len = 32;
        node_log(n, TS_NODE_LOG_INFO, "tailnet address %u.%u.%u.%u",
                 v4[0], v4[1], v4[2], v4[3]);
        node_event(n, &ev);
    }

    if (info->self_name[0]) {
        size_t len = strlen(info->self_name);
        const char *dot;
        if (len && info->self_name[len - 1] == '.') len--;
        if (len >= sizeof(n->name)) len = sizeof(n->name) - 1;
        memcpy(n->name, info->self_name, len);
        n->name[len] = '\0';
        dot = strchr(n->name, '.');
        snprintf(n->tailnet, sizeof(n->tailnet), "%s", dot ? dot + 1 : "");
    }

    if (info->self_key_expiry != n->key_expiry) {
        ts_node_event ev;
        n->key_expiry = info->self_key_expiry;
        memset(&ev, 0, sizeof(ev));
        ev.kind = TS_NODE_EV_KEY_EXPIRY;
        ev.key_expiry = n->key_expiry;
        node_event(n, &ev);
    }

    // Approval comes back in our own AllowedIPs; without the field we were
    // told nothing, which is not the same as "not approved".
    for (i = 0; i < n->nroutes; i++) {
        int j, approved = 0;
        if (!info->self_has_allowed_ips) { n->route_approved[i] = -1; continue; }
        for (j = 0; j < info->self_nroutes; j++)
            if (strcmp(info->self_routes[j], n->routes[i]) == 0) approved = 1;
        n->route_approved[i] = (int8_t)approved;
    }
}

// Seconds until our node key expires, by control's clock; 0 once it has, or
// -1 if it does not or we were not told. Ours may be wrong by years, and a
// device that threw away a good key over that could need a login to return.
static int64_t key_seconds_left(ts_node *n) {
    uint32_t since = n->now - n->ctl_time_at;
    int64_t left;
    if (!n->self_seen) return -1;
    if (n->self_expired) return 0;
    if (!n->key_expiry || !n->ctl_time) return -1;
    if (since >= 86400000u) {        // well before the millisecond clock wraps
        n->ctl_time += 86400;
        n->ctl_time_at += 86400000u;
        since -= 86400000u;
    }
    left = n->key_expiry - (n->ctl_time + since / 1000);
    return left > 0 ? left : 0;
}

static int on_message(void *ctx, const ts_netmap_info *info) {
    ts_node *n = (ts_node *)ctx;
    if (info->control_time) {
        n->ctl_time = info->control_time;
        n->ctl_time_at = n->now;
    }
    if (info->has_self) {
        read_self(n, info);
        n->self_seen = 1;
        n->self_expired = info->self_expired;
        if (key_seconds_left(n) != 0) n->old_vouched = 0;
    }
    filter_after_message(n, info);
    if (info->has_derp_map) node_derp_map(n, info);
    if (info->full_peers) node_peers_sweep(n);
    ts_client_map_started(&n->client);
    if (n->last_error == TS_NODE_ERR_CONTROL || n->last_error == TS_NODE_ERR_RATE_LIMITED)
        n->last_error = TS_NODE_ERR_NONE;
    if (!n->have_netmap) {
        n->have_netmap = 1;
        node_log(n, TS_NODE_LOG_INFO, "netmap received: %s", n->name[0] ? n->name : "(no name)");
    }
    return 0;
}

// ----------------------------------------------------------------- actions

static void report(ts_node *n, ts_action_kind kind, ts_result res) {
    ts_client_report(&n->client, kind, res, n->login_url, n->now);
    n->again = 1;
}

static ts_action_kind act_kind(int act) {
    switch (act) {
    case CTL_ACT_CONNECT:    return TS_ACT_CONNECT;
    case CTL_ACT_REGISTER:   return TS_ACT_REGISTER;
    case CTL_ACT_POLL_LOGIN: return TS_ACT_POLL_LOGIN;
    case CTL_ACT_MAP:        return TS_ACT_MAP;
    default:                 return TS_ACT_WAIT;
    }
}

// The action failed on the way: the connection is no use any more.
static void fail_action(ts_node *n, ts_result res) {
    int act = n->ctl_act;
    ctl_drop(n);
    n->ctl_act = CTL_ACT_NONE;
    if (act == CTL_ACT_LOGOUT) { node_finish_logout(n); return; }
    report(n, act_kind(act), res);
}

// Registers the next key from now on, in place of the one control refuses.
static void turn_to_next_key(ts_node *n) {
    node_make_next_key(n);
    n->use_next = 1;
    n->use_next_at = n->now;
}

// Control does not accept our node key any more: register again.
static void key_refused(ts_node *n) {
    if (n->req_status >= 400)
        node_set_error(n, TS_NODE_ERR_KEY_EXPIRED, "node key refused (http %d)%s%s; registering again",
                       n->req_status, n->refusal[0] ? ": " : "", n->refusal);
    else
        node_set_error(n, TS_NODE_ERR_KEY_EXPIRED, "node key expired; registering again");
    n->was_registered = 1;
    n->use_next = 0;
    if (n->old_vouched) turn_to_next_key(n);
}

static void finish_register(ts_node *n) {
    const ts_register_resp *r = &n->reg_resp;
    int act = n->ctl_act;
    int prc = ts_register_parser_finish(&n->reg_parser, n->req_status);
    // The old key will not do. A login offered for it is no better: it may
    // end with the same key refused again, and a person asked twice.
    int expired = prc == 0 && !r->error[0] &&
                  (r->node_key_expired ||
                   (n->was_registered && !n->use_next && r->auth_url[0]));
    ts_result res;

    n->login_url[0] = '\0';
    if (n->req_err) {
        res = TS_ERR_TRANSPORT;
    } else if (n->req_status == 429) {
        node_set_error(n, TS_NODE_ERR_RATE_LIMITED, "control is rate limiting registration");
        res = TS_ERR_RATE_LIMITED;
    } else if (expired) {
        n->was_registered = 1;
        node_set_error(n, TS_NODE_ERR_KEY_EXPIRED, "node key expired; replacing it");
        if (n->use_next) node_drop_next_key(n);     // expired already: start over
        else turn_to_next_key(n);
        res = TS_ERR_AUTH;
    } else if (prc == 0 && r->auth_url[0]) {
        snprintf(n->login_url, sizeof(n->login_url), "%s", r->auth_url);
        res = TS_ERR_NEEDS_LOGIN;
    } else if (prc == 0 && r->machine_authorized && !r->error[0]) {
        res = TS_OK;
    } else if (n->req_status == 0 || n->req_status >= 500) {
        res = TS_ERR_TRANSPORT;
    } else if (prc == 0 && !r->error[0]) {
        // Device approval: the key was taken, and an admin has to let the
        // device in. Asked again, more and more slowly, until then; without
        // the key, which may have been good for one use.
        n->auth_key_refused = 1;
        node_set_error(n, TS_NODE_ERR_AUTH, "waiting for an admin to approve this device");
        res = TS_ERR_AUTH;
    } else {
        // Refused. With an auth key that means the key; the next attempt
        // goes without it, which ends in an interactive login.
        if (n->cfg.auth_key && !n->auth_key_refused) n->auth_key_refused = 1;
        node_set_error(n, n->was_registered ? TS_NODE_ERR_KEY_EXPIRED : TS_NODE_ERR_AUTH,
                       "registration refused (http %d)%s%.120s", n->req_status,
                       r->error[0] ? ": " : "", r->error);
        res = TS_ERR_AUTH;
    }

    if (res == TS_OK) {
        if (!n->registered)
            snprintf(n->joined_tags, sizeof(n->joined_tags), "%s", n->cfg.tags ? n->cfg.tags : "");
        n->registered = 1;
        if (n->use_next) {
            node_take_next_key(n);
            n->old_vouched = 0;
        } else {
            node_drop_next_key(n);
            n->old_vouched = n->was_registered;
        }
        n->was_registered = 0;
        n->auth_key_refused = 0;
        if (n->last_error == TS_NODE_ERR_AUTH || n->last_error == TS_NODE_ERR_KEY_EXPIRED)
            n->last_error = TS_NODE_ERR_NONE;
        node_save_state(n);
        node_log(n, TS_NODE_LOG_INFO, "registered");
    }
    if (res != TS_OK) ctl_drop(n);
    n->ctl_act = CTL_ACT_NONE;
    {
        // Polling repeats the URL; a registration starts a wait of its own,
        // even when control hands out the URL of an earlier one.
        int fresh_url = res == TS_ERR_NEEDS_LOGIN &&
                        (act == CTL_ACT_REGISTER ||
                         strcmp(n->login_url, n->client.login_url) != 0);
        report(n, act_kind(act), res);
        if (fresh_url) {
            ts_node_event ev;
            // The URL itself never goes to the log: it grants a login.
            node_log(n, TS_NODE_LOG_INFO, "waiting for an interactive login");
            memset(&ev, 0, sizeof(ev));
            ev.kind = TS_NODE_EV_LOGIN_URL;
            node_event(n, &ev);
        }
    }
}

static void finish_map(ts_node *n) {
    ts_result res;
    if (n->map_failed) {
        node_set_error(n, TS_NODE_ERR_CONTROL, "netmap did not parse");
        res = TS_ERR_TRANSPORT;
    } else if (n->req_status == 401 || n->req_status == 403 || n->req_status == 404) {
        // 404: the device was removed from the tailnet.
        key_refused(n);
        res = TS_ERR_AUTH;
    } else if (n->req_status == 429) {
        node_set_error(n, TS_NODE_ERR_RATE_LIMITED, "control is rate limiting the map");
        res = TS_ERR_RATE_LIMITED;
    } else if (n->req_err) {
        node_set_error(n, TS_NODE_ERR_CONTROL, "map session lost (%d)", n->req_err);
        res = TS_ERR_TRANSPORT;
    } else if (n->req_status == 200) {
        res = TS_OK;
    } else {
        node_set_error(n, TS_NODE_ERR_CONTROL, "map refused (http %d)%s%s", n->req_status,
                       n->refusal[0] ? ": " : "", n->refusal);
        res = TS_ERR_TRANSPORT;
    }
    ctl_drop(n);
    n->ctl_act = CTL_ACT_NONE;
    report(n, TS_ACT_MAP, res);
}

static void start_request(ts_node *n) {
    int len = -1;

    if (n->ctl_act == CTL_ACT_MAP) {
        ts_map_req req;
        fill_map_req(n, &req);
        req.stream = 1;
        len = ts_map_body(&req, n->req_body, sizeof(n->req_body));
        ts_netmap_parser_init(&n->parser, on_peer, n);
        ts_netmap_parser_on_message(&n->parser, on_message);
        ts_netmap_parser_on_removed(&n->parser, on_removed);
        ts_netmap_parser_on_patch(&n->parser, on_patch);
        ts_netmap_parser_on_filter(&n->parser, on_filter);
        ts_filter_new_session(&n->filter);
        node_peers_new_session(n);
        ts_netmap_set_local_v4(&n->parser, n->lan_v4, n->lan_prefix);
        n->map_failed = 0;
        n->refusal[0] = '\0';
        n->self_seen = 0;
        n->ctl_time = 0;
        n->map_rx_ms = n->now;
        n->announced_region = req.preferred_derp;
        if (send_request(n, "/machine/map", len) != 0) fail_action(n, TS_ERR_TRANSPORT);
        return;
    }
    {
        ts_register_req req;
        memset(&req, 0, sizeof(req));
        req.node_pub = n->node_pub;
        if (n->use_next && n->ctl_act != CTL_ACT_LOGOUT) {
            req.node_pub = n->next_pub;
            req.old_node_pub = n->node_pub;
        }
        req.hostname = n->hostname;
        req.ephemeral = n->cfg.ephemeral;
        req.tags = node_tags(n);
        if (n->ctl_act == CTL_ACT_LOGOUT) {
            req.logout = 1;
        } else {
            if (!n->auth_key_refused) req.auth_key = n->cfg.auth_key;
            if (n->ctl_act == CTL_ACT_POLL_LOGIN) req.followup = n->client.login_url;
        }
        len = ts_register_body(&req, n->req_body, sizeof(n->req_body));
        ts_register_parser_init(&n->reg_parser, &n->reg_resp);
        if (send_request(n, "/machine/register", len) != 0) fail_action(n, TS_ERR_TRANSPORT);
    }
}

static void maybe_update_endpoints(ts_node *n) {
    ts_map_req req;
    h2_stream_cbs cb;
    int len, id;

    if (!n->upd_wanted || n->upd_id || n->ctl_act != CTL_ACT_MAP || !n->have_netmap) return;
    if (!ts_ctl_ready(&n->ctl)) return;
    if (n->upd_last_ms && (uint32_t)(n->now - n->upd_last_ms) < CTL_UPDATE_GAP_MS) {
        node_want(n, n->upd_last_ms + CTL_UPDATE_GAP_MS);
        return;
    }
    fill_map_req(n, &req);
    req.stream = 0;
    req.omit_peers = 1;
    len = ts_map_body(&req, n->upd_body, sizeof(n->upd_body));
    if (len < 0) { n->upd_wanted = 0; return; }
    cb.on_header = NULL;
    cb.on_data = upd_on_data;
    cb.on_end = upd_on_end;
    cb.ctx = n;
    id = ts_ctl_request(&n->ctl, "/machine/map", (const uint8_t *)n->upd_body, (size_t)len, &cb);
    if (id < 0) return;
    n->upd_id = (uint32_t)id;
    n->upd_wanted = 0;
    n->upd_last_ms = n->now;
    n->announced_region = (uint16_t)req.preferred_derp;
    node_log(n, TS_NODE_LOG_DEBUG, "telling control about %d endpoint(s), relay %d",
             req.nendpoints, req.preferred_derp);
}

void node_ctl_endpoints_changed(ts_node *n) {
    n->upd_wanted = 1;
}

static uint32_t act_limit(int act) {
    switch (act) {
    case CTL_ACT_CONNECT:    return CTL_CONNECT_MS;
    case CTL_ACT_REGISTER:   return CTL_REGISTER_MS;
    case CTL_ACT_POLL_LOGIN: return TS_LOGIN_URL_TTL_MS;
    case CTL_ACT_LOGOUT:     return CTL_LOGOUT_MS;
    default:                 return 0;
    }
}

// Takes ts_client's next action, if none is under way.
static void next_action(ts_node *n) {
    ts_action a = ts_client_next(&n->client, n->now);

    switch (a.kind) {
    case TS_ACT_WAIT:
        node_want(n, n->now + (a.wait_ms ? a.wait_ms : 1000));
        return;
    case TS_ACT_STOP:
        return;
    case TS_ACT_SHOW_LOGIN:
        // Already announced when the URL arrived; ask again straight away.
        n->again = 1;
        return;
    case TS_ACT_CONNECT:
        n->ctl_act = CTL_ACT_CONNECT;
        ctl_drop(n);
        break;
    case TS_ACT_REGISTER:
        n->ctl_act = CTL_ACT_REGISTER;
        // Nobody has come to approve the new key. The old one may have been
        // extended in the admin console meanwhile, so ask about it again.
        if (n->use_next && (uint32_t)(n->now - n->use_next_at) >= TS_LOGIN_URL_TTL_MS)
            n->use_next = 0;
        break;
    case TS_ACT_POLL_LOGIN:
        // The server holds a Followup until someone approves, on a fresh
        // connection each time.
        n->ctl_act = CTL_ACT_POLL_LOGIN;
        ctl_drop(n);
        break;
    case TS_ACT_MAP:
        n->ctl_act = CTL_ACT_MAP;
        break;
    }
    n->ctl_act_at = n->now;
    n->ctl_sent = 0;
}

void node_ctl_tick(ts_node *n) {
    if (n->logout_wanted && n->ctl_act != CTL_ACT_LOGOUT) {
        if (!n->registered) { node_finish_logout(n); return; }
        ctl_drop(n);
        n->ctl_act = CTL_ACT_LOGOUT;
        n->ctl_act_at = n->now;
    }
    if (n->ctl_act == CTL_ACT_NONE) next_action(n);
    if (n->ctl_act == CTL_ACT_NONE) return;

    if (!n->ctl_up && ctl_open(n) != 0) {
        node_set_error(n, TS_NODE_ERR_CONTROL, "cannot open a stream to %s", n->control_host);
        fail_action(n, TS_ERR_TRANSPORT);
        return;
    }
    if (n->ctl_act != CTL_ACT_CONNECT && !n->ctl_sent) {
        start_request(n);
        if (n->ctl_act == CTL_ACT_NONE) return;
    }

    if (ctl_pump(n) < 0 && !n->req_done) {
        node_set_error(n, TS_NODE_ERR_CONTROL, "control connection failed (%d)", n->ctl.err);
        fail_action(n, TS_ERR_TRANSPORT);
        return;
    }

    switch (n->ctl_act) {
    case CTL_ACT_CONNECT:
        if (ts_ctl_ready(&n->ctl)) {
            n->ctl_act = CTL_ACT_NONE;
            report(n, TS_ACT_CONNECT, TS_OK);
            return;
        }
        break;
    case CTL_ACT_REGISTER:
    case CTL_ACT_POLL_LOGIN:
        if (n->req_done) { finish_register(n); return; }
        break;
    case CTL_ACT_LOGOUT:
        if (n->req_done) {
            node_log(n, TS_NODE_LOG_INFO, "logout %s (http %d)",
                     n->req_status == 200 ? "accepted" : "not confirmed", n->req_status);
            n->ctl_act = CTL_ACT_NONE;
            node_finish_logout(n);
            return;
        }
        break;
    case CTL_ACT_MAP:
        if (n->req_done) { finish_map(n); return; }
        if ((uint32_t)(n->now - n->map_rx_ms) > CTL_MAP_SILENCE_MS) {
            node_set_error(n, TS_NODE_ERR_CONTROL, "map session went silent");
            fail_action(n, TS_ERR_TRANSPORT);
            return;
        }
        node_want(n, n->map_rx_ms + CTL_MAP_SILENCE_MS + 1);
        {
            int64_t left = key_seconds_left(n);
            if (left == 0) {
                key_refused(n);
                ctl_drop(n);
                n->ctl_act = CTL_ACT_NONE;
                report(n, TS_ACT_MAP, TS_ERR_AUTH);
                return;
            }
            if (left > 0 && left < 3600) node_want(n, n->now + (uint32_t)left * 1000);
        }
        maybe_update_endpoints(n);
        return;
    }

    {
        uint32_t limit = act_limit(n->ctl_act);
        if (limit && (uint32_t)(n->now - n->ctl_act_at) > limit) {
            node_set_error(n, TS_NODE_ERR_CONTROL, "control did not answer in time");
            fail_action(n, TS_ERR_TRANSPORT);
            return;
        }
        if (limit) node_want(n, n->ctl_act_at + limit + 1);
    }
}
