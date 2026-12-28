#include <string.h>
#include <stdio.h>
#include "ts_control.h"
#include "tscrypto.h"
#include "json_stream.h"

// Optional hook so a caller can see exactly what went on the wire.
void (*ts_control_debug_body)(const char *body, size_t len);

static void copy_field(char *dst, size_t cap, const char *v, size_t len) {
    if (len >= cap) len = cap - 1;
    memcpy(dst, v, len);
    dst[len] = '\0';
}

// ------------------------------------------------------------- connection

int ts_control_connect(ts_control *tc, ts_io *raw, const char *host,
                       const uint8_t machine_priv[32],
                       const uint8_t control_pub[32],
                       const uint8_t eph_priv[32]) {
    memset(tc, 0, sizeof(*tc));
    tc->raw = raw;
    snprintf(tc->host, sizeof(tc->host), "%s", host);
    if (ts_ctl_init(&tc->ctl, raw, host, machine_priv, control_pub, eph_priv) != 0)
        return -1;

    while (!ts_ctl_ready(&tc->ctl)) {
        int rc = ts_ctl_pump(&tc->ctl, 4);
        if (rc >= 0) continue;
        switch (rc) {
        case TS_CTL_ERR_UPGRADE:   return -2;
        case TS_CTL_ERR_REFUSED:   return -3;
        case TS_CTL_ERR_HANDSHAKE: return -4;
        case TS_CTL_ERR_H2:        return -100 + tc->ctl.h2_err;
        default:                   return -1;
        }
    }
    return 0;
}

// One request, pumped until its stream ends.
typedef struct {
    int (*on_data)(void *ctx, const uint8_t *data, size_t len);
    void *ctx;
    int   done, status, err;
} wait_ctx;

static int wait_on_data(void *ctx, const uint8_t *data, size_t len) {
    wait_ctx *w = (wait_ctx *)ctx;
    return w->on_data ? w->on_data(w->ctx, data, len) : 0;
}

static void wait_on_end(void *ctx, int status, int err) {
    wait_ctx *w = (wait_ctx *)ctx;
    w->done = 1;
    w->status = status;
    w->err = err;
}

static int run_request(ts_control *tc, const char *path,
                       const uint8_t *body, size_t len,
                       int (*on_data)(void *, const uint8_t *, size_t), void *ctx,
                       int *out_status) {
    h2_stream_cbs cb;
    wait_ctx w;
    int id;

    memset(&w, 0, sizeof(w));
    w.on_data = on_data;
    w.ctx = ctx;
    cb.on_header = NULL;
    cb.on_data = wait_on_data;
    cb.on_end = wait_on_end;
    cb.ctx = &w;

    id = ts_ctl_request(&tc->ctl, path, body, len, &cb);
    if (id < 0) return id;
    while (!w.done) {
        // A failed connection ends the stream through on_end.
        if (ts_ctl_pump(&tc->ctl, 4) < 0 && !w.done) return H2_ERR_IO;
    }
    if (out_status) *out_status = w.status;
    return w.err;
}

// ---------------------------------------------------------------- register

static void hex32(char *out, const uint8_t *b) {
    static const char d[] = "0123456789abcdef";
    int i;
    for (i = 0; i < 32; i++) {
        out[2 * i]     = d[b[i] >> 4];
        out[2 * i + 1] = d[b[i] & 15];
    }
    out[64] = '\0';
}

// Escapes the few characters that can appear in a hostname or auth key.
static void json_escape(char *out, size_t cap, const char *in) {
    size_t o = 0;
    for (; *in && o + 2 < cap; in++) {
        unsigned char c = (unsigned char)*in;
        if (c == '"' || c == '\\') {
            out[o++] = '\\';
            out[o++] = (char)c;
        } else if (c < 0x20) {
            if (o + 6 >= cap) break;
            o += (size_t)snprintf(out + o, cap - o, "\\u%04x", c);
        } else {
            out[o++] = (char)c;
        }
    }
    out[o] = '\0';
}

// The control server answers errors with plain text, not JSON, so parsing
// must never abort the request - we keep the head of the body verbatim and
// let the status code decide how to read it.
static void reg_on_value(void *ctx, const char *path, const char *v, size_t len,
                         json_type type, int truncated) {
    ts_register_resp *r = ((ts_register_parser *)ctx)->r;
    (void)truncated;

    if (strcmp(path, "AuthURL") == 0 && type == JSON_STRING)
        copy_field(r->auth_url, sizeof(r->auth_url), v, len);
    else if (strcmp(path, "Error") == 0 && type == JSON_STRING)
        copy_field(r->error, sizeof(r->error), v, len);
    else if (strcmp(path, "Login.LoginName") == 0 && type == JSON_STRING)
        copy_field(r->login_name, sizeof(r->login_name), v, len);
    else if (strcmp(path, "User.DisplayName") == 0 && type == JSON_STRING)
        copy_field(r->user_display, sizeof(r->user_display), v, len);
    else if (strcmp(path, "MachineAuthorized") == 0)
        r->machine_authorized = (type == JSON_TRUE);
    else if (strcmp(path, "NodeKeyExpired") == 0)
        r->node_key_expired = (type == JSON_TRUE);
}

void ts_register_parser_init(ts_register_parser *p, ts_register_resp *resp) {
    json_stream_cbs cbs;
    memset(p, 0, sizeof(*p));
    memset(resp, 0, sizeof(*resp));
    p->r = resp;
    cbs.on_value = reg_on_value;
    cbs.on_enter = NULL;
    cbs.on_leave = NULL;
    cbs.ctx = p;
    json_stream_init(&p->js, &cbs);
}

void ts_register_parser_feed(ts_register_parser *p, const uint8_t *data, size_t len) {
    size_t room = sizeof(p->raw) - 1 - p->raw_len;

    if (room > 0) {
        size_t take = len < room ? len : room;
        memcpy(p->raw + p->raw_len, data, take);
        p->raw_len += take;
        p->raw[p->raw_len] = '\0';
    }
    if (!p->json_failed && json_stream_feed(&p->js, data, len) != 0)
        p->json_failed = 1;
}

int ts_register_parser_finish(ts_register_parser *p, int http_status) {
    ts_register_resp *r = p->r;
    r->http_status = http_status;
    // Surface whatever the server said, whether or not it was JSON.
    if (!r->error[0] && (http_status != 200 || p->json_failed) && p->raw_len)
        copy_field(r->error, sizeof(r->error), p->raw, p->raw_len);
    if (http_status != 200) return -10;
    if (p->json_failed || json_stream_finish(&p->js) != 0) return -11;
    return 0;
}

// ,"RequestTags":["tag:a","tag:b"] for Hostinfo, from "tag:a,tag:b"; empty
// for none. Returns -1 when `cap` is too small.
static int tags_field(char *out, size_t cap, const char *tags) {
    size_t o;
    out[0] = '\0';
    if (!tags || !tags[0]) return 0;
    o = (size_t)snprintf(out, cap, ",\"RequestTags\":[");
    while (*tags) {
        size_t len = strcspn(tags, ",");
        char one[TS_TAGS_MAX], esc[TS_TAGS_MAX];
        if (len >= sizeof(one)) return -1;
        memcpy(one, tags, len);
        one[len] = '\0';
        json_escape(esc, sizeof(esc), one);
        tags += len;
        if (*tags == ',') tags++;
        o += (size_t)snprintf(out + o, cap - o, "\"%s\"%s", esc, *tags ? "," : "]");
        if (o >= cap) return -1;
    }
    return 0;
}

int ts_register_body(const ts_register_req *req, char *body, size_t cap) {
    char tags[TS_TAGS_MAX * 2];
    char nodekey[65];
    char hostname[96];
    char auth[192];
    // Room for the JSON wrapper as well as the URL itself; sizing this to
    // the URL alone truncates a long AuthURL and the poll then never matches.
    char followup[TS_AUTH_URL_MAX + 32];
    char oldkey[96];
    int n;

    hex32(nodekey, req->node_pub);
    json_escape(hostname, sizeof(hostname), req->hostname ? req->hostname : "tsesp");

    auth[0] = '\0';
    if (req->auth_key && req->auth_key[0]) {
        char esc[128];
        json_escape(esc, sizeof(esc), req->auth_key);
        snprintf(auth, sizeof(auth), ",\"Auth\":{\"AuthKey\":\"%s\"}", esc);
    }
    followup[0] = '\0';
    if (req->followup && req->followup[0]) {
        char esc[TS_AUTH_URL_MAX];
        json_escape(esc, sizeof(esc), req->followup);
        snprintf(followup, sizeof(followup), ",\"Followup\":\"%s\"", esc);
    }

    if (tags_field(tags, sizeof(tags), req->tags) != 0) return -1;

    // How control knows this is the same device, and not a new one.
    oldkey[0] = '\0';
    if (req->old_node_pub) {
        char hex[65];
        hex32(hex, req->old_node_pub);
        snprintf(oldkey, sizeof(oldkey), ",\"OldNodeKey\":\"nodekey:%s\"", hex);
    }

    // Expiry zero-value means "server decides"; a time in the past is how a
    // client logs out. Hostinfo is the minimum the console needs to show a
    // sensible device entry.
    n = snprintf(body, cap,
                 "{\"Version\":%d"
                 ",\"NodeKey\":\"nodekey:%s\"%s"
                 ",\"Expiry\":\"%s\""
                 ",\"Hostinfo\":{\"OS\":\"esp32\",\"Hostname\":\"%s\""
                 ",\"IPNVersion\":\"0.1.0\",\"DeviceModel\":\"ESP32-WROOM-32U\"%s}"
                 "%s%s%s}",
                 TS2021_PROTOCOL_VERSION, nodekey, oldkey,
                 req->logout ? "1970-01-01T00:02:03Z" : "0001-01-01T00:00:00Z",
                 hostname, tags,
                 req->ephemeral ? ",\"Ephemeral\":true" : "",
                 auth, followup);
    if (n < 0 || (size_t)n >= cap) return -1;
    return n;
}

static int reg_on_data(void *ctx, const uint8_t *data, size_t len) {
    ts_register_parser_feed((ts_register_parser *)ctx, data, len);
    return 0;      // always keep reading
}

int ts_control_register(ts_control *tc, const ts_register_req *req,
                        ts_register_resp *resp) {
    char body[1024];
    ts_register_parser parser;
    int n, rc, status = 0, prc;

    ts_register_parser_init(&parser, resp);
    n = ts_register_body(req, body, sizeof(body));
    if (n < 0) return -1;

    rc = run_request(tc, "/machine/register", (const uint8_t *)body, (size_t)n,
                     reg_on_data, &parser, &status);
    prc = ts_register_parser_finish(&parser, status);
    if (rc != 0) return rc;
    return prc;
}

// -------------------------------------------------------------- netmap

typedef struct {
    ts_netmap_parser *parser;
    char   raw[192];
    size_t raw_len;
    int    failed;
    int    stopped;      // a netmap callback asked to stop
} map_ctx;

static int map_on_data(void *ctx, const uint8_t *data, size_t len) {
    map_ctx *m = (map_ctx *)ctx;
    size_t room = sizeof(m->raw) - 1 - m->raw_len;
    int rc;

    // Keep the head of the body only so a plain-text error is still readable.
    if (room > 0) {
        size_t take = len < room ? len : room;
        memcpy(m->raw + m->raw_len, data, take);
        m->raw_len += take;
        m->raw[m->raw_len] = '\0';
    }
    if (m->failed || m->stopped) return 0;

    rc = ts_netmap_feed(m->parser, data, len);
    if (rc < 0) { m->failed = 1; return 0; }
    if (rc > 0) { m->stopped = 1; return 1; }   // stop the request
    return 0;
}

int ts_map_body(const ts_map_req *req, char *body, size_t cap) {
    int stream = req->stream, omit_peers = req->omit_peers;
    char nodekey[65], discokey[65], hostname[96];
    char endpoints[TS_MAX_SELF_ENDPOINTS * 56 + 24];
    char netinfo[160];
    char routes[TS_MAX_ADVERTISED_ROUTES * 24 + 20];
    char tags[TS_TAGS_MAX * 2];
    int n, i;

    hex32(nodekey, req->node_pub);
    hex32(discokey, req->disco_pub);
    json_escape(hostname, sizeof(hostname), req->hostname ? req->hostname : "tsesp");

    routes[0] = '\0';
    if (req->nroutes > 0) {
        size_t o = (size_t)snprintf(routes, sizeof(routes), ",\"RoutableIPs\":[");
        int first = 1;
        for (i = 0; i < req->nroutes && i < TS_MAX_ADVERTISED_ROUTES; i++) {
            char esc[24];
            if (!req->routes[i] || !req->routes[i][0]) continue;
            json_escape(esc, sizeof(esc), req->routes[i]);
            o += (size_t)snprintf(routes + o, sizeof(routes) - o, "%s\"%s\"",
                                  first ? "" : ",", esc);
            first = 0;
            if (o >= sizeof(routes)) return -1;
        }
        snprintf(routes + o, sizeof(routes) - o, "]");
    }

    if (tags_field(tags, sizeof(tags), req->tags) != 0) return -1;

    netinfo[0] = '\0';
    if (req->preferred_derp > 0) {
        snprintf(netinfo, sizeof(netinfo),
                 ",\"NetInfo\":{\"PreferredDERP\":%d,\"WorkingUDP\":%s"
                 ",\"WorkingIPv6\":false,\"HairPinning\":false"
                 ",\"DERPLatency\":{\"%d-v4\":0.05}}",
                 req->preferred_derp, req->working_udp ? "true" : "false",
                 req->preferred_derp);
    }

    endpoints[0] = '\0';
    if (req->nendpoints > 0) {
        size_t o = 0;
        o += (size_t)snprintf(endpoints + o, sizeof(endpoints) - o, ",\"Endpoints\":[");
        for (i = 0; i < req->nendpoints && i < TS_MAX_SELF_ENDPOINTS; i++) {
            char esc[52];
            if (!req->endpoints[i] || !req->endpoints[i][0]) continue;
            json_escape(esc, sizeof(esc), req->endpoints[i]);
            o += (size_t)snprintf(endpoints + o, sizeof(endpoints) - o,
                                  "%s\"%s\"", i ? "," : "", esc);
        }
        snprintf(endpoints + o, sizeof(endpoints) - o, "]");
    }

    // Compress is deliberately absent: zstd would mean carrying a decompressor
    // and, worse, buffering whole messages before they could be parsed.
    n = snprintf(body, cap,
                 "{\"Version\":%d"
                 ",\"NodeKey\":\"nodekey:%s\""
                 ",\"DiscoKey\":\"discokey:%s\""
                 ",\"Hostinfo\":{\"OS\":\"esp32\",\"Hostname\":\"%s\""
                 ",\"IPNVersion\":\"0.1.0\""
                 ",\"DeviceModel\":\"ESP32-WROOM-32U\"%s%s%s}"
                 "%s%s%s}",
                 req->capver > 0 ? req->capver : TS2021_PROTOCOL_VERSION,
                 nodekey, discokey, hostname, routes, tags, netinfo,
                 stream ? ",\"Stream\":true" : "",
                 omit_peers ? ",\"OmitPeers\":true" : "",
                 endpoints);
    if (n < 0 || (size_t)n >= cap) return -1;
    if (ts_control_debug_body) ts_control_debug_body(body, (size_t)n);
    return n;
}

int ts_control_map(ts_control *tc, const ts_map_req *req,
                   ts_netmap_parser *parser, int *out_status) {
    char body[1024];
    map_ctx mctx;
    int n, rc, status = 0;

    n = ts_map_body(req, body, sizeof(body));
    if (n < 0) return -1;

    memset(&mctx, 0, sizeof(mctx));
    mctx.parser = parser;

    rc = run_request(tc, "/machine/map", (const uint8_t *)body, (size_t)n,
                     map_on_data, &mctx, &status);
    if (out_status) *out_status = status;
    // Stopping on purpose is a normal end to a streaming fetch, not a failure.
    if (mctx.stopped && rc == H2_ERR_ABORTED) rc = 0;
    if (rc != 0) return rc;
    if (status != 200) return -10;
    if (mctx.failed) return -11;
    return 0;
}

int ts_control_update_endpoints(ts_control *tc, const ts_map_req *req,
                                int *out_status) {
    char body[1024];
    map_ctx mctx;
    int n, rc, status = 0;
    ts_netmap_parser throwaway;

    ts_map_req upd = *req;

    // OmitPeers with Stream off: the documented way to tell control where we
    // are without asking it to describe the tailnet back to us.
    upd.stream = 0;
    upd.omit_peers = 1;
    n = ts_map_body(&upd, body, sizeof(body));
    if (n < 0) return -1;

    ts_netmap_parser_init(&throwaway, NULL, NULL);
    memset(&mctx, 0, sizeof(mctx));
    mctx.parser = &throwaway;

    rc = run_request(tc, "/machine/map", (const uint8_t *)body, (size_t)n,
                     map_on_data, &mctx, &status);
    if (out_status) *out_status = status;
    if (rc != 0) return rc;
    return status == 200 ? 0 : -10;
}
