// The node engine end to end, in memory: several engines, a fake control
// server (the ts2021 Noise responder and an HTTP/2 server that answers
// register and map), a fake DERP relay, a STUN responder, and a UDP network
// that can refuse direct paths. Time is simulated, so a minute of tailnet
// life takes milliseconds and every run is the same.
//
// It checks what the integrator would see: states and events, addresses,
// name lookups, packets through the tunnel direct and relayed, sessions
// reclaimed and rebuilt, a restart from the state blob, login fallback,
// logout, and that no secret reaches the log.
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <stdlib.h>
#include "ts_node.h"
#include "ts2021.h"
#include "tscrypto.h"
#include "hpack.h"
#include "nacl_box.h"
#include "disco.h"

static int fails = 0;

static void ok(int cond, const char *what) {
    printf("  %s %s\n", cond ? "ok  " : "FAIL", what);
    if (!cond) fails++;
}

static uint32_t rng = 1;
static uint32_t rnd(void) {
    rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
    return rng;
}

#define AUTH_KEY "tskey-auth-kTEST-0123456789abcdef"
#define LOGIN_PREFIX "https://login.test/a/"

// ------------------------------------------------------------------ pipes

#define PIPE_CAP (96 * 1024)
typedef struct { uint8_t buf[PIPE_CAP]; size_t len, pos; } pipe_buf;

static void pipe_put(pipe_buf *p, const uint8_t *d, size_t n) {
    if (p->pos) {
        memmove(p->buf, p->buf + p->pos, p->len - p->pos);
        p->len -= p->pos;
        p->pos = 0;
    }
    if (p->len + n > PIPE_CAP) { printf("pipe overflow\n"); exit(2); }
    memcpy(p->buf + p->len, d, n);
    p->len += n;
}
static size_t pipe_avail(const pipe_buf *p) { return p->len - p->pos; }

// ----------------------------------------------------------------- world

#define MAX_HOSTS 4
#define MAX_STREAMS 48

typedef struct {
    int      used;
    int      registered, logged_out;
    uint8_t  node_key[32];
    uint8_t  disco[32];
    int      has_disco;
    char     eps[4][32];
    int      neps;
    int      derp;
    char     host[32];
    int      id;
    int      jailed;
    char     routes[1024];    // more AllowedIPs: ",\"10.9.0.0/16\""
    int      offline;
    int      expired;         // its key has been expired by hand
    int64_t  exp_at;          // or expires at this time; 0 = far away
    uint8_t  next_key[32];    // asked to replace node_key, not authorised yet
    int      has_next;
} cnode;

typedef struct {
    uint32_t id;
    char     path[32];
    uint8_t  body[2048];
    size_t   body_len;
    int      req_done, done;
    int      map_node;        // streaming map for this cnode, or -1
} h2s;

typedef struct {
    int      used;
    int      host;
    int      relay;           // 0 control, 1 DERP
    int      client_closed, server_closed;
    pipe_buf to_client, to_server;
    // control
    int      stage;
    ts2021_conn conn;
    uint8_t  in[65536];
    size_t   in_len;
    int      preface;
    hpack_decoder hp;
    h2s      st[4];
    uint32_t hdr_stream;
    uint8_t  out[65536];
    size_t   out_len;
    // relay
    uint8_t  client_pub[32];
    int      client_known;
    int      half_open;       // the path died without a word: both ways lost
    uint32_t kept_at;         // its last keepalive
} stream_t;

typedef struct {
    ts_node *n;
    void    *mem;
    int      idx;
    uint8_t  lan[4], pub[4];
    int      link;
    uint32_t next;
    int      wake;
    uint8_t  blob[256];
    int      blob_len;
    int      saves;
    uint8_t  tun[1500];
    size_t   tun_len;
    int      tun_count;
    int      ev[8];
    int      state;
    int      leaked;
    int      url_shown;       // what a panel would show: gone on another state
    int      has_addr;
    uint8_t  addr[4];
    const char *name;
    const char *serves;        // a subnet it offers
    ts_node_config cfg;
} host_t;

typedef struct {
    int      from;              // host index
    uint8_t  src[4], dst[4];
    uint16_t sport, dport;
    uint8_t  data[1600];
    size_t   len;
} dgram;

static struct {
    uint32_t now;
    cnode    nodes[8];
    stream_t streams[MAX_STREAMS];
    host_t   hosts[MAX_HOSTS];
    int      nhosts;
    int      firewall;          // host 0 hears only from those it has sent to
    int      opened[MAX_HOSTS];
    dgram    q[256];
    int      qn;
    int      block_direct;
    int      stun_answers;
    int      register_calls, map_calls, update_calls, logout_calls;
    const char *tags;            // what hosts booted from now on ask for
    char     reg_body[1200], map_body[1200];  // the last requests
    int      approve;           // interactive logins succeed on the next poll
    int      map_broken;        // answer every map request with a 500
    int      map_refusals;
    int      unapproved;        // device approval: keys work, an admin must still say yes
    int      keyed_calls;       // registrations that brought the auth key
    int      expired_403;       // refuse an expired key's map, or say Expired in it
    int      renews_old;        // says yes to an expired key, and changes nothing
    int      url_for_old;       // offers a login for the expired key itself
    int      auth_used;         // AUTH_KEY was good for one device only
    int64_t  clock_off;         // error of the devices' clocks
    int      derp_moved;        // region 7's server has another name now
    uint8_t  ctl_priv[32], ctl_pub[32];
    uint8_t  derp_priv[32], derp_pub[32];
} W;

static const uint8_t kDerpIP[4] = {198, 51, 100, 1};

// ------------------------------------------------------- noise responder

static const char kProtocolName[] = "Noise_IK_25519_ChaChaPoly_BLAKE2s";
static const uint8_t kZeroNonce[12] = {0};

static void mix_hash(uint8_t h[32], const uint8_t *d, size_t n) {
    blake2s_ctx ctx;
    blake2s_init(&ctx, 32);
    blake2s_update(&ctx, h, 32);
    blake2s_update(&ctx, d, n);
    blake2s_final(&ctx, h);
}
static void mix_dh(uint8_t ck[32], uint8_t key[32], const uint8_t *priv, const uint8_t *pub) {
    uint8_t dh[32], okm[64];
    x25519(dh, priv, pub);
    hkdf_blake2s(okm, 64, dh, 32, ck, 32);
    memcpy(ck, okm, 32);
    memcpy(key, okm + 32, 32);
}
static int b64val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}
static size_t b64decode(uint8_t *out, const char *in, size_t inlen) {
    size_t o = 0, i;
    uint32_t acc = 0;
    int bits = 0;
    for (i = 0; i < inlen; i++) {
        int v = b64val(in[i]);
        if (v < 0) break;
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) { bits -= 8; out[o++] = (uint8_t)(acc >> bits); }
    }
    return o;
}

static void wake(int host) { if (host >= 0 && host < W.nhosts) W.hosts[host].wake = 1; }

// --------------------------------------------------------- control server

static void ctl_frame(stream_t *s, uint8_t type, uint8_t flags, uint32_t sid,
                      const uint8_t *p, size_t n) {
    uint8_t *o = s->out + s->out_len;
    if (s->out_len + 9 + n > sizeof(s->out)) { printf("ctl out overflow\n"); exit(2); }
    o[0] = (uint8_t)(n >> 16); o[1] = (uint8_t)(n >> 8); o[2] = (uint8_t)n;
    o[3] = type; o[4] = flags;
    o[5] = (uint8_t)(sid >> 24); o[6] = (uint8_t)(sid >> 16);
    o[7] = (uint8_t)(sid >> 8); o[8] = (uint8_t)sid;
    if (n) memcpy(o + 9, p, n);
    s->out_len += 9 + n;
}

static void ctl_flush(stream_t *s) {
    size_t pos = 0;
    while (pos < s->out_len) {
        uint8_t rec[TS2021_MAX_FRAME];
        size_t n = s->out_len - pos, rl;
        if (n > TS2021_MAX_PLAINTEXT) n = TS2021_MAX_PLAINTEXT;
        ts2021_seal(&s->conn, s->out + pos, n, rec, sizeof(rec), &rl);
        pipe_put(&s->to_client, rec, rl);
        pos += n;
    }
    if (s->out_len) wake(s->host);
    s->out_len = 0;
}

static void ctl_headers(stream_t *s, uint32_t sid, int status, int end) {
    uint8_t block[64];
    char st[8];
    hpack_encoder enc;
    size_t bl;
    snprintf(st, sizeof(st), "%d", status);
    hpack_encoder_init(&enc, block, sizeof(block));
    hpack_encode_header(&enc, ":status", st);
    hpack_encoder_finish(&enc, &bl);
    ctl_frame(s, 0x1, (uint8_t)(0x4 | (end ? 1 : 0)), sid, block, bl);
}

static void ctl_data(stream_t *s, uint32_t sid, const void *d, size_t n, int end) {
    const uint8_t *p = (const uint8_t *)d;
    do {
        size_t take = n > 16000 ? 16000 : n;
        ctl_frame(s, 0x0, (uint8_t)(end && take == n ? 1 : 0), sid, p, take);
        p += take;
        n -= take;
    } while (n);
}

// One netmap message: the 4-byte little-endian length, then JSON.
static void ctl_message(stream_t *s, uint32_t sid, const char *json) {
    uint8_t hdr[4];
    size_t n = strlen(json);
    hdr[0] = (uint8_t)n; hdr[1] = (uint8_t)(n >> 8);
    hdr[2] = (uint8_t)(n >> 16); hdr[3] = (uint8_t)(n >> 24);
    ctl_data(s, sid, hdr, 4, 0);
    ctl_data(s, sid, json, n, 0);
}

static void hex32(char *out, const uint8_t *b) {
    static const char d[] = "0123456789abcdef";
    int i;
    for (i = 0; i < 32; i++) { out[2 * i] = d[b[i] >> 4]; out[2 * i + 1] = d[b[i] & 15]; }
    out[64] = 0;
}

static int body_str(const h2s *r, const char *key, char *out, size_t cap) {
    char pat[48];
    const char *p, *e;
    snprintf(pat, sizeof(pat), "\"%s\":\"", key);
    p = strstr((const char *)r->body, pat);
    if (!p) return 0;
    p += strlen(pat);
    e = strchr(p, '"');
    if (!e || (size_t)(e - p) >= cap) return 0;
    memcpy(out, p, (size_t)(e - p));
    out[e - p] = 0;
    return 1;
}

static int find_cnode(const uint8_t key[32]) {
    int i;
    for (i = 0; i < 8; i++)
        if (W.nodes[i].used && memcmp(W.nodes[i].node_key, key, 32) == 0) return i;
    return -1;
}

static int64_t control_time(void) { return 1798000000 + W.now / 1000; }

static int key_expired(const cnode *c) {
    return c->expired || (c->exp_at && control_time() >= c->exp_at);
}

// Makes `key` the node's: the same node, whichever key it had before.
static void push_change(int who);
static void authorise(int ci, const uint8_t key[32]) {
    cnode *c = &W.nodes[ci];
    int changed = memcmp(c->node_key, key, 32) != 0;
    memcpy(c->node_key, key, 32);
    c->has_next = 0;
    c->expired = 0;
    c->exp_at = 0;
    c->registered = 1;
    if (changed) push_change(ci);
}

static int key_from_body(const h2s *r, const char *field, const char *prefix, uint8_t key[32]) {
    char v[100];
    if (!body_str(r, field, v, sizeof(v))) return -1;
    if (strncmp(v, prefix, strlen(prefix)) != 0) return -1;
    return ts2021_parse_hex32(key, v + strlen(prefix));
}

static const char *derp_host(void) { return W.derp_moved ? "derp7b.test" : "derp7.test"; }

static size_t peer_json(char *o, size_t cap, const cnode *c) {
    char nk[65], dk[65], eps[200];
    size_t e = 0;
    int i;
    hex32(nk, c->node_key);
    hex32(dk, c->disco);
    eps[0] = 0;
    for (i = 0; i < c->neps; i++)
        e += (size_t)snprintf(eps + e, sizeof(eps) - e, "%s\"%s\"", i ? "," : "", c->eps[i]);
    return (size_t)snprintf(o, cap,
        "{\"ID\":%d,\"Name\":\"%s.tail-test.ts.net.\",\"Key\":\"nodekey:%s\","
        "%s%s%s\"Addresses\":[\"100.64.0.%d/32\"],\"AllowedIPs\":[\"100.64.0.%d/32\"%s],"
        "\"Endpoints\":[%s],\"HomeDERP\":%d,%s\"Hostinfo\":{\"OS\":\"esp32\"},\"Online\":%s}",
        c->id, c->host, nk,
        c->has_disco ? "\"DiscoKey\":\"discokey:" : "", c->has_disco ? dk : "",
        c->has_disco ? "\"," : "",
        c->id, c->id, c->routes, eps, c->derp, c->jailed ? "\"IsJailed\":true," : "",
        c->offline ? "false" : "true");
}

static const char kAllowAll[] =
    "{\"SrcIPs\":[\"*\"],\"DstPorts\":[{\"IP\":\"*\",\"Ports\":{\"First\":0,\"Last\":65535}}]}";

static void full_map(char *o, size_t cap, int self) {
    size_t at;
    int i, first = 1, expired;
    const cnode *me = &W.nodes[self];
    char exp[32], now[32];
    time_t t = (time_t)(me->exp_at ? me->exp_at : 1811808000);
    expired = key_expired(me);
    if (me->expired) t = (time_t)control_time() - 60;
    strftime(exp, sizeof(exp), "%Y-%m-%dT%H:%M:%SZ", gmtime(&t));
    t = (time_t)control_time();
    strftime(now, sizeof(now), "%Y-%m-%dT%H:%M:%SZ", gmtime(&t));
    at = (size_t)snprintf(o, cap,
        "{\"Node\":{\"ID\":%d,\"Name\":\"%s.tail-test.ts.net.\","
        "\"Addresses\":[\"100.64.0.%d/32\"],\"AllowedIPs\":[\"100.64.0.%d/32\",\"192.168.77.0/24\"],"
        "\"KeyExpiry\":\"%s\"},\"ControlTime\":\"%s\","
        "\"DERPMap\":{\"Regions\":{\"7\":{\"RegionID\":7,\"RegionCode\":\"tst\",\"Nodes\":["
        "{\"Name\":\"7a\",\"RegionID\":7,\"HostName\":\"%s\",\"IPv4\":\"198.51.100.1\"}]},"
        "\"9\":{\"RegionID\":9,\"RegionCode\":\"far\",\"Avoid\":true,\"Nodes\":["
        "{\"Name\":\"9a\",\"RegionID\":9,\"HostName\":\"derp9.test\"}]}}},"
        "\"Domain\":\"tail-test.ts.net\",\"PacketFilter\":[%s],\"Peers\":[",
        me->id, me->host, me->id, me->id, exp, now, derp_host(), kAllowAll);
    for (i = 0; i < 8; i++) {
        const cnode *c = &W.nodes[i];
        if (expired || !c->used || i == self || !c->registered || !c->has_disco) continue;
        if (!first) o[at++] = ',';
        first = 0;
        at += peer_json(o + at, cap - at, c);
    }
    snprintf(o + at, cap - at, "]}");
}

// Sends one message to every streaming map but `except`'s.
static void push(int except, const char *msg) {
    int i, j;
    for (i = 0; i < MAX_STREAMS; i++) {
        stream_t *s = &W.streams[i];
        if (!s->used || s->relay || s->client_closed || s->server_closed) continue;
        for (j = 0; j < 4; j++)
            if (s->st[j].id && s->st[j].map_node >= 0 && s->st[j].map_node != except &&
                !s->st[j].done) {
                ctl_message(s, s->st[j].id, msg);
                ctl_flush(s);
            }
    }
}

// Tells every other node's streaming map about this one.
static void push_change(int who) {
    char msg[2048];
    size_t at = (size_t)snprintf(msg, sizeof(msg), "{\"PeersChanged\":[");
    at += peer_json(msg + at, sizeof(msg) - at, &W.nodes[who]);
    snprintf(msg + at, sizeof(msg) - at, "]}");
    push(who, msg);
}

static void ctl_request(stream_t *s, h2s *r) {
    uint8_t key[32];
    int ci = -1;

    if (strcmp(r->path, "/machine/register") == 0) {
        char auth[128], follow[128], expiry[40];
        W.register_calls++;
        snprintf(W.reg_body, sizeof(W.reg_body), "%s", (const char *)r->body);
        if (key_from_body(r, "NodeKey", "nodekey:", key) != 0) {
            ctl_headers(s, r->id, 400, 1);
            r->done = 1;
            return;
        }
        ci = find_cnode(key);
        if (ci < 0) {
            uint8_t old[32];
            int i;
            for (i = 0; i < 8; i++)
                if (W.nodes[i].has_next && memcmp(W.nodes[i].next_key, key, 32) == 0) ci = i;
            if (ci < 0 && key_from_body(r, "OldNodeKey", "nodekey:", old) == 0 &&
                (ci = find_cnode(old)) >= 0) {
                memcpy(W.nodes[ci].next_key, key, 32);
                W.nodes[ci].has_next = 1;
            }
        }
        if (ci < 0) {
            for (ci = 0; ci < 8 && W.nodes[ci].used; ci++) {}
            memset(&W.nodes[ci], 0, sizeof(W.nodes[ci]));
            W.nodes[ci].used = 1;
            W.nodes[ci].id = ci + 1;
            memcpy(W.nodes[ci].node_key, key, 32);
        }
        body_str(r, "Hostname", W.nodes[ci].host, sizeof(W.nodes[ci].host));
        if (body_str(r, "Expiry", expiry, sizeof(expiry)) && strncmp(expiry, "1970", 4) == 0) {
            W.logout_calls++;
            W.nodes[ci].registered = 0;
            W.nodes[ci].logged_out = 1;
            ctl_headers(s, r->id, 200, 0);
            ctl_data(s, r->id, "{}", 2, 1);
        } else if (key_expired(&W.nodes[ci]) && memcmp(key, W.nodes[ci].node_key, 32) == 0) {
            // Yes to the machine, no to the key: not a success.
            char js[80];
            int n = snprintf(js, sizeof(js), "{\"MachineAuthorized\":true,\"NodeKeyExpired\":%s}",
                             W.renews_old ? "false" : "true");
            if (W.url_for_old) n = snprintf(js, sizeof(js), "{\"AuthURL\":\"" LOGIN_PREFIX "old\"}");
            ctl_headers(s, r->id, 200, 0);
            ctl_data(s, r->id, js, (size_t)n, 1);
        } else if (body_str(r, "AuthKey", auth, sizeof(auth))) {
            W.keyed_calls++;
            if (strcmp(auth, AUTH_KEY) == 0 && W.unapproved) {
                memcpy(W.nodes[ci].node_key, key, 32);
                ctl_headers(s, r->id, 200, 0);
                ctl_data(s, r->id, "{\"MachineAuthorized\":false}", 27, 1);
            } else if (strcmp(auth, AUTH_KEY) == 0 && !W.auth_used) {
                static const char js[] = "{\"MachineAuthorized\":true,\"Login\":{\"LoginName\":\"t@test\"}}";
                authorise(ci, key);
                ctl_headers(s, r->id, 200, 0);
                ctl_data(s, r->id, js, sizeof(js) - 1, 1);
            } else {
                ctl_headers(s, r->id, 401, 0);
                ctl_data(s, r->id, "invalid key", 11, 1);
            }
        } else if (W.unapproved) {
            ctl_headers(s, r->id, 200, 0);
            ctl_data(s, r->id, "{\"MachineAuthorized\":false}", 27, 1);
        } else if ((W.nodes[ci].registered && memcmp(key, W.nodes[ci].node_key, 32) == 0) ||
                   (body_str(r, "Followup", follow, sizeof(follow)) && W.approve)) {
            static const char js[] = "{\"MachineAuthorized\":true}";
            authorise(ci, key);
            ctl_headers(s, r->id, 200, 0);
            ctl_data(s, r->id, js, sizeof(js) - 1, 1);
        } else {
            char js[128];
            int n = snprintf(js, sizeof(js), "{\"AuthURL\":\"" LOGIN_PREFIX "%d\"}", ci + 1);
            ctl_headers(s, r->id, 200, 0);
            ctl_data(s, r->id, js, (size_t)n, 1);
        }
        r->done = 1;
        return;
    }

    if (strcmp(r->path, "/machine/map") == 0) {
        cnode *c;
        const char *p;
        int stream = strstr((const char *)r->body, "\"Stream\":true") != NULL;
        int changed = 0;
        snprintf(W.map_body, sizeof(W.map_body), "%s", (const char *)r->body);

        if (key_from_body(r, "NodeKey", "nodekey:", key) != 0 || (ci = find_cnode(key)) < 0 ||
            !W.nodes[ci].registered || W.map_broken || (W.expired_403 && key_expired(&W.nodes[ci]))) {
            // Control says why, in plain text.
            int gone = ci < 0 || !W.nodes[ci].registered;
            const char *why = W.map_broken ? "try again" : gone ? "node not found" : "node key expired";
            W.map_refusals++;
            ctl_headers(s, r->id, W.map_broken ? 500 : gone ? 404 : 403, 0);
            ctl_data(s, r->id, why, strlen(why), 1);
            r->done = 1;
            return;
        }
        c = &W.nodes[ci];
        {
            uint8_t dk[32];
            if (key_from_body(r, "DiscoKey", "discokey:", dk) == 0 &&
                (!c->has_disco || memcmp(dk, c->disco, 32) != 0)) {
                memcpy(c->disco, dk, 32);
                c->has_disco = 1;
                changed = 1;
            }
        }
        p = strstr((const char *)r->body, "\"PreferredDERP\":");
        if (p && atoi(p + 16) != c->derp) { c->derp = atoi(p + 16); changed = 1; }
        p = strstr((const char *)r->body, "\"Endpoints\":[");
        if (p) {
            int k = 0;
            p += 13;
            while (*p == '"' && k < 4) {
                const char *e = strchr(p + 1, '"');
                size_t len = (size_t)(e - p - 1);
                if (len >= sizeof(c->eps[0])) break;
                if (k >= c->neps || strncmp(c->eps[k], p + 1, len) != 0 || c->eps[k][len])
                    changed = 1;
                memcpy(c->eps[k], p + 1, len);
                c->eps[k][len] = 0;
                k++;
                p = e + 1;
                if (*p == ',') p++;
            }
            if (k != c->neps) changed = 1;
            c->neps = k;
        }
        if (stream) {
            static char js[8192];
            W.map_calls++;
            full_map(js, sizeof(js), ci);
            ctl_headers(s, r->id, 200, 0);
            ctl_message(s, r->id, js);
            r->map_node = ci;
        } else {
            W.update_calls++;
            ctl_headers(s, r->id, 200, 0);
            ctl_message(s, r->id, "{}");
            ctl_data(s, r->id, "", 0, 1);
            r->done = 1;
        }
        ctl_flush(s);
        if (changed) push_change(ci);
        return;
    }
    ctl_headers(s, r->id, 404, 1);
    r->done = 1;
}

static void on_req_header(void *ctx, const char *n, size_t nl, const char *v, size_t vl) {
    stream_t *s = (stream_t *)ctx;
    int i;
    for (i = 0; i < 4; i++)
        if (s->st[i].id == s->hdr_stream && nl == 5 && memcmp(n, ":path", 5) == 0 &&
            vl < sizeof(s->st[i].path)) {
            memcpy(s->st[i].path, v, vl);
            s->st[i].path[vl] = 0;
        }
}

static void ctl_parse(stream_t *s) {
    size_t pos = 0;
    if (!s->preface) {
        if (s->in_len < 24) return;
        pos = 24;
        s->preface = 1;
    }
    while (s->in_len - pos >= 9) {
        uint8_t *f = s->in + pos;
        uint32_t len = ((uint32_t)f[0] << 16) | ((uint32_t)f[1] << 8) | f[2];
        uint8_t type = f[3], flags = f[4];
        uint32_t sid = (((uint32_t)f[5] << 24) | ((uint32_t)f[6] << 16) |
                        ((uint32_t)f[7] << 8) | f[8]) & 0x7fffffff;
        int i;
        if (s->in_len - pos < 9 + len) break;
        switch (type) {
        case 0x4:
            if (!(flags & 1)) ctl_frame(s, 0x4, 1, 0, NULL, 0);
            break;
        case 0x6:
            if (!(flags & 1)) ctl_frame(s, 0x6, 1, 0, f + 9, 8);
            break;
        case 0x1:
            for (i = 0; i < 4; i++)
                if (!s->st[i].id || s->st[i].done) break;
            if (i == 4) { printf("too many streams\n"); exit(2); }
            memset(&s->st[i], 0, sizeof(s->st[i]));
            s->st[i].id = sid;
            s->st[i].map_node = -1;
            s->hdr_stream = sid;
            hpack_decode(&s->hp, f + 9, len, on_req_header, s);
            if (flags & 1) s->st[i].req_done = 1;
            break;
        case 0x0:
            for (i = 0; i < 4; i++)
                if (s->st[i].id == sid && !s->st[i].done) {
                    memcpy(s->st[i].body + s->st[i].body_len, f + 9, len);
                    s->st[i].body_len += len;
                    s->st[i].body[s->st[i].body_len] = 0;
                    if (flags & 1) s->st[i].req_done = 1;
                }
            break;
        case 0x3:
            for (i = 0; i < 4; i++) if (s->st[i].id == sid) s->st[i].done = 1;
            break;
        default:
            break;
        }
        pos += 9 + len;
    }
    memmove(s->in, s->in + pos, s->in_len - pos);
    s->in_len -= pos;
}

static void ctl_step(stream_t *s) {
    pipe_buf *in = &s->to_server;
    int i;

    if (s->stage == 0) {
        char *head = (char *)in->buf + in->pos;
        size_t n = pipe_avail(in), k, end = 0;
        uint8_t init[TS2021_INIT_LEN], h[32], ck[32], key[32], mpub[32];
        uint8_t e_priv[32], e_pub[32], resp[TS2021_RESP_LEN], okm[64];
        char prologue[64];
        const char *hs;
        int pl;
        static const char up[] = "HTTP/1.1 101 Switching Protocols\r\n"
                                 "Upgrade: tailscale-control-protocol\r\n"
                                 "Connection: upgrade\r\n\r\n";

        for (k = 0; k + 4 <= n; k++)
            if (memcmp(head + k, "\r\n\r\n", 4) == 0) { end = k + 4; break; }
        if (!end) return;
        hs = strstr(head, "X-Tailscale-Handshake: ");
        in->pos += end;
        b64decode(init, hs + 23, 136);
        blake2s(h, 32, kProtocolName, sizeof(kProtocolName) - 1);
        memcpy(ck, h, 32);
        pl = snprintf(prologue, sizeof(prologue), "Tailscale Control Protocol v%u",
                      (unsigned)((init[0] << 8) | init[1]));
        mix_hash(h, (const uint8_t *)prologue, (size_t)pl);
        mix_hash(h, W.ctl_pub, 32);
        mix_hash(h, init + 5, 32);
        mix_dh(ck, key, W.ctl_priv, init + 5);
        if (chacha20poly1305_open(mpub, key, kZeroNonce, init + 37, 48, h, 32) != 0) {
            printf("control: machine key did not open\n");
            exit(2);
        }
        mix_hash(h, init + 37, 48);
        mix_dh(ck, key, W.ctl_priv, mpub);
        chacha20poly1305_open(NULL, key, kZeroNonce, init + 85, 16, h, 32);
        mix_hash(h, init + 85, 16);
        pipe_put(&s->to_client, (const uint8_t *)up, sizeof(up) - 1);

        for (pl = 0; pl < 32; pl++) e_priv[pl] = (uint8_t)rnd();
        x25519_clamp(e_priv);
        x25519_base(e_pub, e_priv);
        resp[0] = TS2021_MSG_RESPONSE;
        resp[1] = 0;
        resp[2] = 48;
        memcpy(resp + 3, e_pub, 32);
        mix_hash(h, e_pub, 32);
        mix_dh(ck, key, e_priv, init + 5);
        mix_dh(ck, key, e_priv, mpub);
        chacha20poly1305_seal(resp + 35, key, kZeroNonce, NULL, 0, h, 32);
        pipe_put(&s->to_client, resp, sizeof(resp));
        hkdf_blake2s(okm, 64, NULL, 0, ck, 32);
        memset(&s->conn, 0, sizeof(s->conn));
        memcpy(s->conn.tx_key, okm + 32, 32);
        memcpy(s->conn.rx_key, okm, 32);
        s->stage = 1;
        ctl_frame(s, 0x4, 0, 0, NULL, 0);
        ctl_flush(s);
    }

    for (;;) {
        size_t n = pipe_avail(in), len, pl;
        const uint8_t *r = in->buf + in->pos;
        if (n < 3) break;
        len = ((size_t)r[1] << 8) | r[2];
        if (n < 3 + len) break;
        if (r[0] != TS2021_MSG_RECORD ||
            ts2021_open(&s->conn, r + 3, len, s->in + s->in_len,
                        sizeof(s->in) - s->in_len, &pl) != 0) {
            printf("control: bad record\n");
            exit(2);
        }
        s->in_len += pl;
        in->pos += 3 + len;
    }
    ctl_parse(s);
    for (i = 0; i < 4; i++)
        if (s->st[i].id && s->st[i].req_done && !s->st[i].done && s->st[i].map_node < 0)
            ctl_request(s, &s->st[i]);
    ctl_flush(s);
}

// ------------------------------------------------------------ DERP relay

static const uint8_t kDerpMagic[8] = { 0x44, 0x45, 0x52, 0x50, 0xf0, 0x9f, 0x94, 0x91 };

static void derp_frame(stream_t *s, uint8_t type, const uint8_t *a, size_t alen,
                       const uint8_t *b, size_t blen) {
    uint8_t h[5];
    uint32_t n = (uint32_t)(alen + blen);
    h[0] = type;
    h[1] = (uint8_t)(n >> 24); h[2] = (uint8_t)(n >> 16);
    h[3] = (uint8_t)(n >> 8);  h[4] = (uint8_t)n;
    pipe_put(&s->to_client, h, 5);
    if (alen) pipe_put(&s->to_client, a, alen);
    if (blen) pipe_put(&s->to_client, b, blen);
    wake(s->host);
}

static int relayed;

static void derp_step(stream_t *s) {
    pipe_buf *in = &s->to_server;

    if (s->stage == 0) {
        size_t n = pipe_avail(in), i;
        for (i = 0; i + 4 <= n; i++) {
            if (memcmp(in->buf + in->pos + i, "\r\n\r\n", 4) == 0) {
                static const char r[] = "HTTP/1.1 101 Switching Protocols\r\n\r\n";
                uint8_t g[40];
                in->pos += i + 4;
                pipe_put(&s->to_client, (const uint8_t *)r, sizeof(r) - 1);
                memcpy(g, kDerpMagic, 8);
                memcpy(g + 8, W.derp_pub, 32);
                derp_frame(s, 0x01, g, sizeof(g), NULL, 0);
                s->stage = 1;
                break;
            }
        }
        if (s->stage != 1) return;
    }

    for (;;) {
        size_t n = pipe_avail(in);
        const uint8_t *f = in->buf + in->pos;
        uint32_t flen;
        if (n < 5) break;
        flen = ((uint32_t)f[1] << 24) | ((uint32_t)f[2] << 16) | ((uint32_t)f[3] << 8) | f[4];
        if (n < 5 + flen) break;
        if (f[0] == 0x02) {
            uint8_t shared[32], nonce[24], sealed[18];
            memcpy(s->client_pub, f + 5, 32);
            s->client_known = 1;
            nacl_box_beforenm(shared, s->client_pub, W.derp_priv);
            memset(nonce, 7, sizeof(nonce));
            nacl_secretbox(sealed, (const uint8_t *)"{}", 2, nonce, shared);
            derp_frame(s, 0x03, nonce, 24, sealed, sizeof(sealed));
            s->kept_at = W.now;
        } else if (f[0] == 0x04 && flen > 32) {
            int i;
            for (i = 0; i < MAX_STREAMS; i++) {
                stream_t *t = &W.streams[i];
                if (t->used && t->relay && t->client_known && !t->client_closed && !t->half_open &&
                    !t->server_closed && memcmp(t->client_pub, f + 5, 32) == 0) {
                    derp_frame(t, 0x05, s->client_pub, 32, f + 5 + 32, flen - 32);
                    relayed++;
                    break;
                }
            }
        }
        in->pos += 5 + flen;
    }
}

// --------------------------------------------------------- engine callbacks

static int cb_stream_open(void *ctx, ts_node_stream_kind kind, const char *host, uint16_t port) {
    host_t *h = (host_t *)ctx;
    int i;
    (void)port;
    if (kind == TS_NODE_STREAM_RELAY && strcmp(host, derp_host()) != 0) return -1;
    for (i = 0; i < MAX_STREAMS; i++) {
        stream_t *s = &W.streams[i];
        if (s->used) continue;
        memset(s, 0, sizeof(*s));
        s->used = 1;
        s->host = h->idx;
        s->relay = kind == TS_NODE_STREAM_RELAY;
        hpack_decoder_init(&s->hp, 4096);
        return i;
    }
    printf("out of streams\n");
    exit(2);
}

static int cb_stream_read(void *ctx, int hd, uint8_t *buf, size_t len) {
    stream_t *s = &W.streams[hd];
    size_t n = pipe_avail(&s->to_client);
    (void)ctx;
    if (n == 0) return s->server_closed ? TS_IO_ERROR : TS_IO_WOULDBLOCK;
    if (n > len) n = len;
    memcpy(buf, s->to_client.buf + s->to_client.pos, n);
    s->to_client.pos += n;
    return (int)n;
}

static int cb_stream_write(void *ctx, int hd, const uint8_t *buf, size_t len) {
    stream_t *s = &W.streams[hd];
    (void)ctx;
    if (s->server_closed) return TS_IO_ERROR;
    pipe_put(&s->to_server, buf, len);
    return (int)len;
}

static void cb_stream_close(void *ctx, int hd) {
    (void)ctx;
    W.streams[hd].client_closed = 1;
    W.streams[hd].used = 0;
}

static int cb_udp_send(void *ctx, const ts_node_ip *ip, uint16_t port,
                       const uint8_t *buf, size_t len) {
    host_t *h = (host_t *)ctx;
    dgram *d;
    if (W.qn >= 256 || len > sizeof(d->data)) return -1;
    d = &W.q[W.qn++];
    d->from = h->idx;
    memcpy(d->dst, ip->b + 12, 4);
    d->dport = port;
    memcpy(d->data, buf, len);
    d->len = len;
    return 0;
}

static void cb_tun_output(void *ctx, const uint8_t *pkt, size_t len) {
    host_t *h = (host_t *)ctx;
    if (len > sizeof(h->tun)) return;
    memcpy(h->tun, pkt, len);
    h->tun_len = len;
    h->tun_count++;
}

static void cb_event(void *ctx, const ts_node_event *ev) {
    host_t *h = (host_t *)ctx;
    if (ev->kind < 8) h->ev[ev->kind]++;
    if (ev->kind == TS_NODE_EV_STATE) {
        h->state = ev->state;
        if (ev->state != TS_NODE_NEEDS_LOGIN) h->url_shown = 0;
    }
    if (ev->kind == TS_NODE_EV_LOGIN_URL) h->url_shown = 1;
    if (ev->kind == TS_NODE_EV_ADDRESS) {
        h->has_addr = ev->has_addr;
        if (ev->has_addr) memcpy(h->addr, ev->addr.b + 12, 4);
    }
}

static int cb_state_load(void *ctx, uint8_t *buf, size_t cap) {
    host_t *h = (host_t *)ctx;
    if ((size_t)h->blob_len > cap) return -1;
    memcpy(buf, h->blob, (size_t)h->blob_len);
    return h->blob_len;
}

static int cb_state_save(void *ctx, const uint8_t *buf, size_t len) {
    host_t *h = (host_t *)ctx;
    if (len > sizeof(h->blob)) return -1;
    if (len) memcpy(h->blob, buf, len);
    h->blob_len = (int)len;
    h->saves++;
    return 0;
}

static void cb_random(void *ctx, uint8_t *buf, size_t n) {
    size_t i;
    (void)ctx;
    for (i = 0; i < n; i++) buf[i] = (uint8_t)rnd();
}

static int64_t cb_unix_time(void *ctx) {
    (void)ctx;
    return control_time() + W.clock_off;
}

static void cb_log(void *ctx, ts_node_log_level lvl, const char *msg) {
    host_t *h = (host_t *)ctx;
    (void)lvl;
    if (strstr(msg, "tskey-") || strstr(msg, "login.test")) h->leaked++;
    if (getenv("NODE_TEST_LOG")) printf("    [%s %6u] %s\n", h->name, (unsigned)W.now, msg);
}

// ------------------------------------------------------------------ hosts

static const char *kNames[MAX_HOSTS] = { "alice", "bob", "carol", "dave" };

static ts_node_limits default_limits(void) {
    ts_node_limits l;
    memset(&l, 0, sizeof(l));
    return l;
}

static void host_boot(int i, const char *auth_key, ts_node_limits lim) {
    host_t *h = &W.hosts[i];
    ts_node_link link;
    size_t need;

    h->idx = i;
    h->name = kNames[i];
    memset(&h->cfg, 0, sizeof(h->cfg));
    h->cfg.hostname = kNames[i];
    h->cfg.auth_key = auth_key;
    h->cfg.tags = W.tags;
    h->cfg.control_host = "control.test";
    h->cfg.control_key = W.ctl_pub;
    h->cfg.udp_port = 41641;
    h->cfg.limits = lim;
    h->cfg.advertise_routes = &h->serves;
    h->cfg.nroutes = h->serves ? 1 : 0;
    h->cfg.cb.stream_open = cb_stream_open;
    h->cfg.cb.stream_read = cb_stream_read;
    h->cfg.cb.stream_write = cb_stream_write;
    h->cfg.cb.stream_close = cb_stream_close;
    h->cfg.cb.udp_send = cb_udp_send;
    h->cfg.cb.tun_output = cb_tun_output;
    h->cfg.cb.on_event = cb_event;
    h->cfg.cb.state_load = cb_state_load;
    h->cfg.cb.state_save = cb_state_save;
    h->cfg.cb.random = cb_random;
    h->cfg.cb.unix_time = cb_unix_time;
    h->cfg.cb.log = cb_log;
    h->cfg.cb.ctx = h;

    if (h->n) ts_node_stop(h->n);
    h->n = NULL;
    need = ts_node_mem_size(&lim);
    free(h->mem);
    h->mem = malloc(need);
    h->n = ts_node_init(h->mem, need, &h->cfg);
    if (!h->n) { printf("init failed\n"); exit(2); }
    ts_node_start(h->n, W.now);
    memset(&link, 0, sizeof(link));
    disco_ipv4_mapped(link.addr.b, h->lan);
    link.prefix_len = 24;
    ts_node_set_link(h->n, W.now, &link);
    h->link = 1;
    h->next = W.now;
    h->wake = 1;
}

static void add_host(const char *auth_key, ts_node_limits lim) {
    int i = W.nhosts++;
    host_t *h = &W.hosts[i];
    memset(h, 0, sizeof(*h));
    h->lan[0] = 192; h->lan[1] = 168; h->lan[2] = 1; h->lan[3] = (uint8_t)(10 + i);
    h->pub[0] = 203; h->pub[1] = 0; h->pub[2] = 113; h->pub[3] = (uint8_t)(10 + i);
    host_boot(i, auth_key, lim);
}

// ------------------------------------------------------------- the network

static int host_at(const uint8_t ip[4]) {
    int i;
    for (i = 0; i < W.nhosts; i++)
        if (memcmp(W.hosts[i].lan, ip, 4) == 0 || memcmp(W.hosts[i].pub, ip, 4) == 0) return i;
    return -1;
}

static void stun_reply(const dgram *d) {
    host_t *h = &W.hosts[d->from];
    uint8_t r[32];
    ts_node_ip src;
    uint16_t xport = 41641 ^ 0x2112;
    // Tailscale's STUN servers drop a binding request without SOFTWARE
    // "tailnode" and a FINGERPRINT; so does this one.
    if (d->len != 40 || memcmp(d->data + 20, "\x80\x22\x00\x08tailnode", 12) != 0 ||
        d->data[32] != 0x80 || d->data[33] != 0x28)
        return;
    memset(r, 0, sizeof(r));
    r[0] = 0x01; r[1] = 0x01; r[2] = 0; r[3] = 12;
    memcpy(r + 4, d->data + 4, 16);                 // cookie + txid
    r[20] = 0x00; r[21] = 0x20; r[22] = 0; r[23] = 8;
    r[25] = 0x01;
    r[26] = (uint8_t)(xport >> 8); r[27] = (uint8_t)xport;
    r[28] = h->pub[0] ^ 0x21; r[29] = h->pub[1] ^ 0x12;
    r[30] = h->pub[2] ^ 0xa4; r[31] = h->pub[3] ^ 0x42;
    memset(&src, 0, sizeof(src));
    disco_ipv4_mapped(src.b, kDerpIP);
    W.stun_answers++;
    ts_node_udp_input(h->n, W.now, &src, 3478, r, sizeof(r));
}

static void deliver(void) {
    dgram q[256];
    int n = W.qn, i;
    memcpy(q, W.q, sizeof(dgram) * (size_t)n);
    W.qn = 0;
    for (i = 0; i < n; i++) {
        dgram *d = &q[i];
        host_t *from = &W.hosts[d->from], *to;
        ts_node_ip src;
        int t;
        if (memcmp(d->dst, kDerpIP, 4) == 0 && d->dport == 3478) {
            if (from->link) stun_reply(d);
            continue;
        }
        t = host_at(d->dst);
        if (t < 0 || W.block_direct || d->dport != 41641) continue;
        to = &W.hosts[t];
        if (!to->link || !from->link || !to->n) continue;
        if (d->from == 0) W.opened[t] = 1;
        if (W.firewall && t == 0 && !W.opened[d->from]) continue;
        memset(&src, 0, sizeof(src));
        // Same LAN: seen at its LAN address; otherwise through its NAT.
        disco_ipv4_mapped(src.b, memcmp(d->dst, to->lan, 4) == 0 ? from->lan : from->pub);
        ts_node_udp_input(to->n, W.now, &src, 41641, d->data, d->len);
        to->wake = 1;
    }
}

static void step(void) {
    int i, busy = 0;
    uint32_t next = W.now + 50;

    for (i = 0; i < W.nhosts; i++) {
        host_t *h = &W.hosts[i];
        if (!h->n) continue;
        if (h->wake || (int32_t)(W.now - h->next) >= 0) {
            h->wake = 0;
            h->next = ts_node_tick(h->n, W.now);
            busy = 1;
        }
    }
    for (i = 0; i < MAX_STREAMS; i++) {
        stream_t *s = &W.streams[i];
        if (!s->used || s->client_closed || s->server_closed) continue;
        if (s->half_open) { s->to_server.pos = s->to_server.len; continue; }
        if (s->client_known && (uint32_t)(W.now - s->kept_at) >= 60000) {
            s->kept_at = W.now;
            derp_frame(s, 0x06, NULL, 0, NULL, 0);
        }
        if (pipe_avail(&s->to_server) == 0) continue;
        if (s->relay) derp_step(s); else ctl_step(s);
    }
    if (W.qn) { deliver(); busy = 1; }
    for (i = 0; i < W.nhosts; i++) {
        host_t *h = &W.hosts[i];
        if (!h->n) continue;
        if (h->wake) busy = 1;
        if ((int32_t)(h->next - next) < 0) next = h->next;
    }
    if (busy || (int32_t)(next - W.now) <= 0) W.now += 1;
    else W.now = next;
}

static void run_ms(uint32_t ms) {
    uint32_t end = W.now + ms;
    while ((int32_t)(W.now - end) < 0) step();
}

static int run_until(int (*cond)(void), uint32_t ms) {
    uint32_t end = W.now + ms;
    while ((int32_t)(W.now - end) < 0) {
        if (cond()) return 1;
        step();
    }
    return cond();
}

static ts_node_status status_of(int i) {
    ts_node_status s;
    ts_node_get_status(W.hosts[i].n, &s);
    return s;
}

static int all_running(void) {
    int i;
    for (i = 0; i < W.nhosts; i++)
        if (W.hosts[i].n && status_of(i).state != TS_NODE_RUNNING) return 0;
    return 1;
}

static int all_relayed(void) {
    int i;
    for (i = 0; i < W.nhosts; i++)
        if (W.hosts[i].n && status_of(i).relay_region != 7) return 0;
    return 1;
}

// An IPv4/UDP packet from one host's tailnet address to another's.
static size_t make_packet(uint8_t *p, int from, int to, const char *payload) {
    size_t n = strlen(payload);
    memset(p, 0, 28);
    p[0] = 0x45;
    p[2] = (uint8_t)((28 + n) >> 8); p[3] = (uint8_t)(28 + n);
    p[8] = 64; p[9] = 17;
    memcpy(p + 12, W.hosts[from].addr, 4);
    memcpy(p + 16, W.hosts[to].addr, 4);
    p[20] = 0x30; p[21] = 0x39; p[22] = 0x30; p[23] = 0x39;
    memcpy(p + 28, payload, n);
    return 28 + n;
}

static int send_and_wait(int from, int to, const char *payload, int *rc) {
    uint8_t p[256];
    size_t n = make_packet(p, from, to, payload);
    int before = W.hosts[to].tun_count;
    uint32_t end;
    *rc = ts_node_tun_input(W.hosts[from].n, W.now, p, n);
    W.hosts[from].wake = 1;
    end = W.now + 5000;
    while ((int32_t)(W.now - end) < 0 && W.hosts[to].tun_count == before) step();
    return W.hosts[to].tun_count > before && W.hosts[to].tun_len == n &&
           memcmp(W.hosts[to].tun, p, n) == 0;
}

// Like an application would: send again each second until it arrives.
// Returns the milliseconds it took, or -1.
static int resend_until(int from, int to, const char *payload, uint32_t limit_ms) {
    uint8_t p[256];
    size_t n = make_packet(p, from, to, payload);
    int before = W.hosts[to].tun_count;
    uint32_t start = W.now, last = W.now - 1000;
    while ((uint32_t)(W.now - start) < limit_ms) {
        if ((uint32_t)(W.now - last) >= 1000) {
            ts_node_tun_input(W.hosts[from].n, W.now, p, n);
            W.hosts[from].wake = 1;
            last = W.now;
        }
        step();
        if (W.hosts[to].tun_count > before && W.hosts[to].tun_len == n &&
            memcmp(W.hosts[to].tun, p, n) == 0)
            return (int)(W.now - start);
    }
    return -1;
}

static ts_node_path path_to(int from, int to) {
    ts_node_peer_info pi;
    int k;
    for (k = 0; ts_node_peer_at(W.hosts[from].n, k, &pi) == 0; k++)
        if (memcmp(pi.addr.b + 12, W.hosts[to].addr, 4) == 0) return pi.path;
    return TS_NODE_PATH_NONE;
}

static void world_reset(void) {
    int i;
    for (i = 0; i < MAX_HOSTS; i++) free(W.hosts[i].mem);
    memset(&W, 0, sizeof(W));
    rng = 12345;
    for (i = 0; i < 32; i++) {
        W.ctl_priv[i] = (uint8_t)(i * 3 + 1);
        W.derp_priv[i] = (uint8_t)(i * 7 + 5);
    }
    x25519_clamp(W.ctl_priv);
    x25519_base(W.ctl_pub, W.ctl_priv);
    x25519_clamp(W.derp_priv);
    x25519_base(W.derp_pub, W.derp_priv);
    relayed = 0;
}

static int bob_needs_login(void) { return status_of(1).state == TS_NODE_NEEDS_LOGIN; }
static int alice_logged_out(void) { return status_of(0).state == TS_NODE_LOGGED_OUT; }

static int alice_needs_login(void) { return status_of(0).state == TS_NODE_NEEDS_LOGIN; }

static void drop_control(int host) {
    int i;
    for (i = 0; i < MAX_STREAMS; i++)
        if (W.streams[i].used && !W.streams[i].relay && W.streams[i].host == host)
            W.streams[i].server_closed = 1;
}

static uint8_t old_key[32];
static uint8_t old_addr[4];
static int renewed(void) {
    return memcmp(W.nodes[0].node_key, old_key, 32) != 0 &&
           status_of(0).state == TS_NODE_RUNNING;
}

// Alice and bob up and talking, and alice's key and address noted.
static void expiry_world(const char *alice_auth) {
    int rc;
    world_reset();
    W.approve = 1;
    add_host(alice_auth, default_limits());
    // Alice first: she is node 0 of the control server too.
    run_until(all_running, 30000);
    add_host(AUTH_KEY, default_limits());
    run_until(all_running, 20000);
    run_until(all_relayed, 10000);
    run_ms(5000);
    if (!send_and_wait(0, 1, "before", &rc)) ok(0, "(setup) traffic before the key expires");
    W.approve = 0;
    memcpy(old_key, W.nodes[0].node_key, 32);
    memcpy(old_addr, W.hosts[0].addr, 4);
    W.register_calls = 0;
    W.map_calls = 0;
}

static void expire_alice(void) {
    W.nodes[0].expired = 1;
    drop_control(0);
}

// The new key is in use everywhere: control, storage, relay and peers.
static void check_renewed(void) {
    uint8_t pub[32];
    int a, b;
    ok(renewed(), "RUNNING again, under a new node key");
    ok(W.hosts[0].has_addr && memcmp(W.hosts[0].addr, old_addr, 4) == 0 && W.nodes[0].id == 1 &&
       !W.nodes[2].used, "as the same device, at the same address");
    x25519_base(pub, W.hosts[0].blob + 39);
    ok(memcmp(pub, W.nodes[0].node_key, 32) == 0 && (W.hosts[0].blob[4] & 1), "the new key was saved");
    ok(status_of(0).last_error == TS_NODE_ERR_NONE, "no error left behind");
    a = resend_until(0, 1, "after", 20000);
    b = resend_until(1, 0, "after too", 20000);
    printf("  (traffic: %d ms out, %d ms in)\n", a, b);
    ok(a >= 0 && b >= 0, "traffic flows both ways");
    ok(run_until(all_relayed, 10000), "and the relay knows us again");
    W.block_direct = 1;
    ok(resend_until(1, 0, "by relay", 60000) >= 0, "under the new key: a peer reaches us through it");
    W.block_direct = 0;
}

// A UDP packet between any two addresses, handed to `from`'s engine. Returns
// the host it came out at, or -1; *rc is what the engine said.
static int raw_packet(int from, const char *src, const char *dst, ts_node_tx *rc) {
    uint8_t p[64];
    unsigned v[8];
    int i, before[MAX_HOSTS];
    size_t n = make_packet(p, from, from, "raw");
    static uint8_t serial;
    sscanf(src, "%u.%u.%u.%u", &v[0], &v[1], &v[2], &v[3]);
    sscanf(dst, "%u.%u.%u.%u", &v[4], &v[5], &v[6], &v[7]);
    for (i = 0; i < 8; i++) p[12 + i] = (uint8_t)v[i];
    p[21] = ++serial;                   // its own flow each time
    for (i = 0; i < W.nhosts; i++) before[i] = W.hosts[i].tun_count;
    *rc = ts_node_tun_input(W.hosts[from].n, W.now, p, n);
    W.hosts[from].wake = 1;
    run_ms(1500);
    for (i = 0; i < W.nhosts; i++)
        if (W.hosts[i].tun_count > before[i] && W.hosts[i].tun_len == n &&
            memcmp(W.hosts[i].tun, p, n) == 0) return i;
    return -1;
}

static void set_routes(int i, const char *json) {
    snprintf(W.nodes[i].routes, sizeof(W.nodes[i].routes), "%s", json);
    push_change(i);
    run_ms(200);
}

// "10.9.0.0/16>2 " for each subnet alice lists: through node 2.
static const char *routes_of(int i) {
    static char out[512];
    ts_node_route t;
    int k;
    size_t at = 0;
    out[0] = 0;
    for (k = 0; ts_node_route_at(W.hosts[i].n, k, &t) == 0; k++)
        at += (size_t)snprintf(out + at, sizeof(out) - at, "%u.%u.%u.%u/%u>%u ", t.net.b[12],
                               t.net.b[13], t.net.b[14], t.net.b[15], t.prefix_len,
                               (unsigned)t.peer_id);
    return out;
}

static void subnet_tests(void) {
    static const char *const ME = "100.64.0.1";
    ts_node_tx rc;
    ts_node_limits l = default_limits();
    uint32_t dropped;
    int i, ev;

    printf("subnets behind other peers\n");
    world_reset();
    add_host(AUTH_KEY, default_limits());
    add_host(AUTH_KEY, default_limits());
    add_host(AUTH_KEY, default_limits());
    run_until(all_running, 30000);
    // Bob and carol serve all of 10/8, so that what arrives there says where
    // alice sent it, not what they would take.
    for (i = 1; i < 3; i++) {
        W.hosts[i].serves = "10.0.0.0/8";
        host_boot(i, AUTH_KEY, default_limits());
    }
    run_until(all_running, 30000);
    run_until(all_relayed, 10000);
    run_ms(5000);
    set_routes(1, ",\"10.9.0.0/16\",\"fd00::/64\"");
    ok(raw_packet(0, ME, "10.9.0.5", &rc) < 0 && rc == TS_NODE_TX_NO_ROUTE &&
       status_of(0).routes == 0 && W.hosts[0].ev[TS_NODE_EV_ROUTES] == 0,
       "ignored unless max_routes makes room for them");
    ok(raw_packet(1, "10.9.0.5", ME, &rc) < 0, "a source in one is refused then too");

    l.max_routes = 4;
    host_boot(0, AUTH_KEY, l);
    ok(run_until(all_running, 20000), "alice restarts with room for four");
    run_ms(5000);
    ok(strcmp(routes_of(0), "10.9.0.0/16>2 ") == 0 && status_of(0).routes == 1 &&
       W.hosts[0].ev[TS_NODE_EV_ROUTES] == 1, "bob's is listed, and announced once");
    ok(raw_packet(0, ME, "10.9.0.5", &rc) == 1, "a packet for it goes to bob");
    ok(raw_packet(1, "10.9.0.5", ME, &rc) == 0, "and one from it comes in through him");
    ok(raw_packet(0, ME, "10.8.0.5", &rc) < 0 && rc == TS_NODE_TX_NO_ROUTE, "next to it, no route");
    ok(send_and_wait(0, 1, "plain", &i), "his own address still works");

    dropped = status_of(0).filter_dropped;
    ok(raw_packet(2, "10.9.0.5", ME, &rc) < 0 && status_of(0).filter_dropped == dropped + 1,
       "carol cannot claim a source in bob's subnet");
    ok(raw_packet(1, "10.8.0.5", ME, &rc) < 0, "nor bob one outside it");
    ok(raw_packet(1, "100.64.0.3", ME, &rc) < 0, "nor carol's own address");

    ev = W.hosts[0].ev[TS_NODE_EV_ROUTES];
    push_change(1);
    run_ms(200);
    ok(W.hosts[0].ev[TS_NODE_EV_ROUTES] == ev, "the same record again changes nothing");

    set_routes(2, ",\"10.9.7.0/24\"");
    ok(raw_packet(0, ME, "10.9.7.1", &rc) == 2 && raw_packet(0, ME, "10.9.6.1", &rc) == 1,
       "the narrower subnet wins, for its own addresses only");
    ok(raw_packet(1, "10.9.7.1", ME, &rc) < 0 && raw_packet(2, "10.9.7.1", ME, &rc) == 0,
       "and bob may not speak for it any more");

    set_routes(2, ",\"10.9.0.0/16\"");
    ok(strcmp(routes_of(0), "10.9.0.0/16>2 ") == 0, "two peers with the same subnet: listed once");
    ok(raw_packet(1, "10.9.0.5", ME, &rc) == 0 && raw_packet(2, "10.9.0.5", ME, &rc) == 0,
       "either may answer for it");
    push(1, "{\"OnlineChange\":{\"2\":false}}");
    run_ms(200);
    ok(raw_packet(0, ME, "10.9.0.5", &rc) == 2 && strcmp(routes_of(0), "10.9.0.0/16>3 ") == 0,
       "it moves to carol when bob goes offline");
    push(1, "{\"OnlineChange\":{\"2\":true}}");
    run_ms(200);
    ok(raw_packet(0, ME, "10.9.0.5", &rc) == 1, "and back");

    set_routes(2, ",\"0.0.0.0/0\",\"100.64.0.0/10\",\"127.0.0.0/8\",\"224.0.0.0/4\"");
    ok(strcmp(routes_of(0), "10.9.0.0/16>2 ") == 0 && status_of(0).routes_dropped == 0,
       "default routes, the tailnet's own range, loopback and multicast are not taken");
    set_routes(2, ",\"96.0.0.0/3\"");
    ok(raw_packet(0, ME, "100.64.0.9", &rc) < 0 && rc == TS_NODE_TX_NO_ROUTE &&
       raw_packet(2, "100.64.0.9", ME, &rc) < 0,
       "nor does a wide subnet take in unknown tailnet addresses");
    set_routes(2, ",\"100.100.0.9/32\",\"100.64.0.2/32\"");
    ok(raw_packet(2, "100.100.0.9", ME, &rc) == 0, "a single address in that range is fine");
    ok(raw_packet(0, ME, "100.64.0.2", &rc) == 1 && raw_packet(2, "100.64.0.2", ME, &rc) < 0,
       "unless it is another peer's own");

    set_routes(2, ",\"192.168.1.0/24\",\"192.168.1.128/25\",\"192.168.0.0/16\"");
    ok(strcmp(routes_of(0), "10.9.0.0/16>2 192.168.0.0/16>3 ") == 0,
       "alice's own network is hers: not listed, a wider one is");
    ok(raw_packet(0, ME, "192.168.1.200", &rc) < 0 && rc == TS_NODE_TX_NO_ROUTE &&
       raw_packet(2, "192.168.1.200", ME, &rc) < 0 && raw_packet(2, "192.168.2.1", ME, &rc) == 0,
       "nothing is sent for it, or taken from a peer that claims it");
    ev = W.hosts[0].ev[TS_NODE_EV_ROUTES];
    {
        ts_node_link link;
        uint8_t other[4] = {172, 16, 0, 2};
        memset(&link, 0, sizeof(link));
        disco_ipv4_mapped(link.addr.b, other);
        link.prefix_len = 24;
        ts_node_set_link(W.hosts[0].n, W.now, &link);
        ok(W.hosts[0].ev[TS_NODE_EV_ROUTES] == ev + 1 && status_of(0).routes == 4,
           "on another network it can be used, and we are told");
        disco_ipv4_mapped(link.addr.b, W.hosts[0].lan);
        ts_node_set_link(W.hosts[0].n, W.now, &link);
        W.hosts[0].wake = 1;
        run_until(all_running, 20000);
        run_ms(3000);
    }

    set_routes(2, ",\"10.1.0.0/16\",\"10.2.0.0/16\",\"10.3.0.0/16\",\"10.4.0.0/16\"");
    ok(status_of(0).routes == 4 && status_of(0).routes_dropped == 1, "a full table counts what it left out");
    ok(raw_packet(0, ME, "10.9.0.5", &rc) == 1 && raw_packet(0, ME, "10.1.0.5", &rc) == 2,
       "and keeps what it had");
    ev = W.hosts[0].ev[TS_NODE_EV_ROUTES];
    set_routes(2, "");
    ok(strcmp(routes_of(0), "10.9.0.0/16>2 ") == 0 && status_of(0).routes_dropped == 0 &&
       W.hosts[0].ev[TS_NODE_EV_ROUTES] == ev + 1, "withdrawn subnets go, and we are told once");
    push(1, "{\"PeersRemoved\":[2]}");
    run_ms(200);
    ok(routes_of(0)[0] == 0 && W.hosts[0].ev[TS_NODE_EV_ROUTES] == ev + 2 &&
       raw_packet(0, ME, "10.9.0.5", &rc) < 0 && rc == TS_NODE_TX_NO_ROUTE,
       "and so do those of a peer that leaves");
    push_change(1);
    run_ms(200);
    ok(status_of(0).routes == 1, "he comes back with his");
    ts_node_logout(W.hosts[0].n, W.now);
    W.hosts[0].wake = 1;
    run_until(alice_logged_out, 20000);
    ok(status_of(0).routes == 0 && routes_of(0)[0] == 0, "a logout forgets them");
}

static void key_expiry_tests(void) {
    int how, regs;

    for (how = 0; how < 2; how++) {
        printf("key expired, with an auth key (control %s)\n",
               how ? "refuses the map" : "says so in the map");
        expiry_world(AUTH_KEY);
        W.expired_403 = how;
        expire_alice();
        run_until(renewed, 60000);
        check_renewed();
        ok(W.hosts[0].ev[TS_NODE_EV_LOGIN_URL] == 0, "nobody had to log in");
        ok(W.register_calls <= 2 && W.map_calls <= (how ? 1 : 2),
           "in two registrations at most, and no map session wasted on the old key");
        regs = W.register_calls;
        run_ms(600000);
        ok(W.register_calls == regs, "and none in the ten minutes after");
    }

    printf("key expires while the map session is open\n");
    expiry_world(AUTH_KEY);
    W.nodes[0].exp_at = control_time() + 120;
    drop_control(0);
    run_ms(100000);
    ok(W.register_calls == 0 && status_of(0).state == TS_NODE_RUNNING, "nothing happens before the time");
    W.expired_403 = 1;
    ok(run_until(renewed, 60000), "at the time, a new key without waiting for control to say it");
    check_renewed();

    printf("key expired, without an auth key\n");
    expiry_world(NULL);
    W.expired_403 = 1;
    regs = W.hosts[0].ev[TS_NODE_EV_LOGIN_URL];
    expire_alice();
    ok(run_until(alice_needs_login, 60000), "NEEDS_LOGIN");
    ok(W.hosts[0].ev[TS_NODE_EV_LOGIN_URL] > regs && W.hosts[0].url_shown,
       "the URL is announced, though it is the one from the first login");
    ok(status_of(0).last_error == TS_NODE_ERR_KEY_EXPIRED, "with last_error KEY_EXPIRED");
    ok(memcmp(W.nodes[0].node_key, old_key, 32) == 0 && memcmp(W.hosts[0].blob, "tsn1", 4) == 0,
       "the old key stays until someone approves");
    W.register_calls = 0;
    run_ms(3600000);
    printf("  (%d requests in an hour of waiting)\n", W.register_calls);
    ok(W.register_calls < 800, "an hour later it has not hammered control");
    ok(run_until(alice_needs_login, 60000) && W.hosts[0].url_shown, "and still shows a URL");
    W.approve = 1;
    run_until(renewed, 60000);
    check_renewed();
    ok(!W.hosts[0].leaked, "the URL never reached the log");

    printf("key expired, the auth key was for one use\n");
    expiry_world(AUTH_KEY);
    W.auth_used = 1;
    expire_alice();
    ok(run_until(alice_needs_login, 60000) && W.hosts[0].url_shown, "falls back to a login");
    W.approve = 1;
    run_until(renewed, 60000);
    check_renewed();

    printf("power cut while waiting for the login\n");
    expiry_world(NULL);
    expire_alice();
    run_until(alice_needs_login, 60000);
    host_boot(0, NULL, default_limits());
    W.hosts[0].url_shown = 0;
    run_ms(2000);
    ok(run_until(alice_needs_login, 60000) && W.hosts[0].url_shown, "asks for a login again");
    W.approve = 1;
    run_until(renewed, 60000);
    check_renewed();

    printf("Wi-Fi lost while waiting for the login\n");
    expiry_world(NULL);
    expire_alice();
    run_until(alice_needs_login, 60000);
    {
        ts_node_link link;
        memset(&link, 0, sizeof(link));
        disco_ipv4_mapped(link.addr.b, W.hosts[0].lan);
        link.prefix_len = 24;
        ts_node_set_link(W.hosts[0].n, W.now, NULL);
        ts_node_set_link(W.hosts[0].n, W.now, &link);
        W.hosts[0].wake = 1;
    }
    ok(run_until(alice_needs_login, 60000) && W.hosts[0].url_shown, "asks for a login again");
    W.approve = 1;
    run_until(renewed, 60000);
    check_renewed();

    printf("the old key is extended in the console instead\n");
    expiry_world(NULL);
    W.expired_403 = 1;
    expire_alice();
    run_until(alice_needs_login, 60000);
    W.nodes[0].expired = 0;
    ok(run_until(all_running, 1500000), "back without a login");
    ok(memcmp(W.nodes[0].node_key, old_key, 32) == 0, "under the old key");

    printf("the device was removed from the tailnet, with an auth key\n");
    expiry_world(AUTH_KEY);
    W.nodes[0].registered = 0;
    drop_control(0);
    run_ms(60000);
    ok(status_of(0).state == TS_NODE_RUNNING && W.nodes[0].registered, "it registers again");

    printf("the device was removed from the tailnet, without an auth key\n");
    expiry_world(NULL);
    W.nodes[0].registered = 0;
    drop_control(0);
    ok(run_until(alice_needs_login, 60000) && W.hosts[0].url_shown, "it asks for a login");

    printf("control answers every map with an error\n");
    expiry_world(NULL);
    W.map_broken = 1;
    W.map_refusals = 0;
    drop_control(0);
    run_ms(3600000);
    printf("  (%d requests in an hour)\n", W.map_refusals);
    ok(W.map_refusals >= 5 && W.map_refusals < 200, "retried once every half minute at most, in the long run");
    ok(strstr(status_of(0).last_error_msg, "http 500") != NULL, "saying what control answered");
    W.map_broken = 0;
    ok(run_until(all_running, 1500000), "and running again once it answers");
    ok(status_of(0).last_error == TS_NODE_ERR_NONE, "with nothing left to say");

    printf("control says yes to the old key and goes on refusing it\n");
    expiry_world(AUTH_KEY);
    W.renews_old = 1;
    W.expired_403 = 1;
    expire_alice();
    run_until(renewed, 60000);
    check_renewed();
    ok(W.register_calls <= 3, "without going round in circles");

    printf("control offers a login for the old key\n");
    expiry_world(NULL);
    W.url_for_old = 1;
    expire_alice();
    ok(run_until(alice_needs_login, 60000) &&
       strcmp(ts_node_login_url(W.hosts[0].n), LOGIN_PREFIX "1") == 0,
       "it is passed over for one that approves the new key");
    W.approve = 1;
    run_until(renewed, 60000);
    check_renewed();

    printf("a device whose clock is years ahead\n");
    expiry_world(AUTH_KEY);
    W.clock_off = 5LL * 365 * 86400;
    drop_control(0);
    run_ms(60000);
    ok(W.register_calls == 0 && status_of(0).state == TS_NODE_RUNNING,
       "does not think its key has expired: control's clock decides");

    printf("a device whose clock isn't set yet\n");
    world_reset();
    W.clock_off = -control_time();
    add_host(AUTH_KEY, default_limits());
    W.clock_off -= 86400;
    add_host(AUTH_KEY, default_limits());
    ok(run_until(all_running, 20000), "joins");
    {
        int rc;
        send_and_wait(0, 1, "too early", &rc);
        ok(status_of(0).last_error == TS_NODE_ERR_CLOCK, "says so when it has something to send");
        W.clock_off = 0;
        run_ms(1000);
        ok(status_of(0).last_error == TS_NODE_ERR_NONE, "and no more once the clock is set");
    }

    printf("logout while waiting for the login\n");
    expiry_world(NULL);
    expire_alice();
    run_until(alice_needs_login, 60000);
    ts_node_logout(W.hosts[0].n, W.now);
    W.hosts[0].wake = 1;
    ok(run_until(alice_logged_out, 30000) && W.hosts[0].blob_len == 0, "LOGGED_OUT, nothing kept");
    ok(W.logout_calls == 1 && W.nodes[0].logged_out, "and control was told");
}

// ------------------------------------------------------------------ tests

static int has_session(int from, int to) {
    ts_node_peer_info pi;
    int k;
    for (k = 0; ts_node_peer_at(W.hosts[from].n, k, &pi) == 0; k++)
        if (memcmp(pi.addr.b + 12, W.hosts[to].addr, 4) == 0) return pi.has_session;
    return 0;
}

// What a device left alone for weeks has to get over by itself.
static void long_run_tests(void) {
    int i, j, rc;
    uint32_t reconnects;

    printf("a relay connection that dies without a word\n");
    world_reset();
    add_host(AUTH_KEY, default_limits());
    add_host(AUTH_KEY, default_limits());
    ok(run_until(all_running, 20000) && run_until(all_relayed, 10000), "two nodes on the relay");
    W.block_direct = 1;
    reconnects = status_of(1).relay_reconnects;
    run_ms(600000);
    ok(status_of(1).relay_reconnects == reconnects,
       "an idle relay that sends its keepalives is left alone");
    for (i = 0; i < MAX_STREAMS; i++)
        if (W.streams[i].used && W.streams[i].relay && W.streams[i].host == 1)
            W.streams[i].half_open = 1;
    run_ms(300000);
    ok(resend_until(0, 1, "anyone there", 20000) >= 0,
       "bob, who had nothing to say, notices and can be reached again");
    ok(status_of(1).relay_reconnects > reconnects && status_of(1).last_error == TS_NODE_ERR_NONE,
       "and the lost relay is no error any more");

    printf("the home relay's server is replaced\n");
    W.derp_moved = 1;
    push(-1, "{\"DERPMap\":{\"Regions\":{\"7\":{\"RegionID\":7,\"RegionCode\":\"tst\",\"Nodes\":["
         "{\"Name\":\"7b\",\"RegionID\":7,\"HostName\":\"derp7b.test\",\"IPv4\":\"198.51.100.1\"}]}}}}");
    run_ms(1000);
    for (i = 0; i < MAX_STREAMS; i++)
        if (W.streams[i].used && W.streams[i].relay) W.streams[i].server_closed = 1;
    run_ms(1000);
    ok(run_until(all_relayed, 150000), "both move to the new one");

    printf("a peer removed while the map was cut short\n");
    {
        char msg[1024];
        uint8_t hdr[4] = {0, 4, 0, 0};              // more than what follows
        size_t at = (size_t)snprintf(msg, sizeof(msg), "{\"Peers\":[");
        at += peer_json(msg + at, sizeof(msg) - at, &W.nodes[1]);
        snprintf(msg + at, sizeof(msg) - at, ",");
        for (i = 0; i < MAX_STREAMS; i++) {
            stream_t *s = &W.streams[i];
            if (!s->used || s->relay || s->host != 0) continue;
            for (j = 0; j < 4; j++)
                if (s->st[j].id && s->st[j].map_node == 0 && !s->st[j].done) {
                    ctl_data(s, s->st[j].id, hdr, 4, 0);
                    ctl_data(s, s->st[j].id, msg, strlen(msg), 0);
                    ctl_flush(s);
                }
        }
        run_ms(200);
        drop_control(0);
        ts_node_stop(W.hosts[1].n);
        free(W.hosts[1].mem);
        W.hosts[1].mem = NULL;
        W.hosts[1].n = NULL;
        W.nodes[1].used = 0;
        run_ms(20000);
        ok(status_of(0).state == TS_NODE_RUNNING && status_of(0).peers_known == 0,
           "is gone with the next whole map");
    }

    printf("the session idle for a month goes first\n");
    world_reset();
    {
        ts_node_limits l = default_limits();
        l.max_sessions = 2;
        add_host(AUTH_KEY, l);
        for (i = 1; i < 4; i++) add_host(AUTH_KEY, default_limits());
    }
    ok(run_until(all_running, 20000), "four nodes, alice with room for two sessions");
    run_ms(3000);
    ok(send_and_wait(0, 1, "to bob", &rc), "alice talks to bob");
    for (i = 0; i < 30; i++) { W.now += 86400000u; run_ms(100); }
    ok(run_until(all_running, 60000) && resend_until(0, 2, "to carol", 20000) >= 0,
       "a month later to carol");
    ok(resend_until(0, 3, "to dave", 20000) >= 0, "and to dave");
    ok(has_session(0, 2) && has_session(0, 3) && !has_session(0, 1),
       "which costs bob his session, not carol");
}

int main(void) {
    int i, rc;

    printf("memory\n");
    {
        ts_node_limits l;
        size_t def;
        memset(&l, 0, sizeof(l));
        def = ts_node_mem_size(&l);
        l.max_peers = 32; l.max_sessions = 8; l.max_filter_entries = 64;
        l.max_flows = 16; l.max_relays = 1; l.staged_packets = 4;
        printf("  mem_size {32 peers, 8 sessions, 64 filter, 16 flows, 1 relay, 4 staged}"
               " = %zu bytes\n", ts_node_mem_size(&l));
        ok(def == ts_node_mem_size(&l), "zero limits mean those defaults");
        l.max_sessions = 40;
        ok(ts_node_mem_size(&l) == 0, "more sessions than peers is refused");
        {
            static uint8_t small[64];
            ts_node_config c;
            memset(&c, 0, sizeof(c));
            ok(ts_node_init(small, sizeof(small), &c) == NULL, "a config without callbacks is refused");
        }
    }

    printf("two nodes join with an auth key\n");
    world_reset();
    add_host(AUTH_KEY, default_limits());
    add_host(AUTH_KEY, default_limits());
    ok(run_until(all_running, 20000), "both reach RUNNING");
    ok(W.hosts[0].has_addr && W.hosts[0].addr[0] == 100 && W.hosts[1].has_addr,
       "each got its tailnet address through an ADDRESS event");
    ok(W.hosts[0].saves >= 2, "keys saved at first boot, registration saved again");
    ok(run_until(all_relayed, 10000), "both connected to the home relay (the region "
       "control does not ask us to avoid)");
    ok(W.hosts[0].ev[TS_NODE_EV_RELAY] >= 1 && W.hosts[0].ev[TS_NODE_EV_PEERS] >= 1,
       "RELAY and PEERS events");
    {
        ts_node_status s = status_of(0);
        ok(strcmp(s.name, "alice.tail-test.ts.net") == 0 && strcmp(s.tailnet, "tail-test.ts.net") == 0,
           "our name and tailnet, without the final dot");
        ok(s.key_expiry == 1811808000, "key expiry from the netmap");
        ok(s.peers_known == 1, "one peer known");
    }
    run_ms(8000);
    ok(W.stun_answers > 0 && status_of(0).has_public &&
       memcmp(status_of(0).public_ip.b + 12, W.hosts[0].pub, 4) == 0,
       "STUN to the relay's own address found the public mapping");
    ok(W.update_calls > 0 && W.nodes[0].derp == 7 && W.nodes[0].neps >= 2,
       "control was told our home relay and both endpoints, on the same connection");
    {
        ts_node_ip ip;
        ok(ts_node_resolve(W.hosts[0].n, "bob", &ip) == 0 &&
           memcmp(ip.b + 12, W.hosts[1].addr, 4) == 0, "resolve a short name");
        ok(ts_node_resolve(W.hosts[0].n, "BOB.tail-test.ts.net.", &ip) == 0,
           "and a full one, any case, with the final dot");
        ok(ts_node_resolve(W.hosts[0].n, "bob.other.ts.net", &ip) != 0,
           "but not in another tailnet");
        ok(ts_node_resolve(W.hosts[0].n, "alice", &ip) == 0 &&
           memcmp(ip.b + 12, W.hosts[0].addr, 4) == 0, "ourselves too");
        ok(ts_node_resolve(W.hosts[0].n, "nobody", &ip) != 0, "an unknown name fails");
    }

    printf("traffic\n");
    ok(send_and_wait(0, 1, "hello bob", &rc) && rc == TS_NODE_TX_STAGED,
       "the first packet waits for the handshake, then arrives intact");
    ok(send_and_wait(1, 0, "hello alice", &rc) && rc == TS_NODE_TX_SENT,
       "the reply goes straight out on the session the handshake made");
    run_ms(4000);
    ok(path_to(0, 1) == TS_NODE_PATH_DIRECT && path_to(1, 0) == TS_NODE_PATH_DIRECT,
       "DISCO found the direct path on the LAN");
    ok(send_and_wait(0, 1, "direct", &rc) && rc == TS_NODE_TX_SENT, "and traffic uses it");
    {
        uint8_t p[64];
        uint8_t nowhere[4] = {100, 64, 0, 99};
        size_t n = make_packet(p, 0, 1, "x");
        memcpy(p + 16, nowhere, 4);
        ok(ts_node_tun_input(W.hosts[0].n, W.now, p, n) == TS_NODE_TX_NO_ROUTE,
           "a destination no peer has is NO_ROUTE");
        ok(ts_node_tun_input(W.hosts[0].n, W.now, p, 10) == TS_NODE_TX_DROPPED,
           "a runt packet is dropped");
    }

    printf("packet filter\n");
    {
        uint8_t p[64];
        size_t n;
        uint32_t dropped;
        push(-1, "{\"PacketFilter\":[]}");
        run_ms(200);
        dropped = status_of(1).filter_dropped;
        ok(!send_and_wait(0, 1, "blocked", &rc) && rc == TS_NODE_TX_SENT &&
           status_of(1).filter_dropped == dropped + 1,
           "once control withdraws the rules, a packet reaches bob and goes no further");
        ok(send_and_wait(1, 0, "bob replies", &rc),
           "alice takes bob's, sent back to the port she has just used");
        ok(send_and_wait(0, 1, "answer", &rc), "but bob now takes the answer to what he sent");
        push(-1, "{\"PacketFilters\":{\"one\":[{\"SrcIPs\":[\"100.64.0.1\"],\"DstPorts\":["
             "{\"IP\":\"100.64.0.2\",\"Ports\":{\"First\":7,\"Last\":7}}]}]}}");
        run_ms(200);
        n = make_packet(p, 0, 1, "port 7");
        p[22] = 0; p[23] = 7;
        i = W.hosts[1].tun_count;
        ts_node_tun_input(W.hosts[0].n, W.now, p, n);
        W.hosts[0].wake = 1;
        run_ms(200);
        ok(W.hosts[1].tun_count == i + 1, "a rule sent later opens its port");
        p[23] = 8;
        ts_node_tun_input(W.hosts[0].n, W.now, p, n);
        W.hosts[0].wake = 1;
        run_ms(200);
        ok(W.hosts[1].tun_count == i + 1, "and only that one");
        p[23] = 7;
        p[15] = 9;                          // from 100.64.0.9, says alice
        dropped = status_of(1).filter_dropped;
        ts_node_tun_input(W.hosts[0].n, W.now, p, n);
        W.hosts[0].wake = 1;
        run_ms(200);
        ok(W.hosts[1].tun_count == i + 1 && status_of(1).filter_dropped == dropped + 1,
           "a forged source is dropped");
        p[15] = 1;
        W.nodes[0].jailed = 1;
        push_change(0);
        run_ms(200);
        ts_node_tun_input(W.hosts[0].n, W.now, p, n);
        W.hosts[0].wake = 1;
        run_ms(200);
        ok(W.hosts[1].tun_count == i + 1, "a jailed peer is refused whatever the rules say");
        W.nodes[0].jailed = 0;
        push_change(0);
        {
            ts_node_limits l = default_limits();
            l.max_filter_entries = 2;
            host_boot(1, AUTH_KEY, l);
            ok(run_until(all_running, 20000), "bob restarts with room for two entries");
            run_ms(200);
            ok(status_of(1).last_error == TS_NODE_ERR_FILTER_FULL, "FILTER_FULL");
            ok(!send_and_wait(0, 1, "too big", &rc), "and it fails closed");
        }
        host_boot(1, AUTH_KEY, default_limits());
        host_boot(0, AUTH_KEY, default_limits());
        ok(run_until(all_running, 20000), "both restart, everything allowed again");
        run_ms(8000);
        ok(send_and_wait(0, 1, "open", &rc), "and traffic flows");
        run_ms(4000);
    }

    printf("changes to a peer without its whole record\n");
    {
        ts_node_peer_info pi;
        char msg[256], hex[65];
        int ev = W.hosts[0].ev[TS_NODE_EV_PEERS];
        ok(ts_node_peer_at(W.hosts[0].n, 0, &pi) == 0 && strcmp(pi.os, "esp32") == 0, "what a peer runs");
        ok(ts_node_peer_at(W.hosts[0].n, 0, &pi) == 0 && pi.id == 2 && pi.online &&
           pi.home_region == 7, "bob is online, at relay 7");
        push(1, "{\"PeersChangedPatch\":[{\"NodeID\":2,\"Online\":false,\"DERPRegion\":9}]}");
        run_ms(200);
        ts_node_peer_at(W.hosts[0].n, 0, &pi);
        ok(!pi.online && pi.home_region == 9 && strcmp(pi.name, "bob") == 0 &&
           W.hosts[0].ev[TS_NODE_EV_PEERS] > ev, "a patch moves him, and says so");
        ok(send_and_wait(0, 1, "same session", &rc) && rc == TS_NODE_TX_SENT,
           "without disturbing the session");
        push(1, "{\"PeersChangedPatch\":[{\"NodeID\":2,\"DERPRegion\":7},{\"NodeID\":77,"
             "\"Online\":true}],\"OnlineChange\":{\"2\":true}}");
        run_ms(200);
        ts_node_peer_at(W.hosts[0].n, 0, &pi);
        ok(pi.online && pi.home_region == 7 && status_of(0).peers_known == 1,
           "OnlineChange brings him back; a patch for a stranger adds nobody");

        push(1, "{\"PeersChangedPatch\":[{\"NodeID\":2,\"KeyExpiry\":\"2020-01-01T00:00:00Z\"}]}");
        run_ms(200);
        ok(!send_and_wait(0, 1, "expired", &rc) && rc == TS_NODE_TX_NO_PATH,
           "nothing is sent to a key that has expired");
        push(1, "{\"PeersChangedPatch\":[{\"NodeID\":2,\"KeyExpiry\":\"2036-01-01T00:00:00Z\"}]}");
        run_ms(200);
        ok(resend_until(0, 1, "renewed", 20000) >= 0, "until it is extended");

        push(1, "{\"PeersChangedPatch\":[{\"NodeID\":2,\"Key\":\"nodekey:"
             "0900000000000000000000000000000000000000000000000000000000000000\"}]}");
        run_ms(200);
        ok(!send_and_wait(0, 1, "wrong key", &rc) && rc == TS_NODE_TX_STAGED,
           "a new key ends the session made with the old one");
        hex32(hex, W.nodes[1].node_key);
        snprintf(msg, sizeof(msg), "{\"PeersChangedPatch\":[{\"NodeID\":2,\"Key\":\"nodekey:%s\"}]}", hex);
        push(1, msg);
        run_ms(200);
        ok(resend_until(0, 1, "right key", 20000) >= 0, "and the right one makes another");

        // Alice restarts behind a firewall and is not told where bob is.
        // Only she can open a direct path, and only once she knows.
        i = W.nodes[1].neps;
        W.nodes[1].neps = 0;
        W.firewall = 1;
        memset(W.opened, 0, sizeof(W.opened));
        host_boot(0, AUTH_KEY, default_limits());
        ok(run_until(all_running, 20000) && resend_until(0, 1, "hello again", 20000) >= 0,
           "alice restarts, knowing no address for bob");
        run_ms(15000);
        ok(path_to(0, 1) == TS_NODE_PATH_RELAY, "so they are relayed");
        W.nodes[1].neps = i;
        snprintf(msg, sizeof(msg), "{\"PeersChangedPatch\":[{\"NodeID\":2,\"Endpoints\":[\"%s\"]}]}",
                 W.nodes[1].eps[0]);
        push(1, msg);
        run_ms(8000);
        ok(path_to(0, 1) == TS_NODE_PATH_DIRECT, "until a patch brings his endpoints");
        ok(send_and_wait(0, 1, "direct again", &rc) && rc == TS_NODE_TX_SENT, "and traffic flows");
        W.firewall = 0;
    }

    printf("relay only\n");
    W.block_direct = 1;
    run_ms(45000);
    i = relayed;
    ok(send_and_wait(0, 1, "over the relay", &rc) && relayed > i,
       "with UDP between them blocked, packets go through DERP");
    ok(path_to(0, 1) == TS_NODE_PATH_RELAY, "and the peer reports a relayed path");
    {
        // What a TCP window looks like: the integrator hands over its whole
        // queue before it ticks again.
        static char fill[TS_NODE_MTU - 28 + 1];
        uint8_t p[TS_NODE_MTU];
        size_t n;
        int before = W.hosts[1].tun_count, sent = 0;
        memset(fill, 'x', sizeof(fill) - 1);
        n = make_packet(p, 0, 1, fill);
        for (i = 0; i < 16; i++)
            if (ts_node_tun_input(W.hosts[0].n, W.now, p, n) == TS_NODE_TX_SENT) sent++;
        W.hosts[0].wake = 1;
        run_ms(1000);
        ok(n == TS_NODE_MTU && sent == 16 && W.hosts[1].tun_count - before == 16,
           "a burst of 16 full-size packets in one pass goes through whole");
    }
    W.block_direct = 0;

    printf("control connection lost\n");
    {
        uint32_t sessions = status_of(0).control_sessions;
        for (i = 0; i < MAX_STREAMS; i++)
            if (W.streams[i].used && !W.streams[i].relay && W.streams[i].host == 0)
                W.streams[i].server_closed = 1;
        run_ms(15000);
        ok(status_of(0).control_sessions > sessions && status_of(0).state == TS_NODE_RUNNING,
           "a dropped control connection is reopened");
        ok(send_and_wait(0, 1, "still here", &rc), "traffic carried on meanwhile");
    }

    printf("secrets\n");
    ok(!W.hosts[0].leaked && !W.hosts[1].leaked, "no auth key in the log");

    printf("restart from the state blob\n");
    {
        int regs = W.register_calls;
        ts_node_stop(W.hosts[0].n);
        ok(status_of(0).state == TS_NODE_STOPPED && !W.hosts[0].has_addr,
           "stop: STOPPED, and the address is withdrawn");
        host_boot(0, AUTH_KEY, default_limits());
        ok(run_until(all_running, 20000), "running again");
        ok(W.register_calls == regs, "without registering again: the blob kept it");
        ok(find_cnode(W.nodes[0].node_key) == 0, "under the same node key");
        ok(send_and_wait(0, 1, "after restart", &rc), "and traffic flows to the old peer");
    }

    printf("link down and up\n");
    ts_node_set_link(W.hosts[0].n, W.now, NULL);
    W.hosts[0].link = 0;
    ok(status_of(0).state == TS_NODE_NO_LINK, "NO_LINK while the network is gone");
    {
        ts_node_link link;
        memset(&link, 0, sizeof(link));
        disco_ipv4_mapped(link.addr.b, W.hosts[0].lan);
        link.prefix_len = 24;
        ts_node_set_link(W.hosts[0].n, W.now, &link);
        W.hosts[0].link = 1;
        W.hosts[0].wake = 1;
    }
    ok(run_until(all_running, 20000), "and RUNNING once it is back");
    {
        // Bob still holds the keys alice dropped with the old network.
        int ms = resend_until(1, 0, "welcome back", 20000);
        printf("  (bob's traffic recovered in %d ms)\n", ms);
        ok(ms >= 0 && ms < 3000, "a peer on the dropped session is brought back quickly");
    }
    ok(send_and_wait(0, 1, "back", &rc), "and our own traffic flows on the new session");

    printf("sessions are reclaimed\n");
    {
        ts_node_limits l = default_limits();
        l.max_sessions = 1;
        host_boot(0, AUTH_KEY, l);
        add_host(AUTH_KEY, default_limits());
        ok(run_until(all_running, 20000), "three nodes, alice with room for one session");
        run_ms(3000);
        ok(send_and_wait(0, 1, "to bob", &rc), "alice talks to bob");
        ok(send_and_wait(0, 2, "to carol", &rc), "then to carol, reclaiming bob's session");
        ok(status_of(0).sessions == 1, "one session at a time");
        ok(send_and_wait(0, 1, "bob again", &rc), "and bob again, on a fresh session");
        {
            int ms = resend_until(2, 0, "carol calls", 20000);
            ok(ms >= 0 && ms < 3000, "a peer whose session alice reclaimed gets through again");
        }
    }

    printf("peer table full\n");
    {
        ts_node_limits l = default_limits();
        l.max_peers = 1;
        l.max_sessions = 1;
        host_boot(0, AUTH_KEY, l);
        run_ms(10000);
        ok(status_of(0).peers_known == 1 && status_of(0).peers_dropped == 1,
           "one peer kept, one counted as dropped");
        ok(status_of(0).last_error == TS_NODE_ERR_TABLE_FULL, "and the error says why");
    }

    printf("a refused auth key falls back to interactive login\n");
    world_reset();
    add_host(AUTH_KEY, default_limits());
    add_host("tskey-auth-wrong", default_limits());
    ok(run_until(bob_needs_login, 20000), "NEEDS_LOGIN after the key is refused");
    ok(status_of(1).last_error == TS_NODE_ERR_AUTH, "with last_error AUTH");
    ok(strncmp(ts_node_login_url(W.hosts[1].n), LOGIN_PREFIX, strlen(LOGIN_PREFIX)) == 0 &&
       W.hosts[1].ev[TS_NODE_EV_LOGIN_URL] == 1, "the URL is available, announced once");
    ok(strcmp(ts_node_login_url(W.hosts[0].n), "") == 0, "and empty where none is pending");
    W.approve = 1;
    ok(run_until(all_running, 30000), "approval at the URL brings it up");
    ok(!W.hosts[1].leaked, "neither the key nor the URL reached the log");

    printf("tags asked for when registering\n");
    world_reset();
    W.tags = "tag:sensor,tag:home-2";
    add_host(NULL, default_limits());
    ok(run_until(alice_needs_login, 20000), "a login link, with tags");
    ok(strstr(W.reg_body, "\"RequestTags\":[\"tag:sensor\",\"tag:home-2\"]") != NULL, "the registration asks for both");
    W.approve = 1;
    ok(run_until(all_running, 60000), "logged in");
    ok(strstr(W.map_body, "\"RequestTags\":[\"tag:sensor\",\"tag:home-2\"]") != NULL, "and the map request keeps them");
    {
        // Other tags on a node already registered: control would expire its
        // key at once, so they wait for a logout, a restart included.
        int regs = W.register_calls, k;
        for (k = 0; k < 2; k++) {
            W.tags = k ? NULL : "tag:other";
            W.map_body[0] = '\0';
            host_boot(0, NULL, default_limits());
            ok(run_until(all_running, 20000) && W.register_calls == regs, "other tags: still registered");
            ok(strstr(W.map_body, "\"RequestTags\":[\"tag:sensor\",\"tag:home-2\"]") != NULL, "asking for the first ones");
        }
        W.tags = "tag:other";
        host_boot(0, NULL, default_limits());
        ok(run_until(all_running, 20000) && ts_node_logout(W.hosts[0].n, W.now) == 0, "logged out");
        W.hosts[0].wake = 1;
        ok(run_until(alice_logged_out, 30000), "out");
        W.approve = 0;
        W.reg_body[0] = '\0';
        ts_node_start(W.hosts[0].n, W.now);
        W.hosts[0].wake = 1;
        ok(run_until(alice_needs_login, 20000), "joining again");
        ok(strstr(W.reg_body, "\"RequestTags\":[\"tag:other\"]") != NULL, "with the new ones");
    }
    {
        static const char *const bad[] = {"sensor", "tag:", "tag:1a", "tag:a,", "tag:a,,tag:b", "tag:a b", "tag:a\""};
        static uint8_t mem[256 * 1024];
        ts_node_config c = W.hosts[0].cfg;
        size_t k;
        c.tags = NULL;
        ok(ts_node_init(mem, sizeof(mem), &c) != NULL, "no tags");
        for (k = 0; k < sizeof(bad) / sizeof(bad[0]); k++) {
            c.tags = bad[k];
            ok(ts_node_init(mem, sizeof(mem), &c) == NULL, bad[k]);
        }
    }
    W.tags = NULL;

    printf("a tailnet that approves its devices\n");
    world_reset();
    add_host(AUTH_KEY, default_limits());
    ok(run_until(all_running, 20000), "alice is in");
    W.unapproved = 1;
    W.keyed_calls = 0;
    add_host(AUTH_KEY, default_limits());
    run_ms(60000);
    ok(W.hosts[1].state != TS_NODE_NEEDS_LOGIN && W.hosts[1].ev[TS_NODE_EV_LOGIN_URL] == 0,
       "bob, not approved yet, asks nobody to log in");
    ok(status_of(1).last_error == TS_NODE_ERR_AUTH &&
       strcmp(status_of(1).last_error_msg, "waiting for an admin to approve this device") == 0,
       "and says what he waits for");
    ok(W.keyed_calls == 1, "the key, perhaps good for one use, went once");
    W.unapproved = 0;
    W.nodes[1].registered = 1;
    ok(run_until(all_running, 70000), "approved, he is in within a minute or so");
    ok(status_of(1).last_error == TS_NODE_ERR_NONE, "with nothing left to say");

    printf("an identity imported from before the engine\n");
    {
        uint8_t blob[TS_NODE_STATE_MAX], machine[32], node[32];
        int len, regs;
        uint16_t region = (uint16_t)(W.hosts[1].blob[5] | W.hosts[1].blob[6] << 8);
        // Bob's keys, as a device would have kept them on its own.
        memcpy(machine, W.hosts[1].blob + 7, 32);
        memcpy(node, W.hosts[1].blob + 39, 32);
        len = ts_node_state_import(blob, sizeof(blob), machine, node, 1, region);
        ok(len == W.hosts[1].blob_len && memcmp(blob, W.hosts[1].blob, (size_t)len) == 0,
           "builds the blob the engine saves for that identity");
        ok(ts_node_state_import(blob, 10, machine, node, 1, 0) == -1, "and refuses a short buffer");
        memcpy(W.hosts[1].blob, blob, (size_t)len);
        W.hosts[1].blob_len = len;
        regs = W.register_calls;
        host_boot(1, NULL, default_limits());
        ok(run_until(all_running, 30000) && W.register_calls == regs,
           "a node started from it maps without registering again");
    }

    printf("logout\n");
    ts_node_logout(W.hosts[0].n, W.now);
    W.hosts[0].wake = 1;
    ok(run_until(alice_logged_out, 20000), "LOGGED_OUT");
    ok(W.logout_calls == 1 && W.nodes[0].logged_out, "control was told");
    ok(W.hosts[0].blob_len == 0 && W.hosts[0].ev[TS_NODE_EV_LOGGED_OUT] == 1,
       "the state was erased and LOGGED_OUT raised");
    {
        ts_node_status st = status_of(0);
        ts_node_peer_info pi;
        ts_node_ip ip;
        ok(st.peers_known == 0 && st.sessions == 0 && st.relay_region == 0 &&
           !st.has_addr && !st.has_public && st.name[0] == 0 && st.tailnet[0] == 0 &&
           st.key_expiry == 0 && ts_node_peer_at(W.hosts[0].n, 0, &pi) < 0 &&
           ts_node_resolve(W.hosts[0].n, "bob", &ip) < 0,
           "and nothing of the old identity is left to report or resolve");
    }

    subnet_tests();
    key_expiry_tests();
    long_run_tests();

    for (i = 0; i < MAX_HOSTS; i++) free(W.hosts[i].mem);
    printf("\n%s\n", fails ? "NODE TESTS FAILED" : "all node tests passed");
    return fails ? 1 : 0;
}
