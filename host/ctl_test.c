// The non-blocking control connection against a fake control server: the
// HTTP upgrade, the Noise IK handshake from the responder's side, records,
// and an HTTP/2 server that answers register and map requests.
//
// The pipe between them is hostile on purpose: reads and writes say "would
// block" at random, writes are taken partially, reads hand over one byte or
// a random split, and the server cuts its frames across record boundaries.
// Whatever the split, the client must see the same bytes.
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "ts_ctl.h"
#include "tscrypto.h"
#include "hpack.h"

static int fails = 0;

static void ok(int cond, const char *what) {
    printf("  %s %s\n", cond ? "ok  " : "FAIL", what);
    if (!cond) fails++;
}

// ------------------------------------------------------------------ random

static uint32_t rng = 1;
static uint32_t rnd(void) {
    rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
    return rng;
}
static uint32_t rnd_between(uint32_t lo, uint32_t hi) { return lo + rnd() % (hi - lo + 1); }

// -------------------------------------------------------------------- pipe

#define PIPE_CAP (256 * 1024)

typedef struct {
    uint8_t  buf[PIPE_CAP];
    size_t   len, pos;
} pipe_buf;

static void pipe_put(pipe_buf *p, const uint8_t *d, size_t n) {
    if (p->pos > 0 && p->len + n > PIPE_CAP) {
        memmove(p->buf, p->buf + p->pos, p->len - p->pos);
        p->len -= p->pos;
        p->pos = 0;
    }
    if (p->len + n > PIPE_CAP) { printf("pipe overflow\n"); exit(2); }
    memcpy(p->buf + p->len, d, n);
    p->len += n;
}
static size_t pipe_avail(const pipe_buf *p) { return p->len - p->pos; }

typedef struct {
    pipe_buf to_client, to_server;
    int      max_read;        // largest read handed over; 1 = byte by byte
    int      block_pct;       // chance of TS_IO_WOULDBLOCK per call
    int      closed;
} link_t;

static link_t L;

static int link_read(void *ctx, uint8_t *buf, size_t len) {
    size_t n;
    (void)ctx;
    if ((int)(rnd() % 100) < L.block_pct) return TS_IO_WOULDBLOCK;
    n = pipe_avail(&L.to_client);
    if (n == 0) return L.closed ? 0 : TS_IO_WOULDBLOCK;
    if (n > len) n = len;
    if (n > (size_t)L.max_read) n = rnd_between(1, (uint32_t)L.max_read);
    memcpy(buf, L.to_client.buf + L.to_client.pos, n);
    L.to_client.pos += n;
    return (int)n;
}

static int link_write(void *ctx, const uint8_t *buf, size_t len) {
    size_t n;
    (void)ctx;
    if ((int)(rnd() % 100) < L.block_pct) return TS_IO_WOULDBLOCK;
    n = rnd_between(1, (uint32_t)len);
    pipe_put(&L.to_server, buf, n);
    return (int)n;
}

// -------------------------------------------------- Noise IK, responder side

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

// --------------------------------------------------------------- the server

typedef struct {
    // Script.
    int  upgrade_status;
    int  early_payload;
    int  corrupt_handshake;
    int  refuse;
    int  record_max;          // largest record plaintext the server sends
    int  continuation;        // split response headers across CONTINUATION
    int  padded;              // pad DATA and HEADERS frames
    int  ping;                // send a PING once the client's SETTINGS arrive
    size_t map_total;         // bytes the map stream sends
    int  map_end;             // end the map stream once map_total is out
    size_t goaway_at;         // send GOAWAY once this much map data is out
    size_t rst_map_at;        // reset the map stream at this point
    int  corrupt_record_at;   // flip a bit in this record (1-based), 0 = none

    // State.
    uint8_t  static_priv[32], static_pub[32];
    int      stage;           // 0 head, 1 records
    ts2021_conn conn;         // tx = responder -> initiator
    uint8_t  in[65536];       // decrypted client plaintext not yet parsed
    size_t   in_len;
    int      preface_seen;
    uint8_t  out[65536];      // plaintext waiting to be cut into records
    size_t   out_len;
    int      records_sent;
    hpack_decoder hp;

    int      client_settings, client_settings_acked;
    int      ping_sent, ping_acked;
    int32_t  conn_window;

    struct {
        uint32_t id;
        char     path[64];
        uint8_t  body[2048];
        size_t   body_len;
        int      req_done;
        int      responded;
        int32_t  window;
        size_t   sent;        // map data sent
        int      ended;
        int      rst_by_client;
    } st[4];
    uint32_t hdr_stream;
    int      goaway_sent, rst_sent;
} server_t;

static server_t S;

static void srv_frame(uint8_t type, uint8_t flags, uint32_t stream,
                      const uint8_t *p, size_t n) {
    uint8_t *o = S.out + S.out_len;
    o[0] = (uint8_t)(n >> 16); o[1] = (uint8_t)(n >> 8); o[2] = (uint8_t)n;
    o[3] = type; o[4] = flags;
    o[5] = (uint8_t)(stream >> 24); o[6] = (uint8_t)(stream >> 16);
    o[7] = (uint8_t)(stream >> 8); o[8] = (uint8_t)stream;
    if (n) memcpy(o + 9, p, n);
    S.out_len += 9 + n;
}

// Cuts pending plaintext into records of random size and seals them.
static void srv_flush(void) {
    size_t pos = 0;
    while (pos < S.out_len) {
        uint8_t rec[TS2021_MAX_FRAME];
        size_t n = S.out_len - pos, rl;
        size_t lim = (size_t)rnd_between(1, (uint32_t)S.record_max);
        if (n > lim) n = lim;
        ts2021_seal(&S.conn, S.out + pos, n, rec, sizeof(rec), &rl);
        S.records_sent++;
        if (S.corrupt_record_at && S.records_sent == S.corrupt_record_at) rec[5] ^= 1;
        pipe_put(&L.to_client, rec, rl);
        pos += n;
    }
    S.out_len = 0;
}

static int find_st(uint32_t id) {
    int i;
    for (i = 0; i < 4; i++) if (S.st[i].id == id) return i;
    return -1;
}

static void on_req_header(void *ctx, const char *n, size_t nl, const char *v, size_t vl) {
    int i = find_st(S.hdr_stream);
    (void)ctx;
    if (i >= 0 && nl == 5 && memcmp(n, ":path", 5) == 0 && vl < sizeof(S.st[i].path)) {
        memcpy(S.st[i].path, v, vl);
        S.st[i].path[vl] = 0;
    }
}

static void srv_headers(uint32_t stream, int end_stream) {
    uint8_t block[128];
    hpack_encoder enc;
    size_t bl;
    uint8_t flags = end_stream ? 0x1 : 0;

    hpack_encoder_init(&enc, block, sizeof(block));
    hpack_encode_header(&enc, ":status", "200");
    hpack_encode_header(&enc, "x-test", "yes");
    hpack_encoder_finish(&enc, &bl);

    if (S.continuation) {
        srv_frame(0x1, flags, stream, block, 1);
        srv_frame(0x9, 0x4, stream, block + 1, bl - 1);
    } else if (S.padded) {
        uint8_t p[256];
        p[0] = 3;
        memcpy(p + 1, block, bl);
        memset(p + 1 + bl, 0, 3);
        srv_frame(0x1, (uint8_t)(flags | 0x4 | 0x8), stream, p, bl + 4);
    } else {
        srv_frame(0x1, (uint8_t)(flags | 0x4), stream, block, bl);
    }
}

static void srv_data(uint32_t stream, const uint8_t *d, size_t n, int end) {
    if (S.padded) {
        uint8_t p[16384 + 8];
        p[0] = 5;
        memcpy(p + 1, d, n);
        memset(p + 1 + n, 0, 5);
        srv_frame(0x0, (uint8_t)((end ? 1 : 0) | 0x8), stream, p, n + 6);
    } else {
        srv_frame(0x0, end ? 1 : 0, stream, d, n);
    }
}

static uint8_t map_byte(size_t off) { return (uint8_t)(off * 7 + 3); }

static void srv_respond(void) {
    int i;
    for (i = 0; i < 4; i++) {
        if (!S.st[i].id || !S.st[i].req_done || S.st[i].ended || S.st[i].rst_by_client) continue;
        if (strcmp(S.st[i].path, "/machine/map") != 0) {
            static const char reply[] = "{\"MachineAuthorized\":true}";
            if (S.st[i].responded) continue;
            srv_headers(S.st[i].id, 0);
            srv_data(S.st[i].id, (const uint8_t *)reply, sizeof(reply) - 1, 1);
            S.conn_window -= (int32_t)(sizeof(reply) - 1 + (S.padded ? 6 : 0));
            S.st[i].responded = 1;
            S.st[i].ended = 1;
            continue;
        }
        if (!S.st[i].responded) { srv_headers(S.st[i].id, 0); S.st[i].responded = 1; }
        // Stream the map as far as flow control allows.
        while (S.st[i].sent < S.map_total && !S.goaway_sent && !S.rst_sent) {
            uint8_t chunk[4000];
            size_t n = S.map_total - S.st[i].sent, j, cost;
            int32_t w = S.conn_window < S.st[i].window ? S.conn_window : S.st[i].window;
            size_t lim = rnd_between(1, (uint32_t)sizeof(chunk));
            if (n > lim) n = lim;
            cost = n + (S.padded ? 6 : 0);
            if ((int32_t)cost > w) break;
            for (j = 0; j < n; j++) chunk[j] = map_byte(S.st[i].sent + j);
            S.st[i].sent += n;
            srv_data(S.st[i].id, chunk, n, S.map_end && S.st[i].sent == S.map_total);
            S.conn_window -= (int32_t)cost;
            S.st[i].window -= (int32_t)cost;
            if (S.map_end && S.st[i].sent == S.map_total) S.st[i].ended = 1;
            if (S.goaway_at && S.st[i].sent >= S.goaway_at) {
                uint8_t g[8] = {0};
                srv_frame(0x7, 0, 0, g, 8);
                S.goaway_sent = 1;
            }
            if (S.rst_map_at && S.st[i].sent >= S.rst_map_at) {
                uint8_t r[4] = {0, 0, 0, 2};
                srv_frame(0x3, 0, S.st[i].id, r, 4);
                S.rst_sent = 1;
                S.st[i].ended = 1;
            }
            if (S.out_len > 40000) break;
        }
    }
}

static void srv_parse(void) {
    size_t pos = 0;
    if (!S.preface_seen) {
        if (S.in_len < 24) return;
        if (memcmp(S.in, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24) != 0) {
            printf("bad preface\n");
            exit(2);
        }
        pos = 24;
        S.preface_seen = 1;
    }
    while (S.in_len - pos >= 9) {
        uint8_t *f = S.in + pos;
        uint32_t len = ((uint32_t)f[0] << 16) | ((uint32_t)f[1] << 8) | f[2];
        uint8_t type = f[3], flags = f[4];
        uint32_t sid = (((uint32_t)f[5] << 24) | ((uint32_t)f[6] << 16) |
                        ((uint32_t)f[7] << 8) | f[8]) & 0x7fffffff;
        uint8_t *p = f + 9;
        int i;
        if (S.in_len - pos < 9 + len) break;

        switch (type) {
        case 0x4:   // SETTINGS
            if (flags & 1) { S.client_settings_acked = 1; break; }
            S.client_settings = 1;
            srv_frame(0x4, 1, 0, NULL, 0);
            if (S.ping && !S.ping_sent) {
                srv_frame(0x6, 0, 0, (const uint8_t *)"pingpong", 8);
                S.ping_sent = 1;
            }
            break;
        case 0x6:   // PING
            if ((flags & 1) && memcmp(p, "pingpong", 8) == 0) S.ping_acked = 1;
            break;
        case 0x8: { // WINDOW_UPDATE
            int32_t inc = (int32_t)((((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
                                     ((uint32_t)p[2] << 8) | p[3]) & 0x7fffffff);
            if (sid == 0) S.conn_window += inc;
            else if ((i = find_st(sid)) >= 0) S.st[i].window += inc;
            break;
        }
        case 0x1:   // HEADERS
            for (i = 0; i < 4 && S.st[i].id; i++) {}
            if (i == 4) { printf("too many streams\n"); exit(2); }
            S.st[i].id = sid;
            S.st[i].window = 65535;
            S.hdr_stream = sid;
            hpack_decode(&S.hp, p, len, on_req_header, NULL);
            if (flags & 1) S.st[i].req_done = 1;
            break;
        case 0x0:   // DATA
            if ((i = find_st(sid)) >= 0) {
                memcpy(S.st[i].body + S.st[i].body_len, p, len);
                S.st[i].body_len += len;
                if (flags & 1) S.st[i].req_done = 1;
            }
            break;
        case 0x3:   // RST_STREAM
            if ((i = find_st(sid)) >= 0) S.st[i].rst_by_client = 1;
            break;
        default:
            break;
        }
        pos += 9 + len;
    }
    memmove(S.in, S.in + pos, S.in_len - pos);
    S.in_len -= pos;
}

static void srv_step(void) {
    pipe_buf *in = &L.to_server;

    if (S.stage == 0) {
        char *head = (char *)in->buf + in->pos;
        size_t n = pipe_avail(in), i, end = 0;
        for (i = 0; i + 4 <= n; i++)
            if (memcmp(head + i, "\r\n\r\n", 4) == 0) { end = i + 4; break; }
        if (!end) return;
        {
            const char *hs = strstr(head, "X-Tailscale-Handshake: ");
            uint8_t init[TS2021_INIT_LEN], h[32], ck[32], key[32], mpub[32];
            uint8_t e_priv[32], e_pub[32], resp[TS2021_RESP_LEN], okm[64];
            char prologue[64];
            int pl;
            in->pos += end;

            if (S.upgrade_status != 101) {
                char r[80];
                int rl = snprintf(r, sizeof(r), "HTTP/1.1 %d Nope\r\n\r\n", S.upgrade_status);
                pipe_put(&L.to_client, (const uint8_t *)r, (size_t)rl);
                S.stage = 2;
                return;
            }
            b64decode(init, hs + 23, 136);

            blake2s(h, 32, kProtocolName, sizeof(kProtocolName) - 1);
            memcpy(ck, h, 32);
            pl = snprintf(prologue, sizeof(prologue), "Tailscale Control Protocol v%u",
                          (unsigned)((init[0] << 8) | init[1]));
            mix_hash(h, (const uint8_t *)prologue, (size_t)pl);
            mix_hash(h, S.static_pub, 32);
            mix_hash(h, init + 5, 32);
            mix_dh(ck, key, S.static_priv, init + 5);
            if (chacha20poly1305_open(mpub, key, kZeroNonce, init + 37, 48, h, 32) != 0) {
                printf("server: machine key did not open\n");
                exit(2);
            }
            mix_hash(h, init + 37, 48);
            mix_dh(ck, key, S.static_priv, mpub);
            if (chacha20poly1305_open(NULL, key, kZeroNonce, init + 85, 16, h, 32) != 0) {
                printf("server: initiation payload did not open\n");
                exit(2);
            }
            mix_hash(h, init + 85, 16);

            {
                static const char up[] = "HTTP/1.1 101 Switching Protocols\r\n"
                                         "Upgrade: tailscale-control-protocol\r\n"
                                         "Connection: upgrade\r\n\r\n";
                pipe_put(&L.to_client, (const uint8_t *)up, sizeof(up) - 1);
            }
            if (S.refuse) {
                static const uint8_t err[] = { TS2021_MSG_ERROR, 0, 4, 'n', 'o', 'p', 'e' };
                pipe_put(&L.to_client, err, sizeof(err));
                S.stage = 2;
                return;
            }

            for (pl = 0; pl < 32; pl++) e_priv[pl] = (uint8_t)rnd();
            x25519_clamp(e_priv);
            x25519_base(e_pub, e_priv);
            resp[0] = TS2021_MSG_RESPONSE;
            resp[1] = 0;
            resp[2] = 48;
            memcpy(resp + 3, e_pub, 32);
            mix_hash(h, e_pub, 32);
            mix_dh(ck, key, e_priv, init + 5);     // ee
            mix_dh(ck, key, e_priv, mpub);         // se
            chacha20poly1305_seal(resp + 35, key, kZeroNonce, NULL, 0, h, 32);
            if (S.corrupt_handshake) resp[40] ^= 1;
            pipe_put(&L.to_client, resp, sizeof(resp));

            hkdf_blake2s(okm, 64, NULL, 0, ck, 32);
            memset(&S.conn, 0, sizeof(S.conn));
            memcpy(S.conn.tx_key, okm + 32, 32);   // responder -> initiator
            memcpy(S.conn.rx_key, okm, 32);
            S.stage = 1;

            if (S.early_payload) {
                static const char js[] = "{\"nodeKeyChallenge\":\"chalpub:00\"}";
                uint8_t e[9 + sizeof(js)];
                memcpy(e, "\xff\xff\xffTS", 5);
                e[5] = 0; e[6] = 0; e[7] = 0; e[8] = (uint8_t)(sizeof(js) - 1);
                memcpy(e + 9, js, sizeof(js) - 1);
                memcpy(S.out + S.out_len, e, 9 + sizeof(js) - 1);
                S.out_len += 9 + sizeof(js) - 1;
            }
            // Server SETTINGS: a small initial window, so flow control matters.
            {
                uint8_t s[6] = { 0, 4, 0, 0, 0x40, 0 };   // INITIAL_WINDOW_SIZE 16384
                srv_frame(0x4, 0, 0, s, 6);
            }
            srv_flush();
        }
    }
    if (S.stage != 1) return;

    // Records from the client.
    for (;;) {
        size_t n = pipe_avail(in), len, pl;
        const uint8_t *r = in->buf + in->pos;
        if (n < 3) break;
        len = ((size_t)r[1] << 8) | r[2];
        if (n < 3 + len) break;
        if (r[0] != TS2021_MSG_RECORD ||
            ts2021_open(&S.conn, r + 3, len, S.in + S.in_len,
                        sizeof(S.in) - S.in_len, &pl) != 0) {
            printf("server: bad record from client\n");
            exit(2);
        }
        S.in_len += pl;
        in->pos += 3 + len;
    }
    srv_parse();
    srv_respond();
    srv_flush();
}

// ------------------------------------------------------------------ client

typedef struct {
    int    ended, status, err, headers;
    size_t got;
    int    mismatch;
    int    cancel_at;       // cancel from inside on_data after this many bytes
    uint32_t id;
    ts_ctl *ctl;
} req_t;

static void c_header(void *ctx, const char *n, size_t nl, const char *v, size_t vl) {
    req_t *r = (req_t *)ctx;
    if (nl == 6 && memcmp(n, "x-test", 6) == 0 && vl == 3 && memcmp(v, "yes", 3) == 0)
        r->headers++;
}
static int c_data_map(void *ctx, const uint8_t *d, size_t n) {
    req_t *r = (req_t *)ctx;
    size_t i;
    for (i = 0; i < n; i++)
        if (d[i] != map_byte(r->got + i)) r->mismatch = 1;
    r->got += n;
    if (r->cancel_at && r->got >= (size_t)r->cancel_at) return 1;
    return 0;
}
static int c_data_any(void *ctx, const uint8_t *d, size_t n) {
    req_t *r = (req_t *)ctx;
    (void)d;
    r->got += n;
    return 0;
}
static void c_end(void *ctx, int status, int err) {
    req_t *r = (req_t *)ctx;
    r->ended++;
    r->status = status;
    r->err = err;
}

static ts_ctl ctl;
static ts_io  io = { link_read, link_write, NULL };
static uint8_t machine_priv[32];

static void setup(uint32_t seed, int max_read, int block_pct) {
    int i;
    uint8_t eph[32];

    rng = seed ? seed : 1;
    memset(&L, 0, sizeof(L));
    memset(&S, 0, sizeof(S));
    L.max_read = max_read;
    L.block_pct = block_pct;
    S.upgrade_status = 101;
    S.record_max = 4000;
    S.conn_window = 65535;
    hpack_decoder_init(&S.hp, 4096);
    for (i = 0; i < 32; i++) {
        S.static_priv[i] = (uint8_t)(i * 3 + 1);
        machine_priv[i] = (uint8_t)(i * 5 + 2);
        eph[i] = (uint8_t)rnd();
    }
    x25519_clamp(S.static_priv);
    x25519_base(S.static_pub, S.static_priv);
    ts_ctl_init(&ctl, &io, "control.test", machine_priv, S.static_pub, eph);
}

// Pumps both sides until cond holds or the connection fails.
static int run(int (*cond)(void *), void *arg, int max_iters) {
    int i, rc = 0;
    for (i = 0; i < max_iters; i++) {
        rc = ts_ctl_pump(&ctl, 2);
        srv_step();
        if (cond && cond(arg)) return 0;
        if (rc < 0) return rc;
    }
    return -999;
}

static int is_ready(void *a) { (void)a; return ts_ctl_ready(&ctl); }
static int req_ended(void *a) { return ((req_t *)a)->ended > 0; }

static h2_stream_cbs cbs_for(req_t *r, int map) {
    h2_stream_cbs cb;
    cb.on_header = c_header;
    cb.on_data = map ? c_data_map : c_data_any;
    cb.on_end = c_end;
    cb.ctx = r;
    return cb;
}

static const char kBody[] = "{\"Version\":142,\"NodeKey\":\"nodekey:00\"}";

// One request, answered.
static int one_request(int map_style) {
    req_t r;
    h2_stream_cbs cb;
    memset(&r, 0, sizeof(r));
    cb = cbs_for(&r, map_style);
    r.id = (uint32_t)ts_ctl_request(&ctl, "/machine/register",
                                    (const uint8_t *)kBody, sizeof(kBody) - 1, &cb);
    if (run(req_ended, &r, 200000) != 0) return 0;
    return r.ended == 1 && r.err == 0 && r.status == 200 && r.headers == 1 &&
           r.got == 26 && S.st[0].body_len == sizeof(kBody) - 1 &&
           memcmp(S.st[0].body, kBody, sizeof(kBody) - 1) == 0 &&
           strcmp(S.st[0].path, "/machine/register") == 0;
}

int main(void) {
    int seed, good;

    printf("handshake and one request, random splits and would-block, 40 seeds\n");
    good = 0;
    for (seed = 1; seed <= 40; seed++) {
        setup((uint32_t)seed * 7919u, 1500, 30);
        if (run(is_ready, NULL, 200000) == 0 && one_request(0)) good++;
    }
    ok(good == 40, "every seed connected and got the whole answer");

    printf("byte at a time, with an early payload\n");
    setup(99, 1, 20);
    S.early_payload = 1;
    ok(run(is_ready, NULL, 400000) == 0, "tunnel up through the early payload");
    ok(one_request(0), "request answered");
    ok(S.client_settings && S.client_settings_acked, "SETTINGS exchanged both ways");

    printf("padding, CONTINUATION, and a server PING\n");
    setup(5, 700, 25);
    S.padded = 1;
    S.ping = 1;
    ok(run(is_ready, NULL, 200000) == 0, "tunnel up");
    ok(one_request(0), "padded answer read correctly");
    {
        int i;
        for (i = 0; i < 20000 && !S.ping_acked; i++) run(NULL, NULL, 1);
    }
    ok(S.ping_acked, "PING acknowledged with its own payload");
    setup(6, 700, 25);
    S.continuation = 1;
    run(is_ready, NULL, 200000);
    ok(one_request(0), "headers split across CONTINUATION decoded");

    printf("a 300 KB long-poll beside a short request (flow control)\n");
    {
        req_t map, reg;
        h2_stream_cbs mcb, rcb;
        setup(77, 1500, 30);
        S.map_total = 300 * 1024;
        S.record_max = 300;          // frames cut across many records
        run(is_ready, NULL, 200000);
        memset(&map, 0, sizeof(map));
        memset(&reg, 0, sizeof(reg));
        mcb = cbs_for(&map, 1);
        rcb = cbs_for(&reg, 0);
        map.id = (uint32_t)ts_ctl_request(&ctl, "/machine/map",
                                          (const uint8_t *)kBody, sizeof(kBody) - 1, &mcb);
        // Let some of the map through, then ask something else beside it.
        while (map.got < 20000 && run(NULL, NULL, 1) == -999) {}
        reg.id = (uint32_t)ts_ctl_request(&ctl, "/machine/register",
                                          (const uint8_t *)kBody, sizeof(kBody) - 1, &rcb);
        ok(reg.id > map.id && map.id > 0, "second stream opened beside the first");
        ok(run(req_ended, &reg, 400000) == 0 && reg.status == 200 && reg.err == 0,
           "the short request finished while the map stayed open");
        ok(map.ended == 0, "the map stream is still open");
        {
            int i;
            for (i = 0; i < 2000000 && map.got < S.map_total; i++)
                if (run(NULL, NULL, 1) != -999) break;
        }
        ok(map.got == S.map_total && !map.mismatch,
           "all 300 KB arrived intact (credit was handed back)");
        ok(map.ended == 0, "and the long-poll is still open");
    }

    printf("cancelling a stream from inside its data callback\n");
    {
        req_t map;
        h2_stream_cbs mcb;
        int i;
        setup(31, 1500, 20);
        S.map_total = 100000;
        run(is_ready, NULL, 200000);
        memset(&map, 0, sizeof(map));
        map.cancel_at = 10000;
        mcb = cbs_for(&map, 1);
        ts_ctl_request(&ctl, "/machine/map", (const uint8_t *)kBody, sizeof(kBody) - 1, &mcb);
        run(req_ended, &map, 400000);
        ok(map.ended == 1 && map.err == H2_ERR_ABORTED, "ended once, as aborted");
        for (i = 0; i < 20000 && !S.st[0].rst_by_client; i++) run(NULL, NULL, 1);
        ok(S.st[0].rst_by_client, "the server was sent RST_STREAM");
    }

    printf("the server resets one stream\n");
    {
        req_t map;
        h2_stream_cbs mcb;
        setup(41, 1500, 20);
        S.map_total = 100000;
        S.rst_map_at = 30000;
        run(is_ready, NULL, 200000);
        memset(&map, 0, sizeof(map));
        mcb = cbs_for(&map, 1);
        ts_ctl_request(&ctl, "/machine/map", (const uint8_t *)kBody, sizeof(kBody) - 1, &mcb);
        run(req_ended, &map, 400000);
        ok(map.ended == 1 && map.err == H2_ERR_RST, "the stream ended as reset");
        ok(ts_ctl_ready(&ctl), "the connection survives it");
    }

    printf("GOAWAY ends the connection and every stream once\n");
    {
        req_t map;
        h2_stream_cbs mcb;
        int rc;
        setup(51, 1500, 20);
        S.map_total = 100000;
        S.goaway_at = 20000;
        run(is_ready, NULL, 200000);
        memset(&map, 0, sizeof(map));
        mcb = cbs_for(&map, 1);
        ts_ctl_request(&ctl, "/machine/map", (const uint8_t *)kBody, sizeof(kBody) - 1, &mcb);
        rc = run(NULL, NULL, 400000);
        ok(rc == TS_CTL_ERR_H2 && ctl.h2_err == H2_ERR_GOAWAY, "pump reports the GOAWAY");
        ok(map.ended == 1 && map.err == H2_ERR_GOAWAY, "the open stream was ended once, as GOAWAY");
        ok(ts_ctl_request(&ctl, "/x", NULL, 0, &mcb) < 0, "no new requests afterwards");
    }

    printf("failures before the tunnel\n");
    setup(61, 1500, 20);
    S.upgrade_status = 404;
    ok(run(is_ready, NULL, 200000) == TS_CTL_ERR_UPGRADE && ctl.http_status == 404,
       "no 101: upgrade error, status kept");
    setup(62, 1500, 20);
    S.refuse = 1;
    ok(run(is_ready, NULL, 200000) == TS_CTL_ERR_REFUSED, "Noise error message: refused");
    setup(63, 1500, 20);
    S.corrupt_handshake = 1;
    ok(run(is_ready, NULL, 200000) == TS_CTL_ERR_HANDSHAKE,
       "response that does not authenticate: handshake error");
    setup(64, 1500, 20);
    S.corrupt_record_at = 1;
    ok(run(is_ready, NULL, 200000) == TS_CTL_ERR_RECORD, "tampered record: record error");
    setup(65, 1500, 0);
    L.closed = 1;
    ok(run(is_ready, NULL, 200000) == TS_CTL_ERR_CLOSED, "server hangs up: closed");

    printf("a request queued before the tunnel is up\n");
    setup(71, 1500, 30);
    ok(one_request(0), "sent once the server's SETTINGS arrived");

    if (fails) {
        printf("\n%d check(s) FAILED\n", fails);
        return 1;
    }
    printf("\nall control connection tests passed\n");
    return 0;
}
