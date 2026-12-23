#include <string.h>
#include <stdio.h>
#include "derp.h"
#include "nacl_box.h"
#include "tscrypto.h"

enum { D_UPGRADE = 0, D_SERVER_KEY, D_SERVER_INFO, D_READY, D_FAILED };

// "DERP" followed by U+1F511 KEY in UTF-8.
static const uint8_t kDerpMagic[DERP_MAGIC_LEN] = {
    0x44, 0x45, 0x52, 0x50, 0xf0, 0x9f, 0x94, 0x91
};

static void put32be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}
static uint32_t get32be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | p[3];
}

static void fail(derp_conn *c, int err) {
    if (c->state == D_FAILED) return;
    c->state = D_FAILED;
    c->err = err;
    c->ready = 0;
}

// ------------------------------------------------------------------ output

// Room for `n` more bytes at the end of the queue, compacting first.
static int tx_room(derp_conn *c, size_t n) {
    if (c->tx_pos > 0) {
        memmove(c->tx, c->tx + c->tx_pos, c->tx_len - c->tx_pos);
        c->tx_len -= c->tx_pos;
        c->tx_pos = 0;
    }
    return c->tx_len + n <= sizeof(c->tx);
}

static int queue_frame(derp_conn *c, uint8_t type,
                       const uint8_t *a, size_t alen,
                       const uint8_t *b, size_t blen) {
    uint8_t *p;
    if (!tx_room(c, DERP_FRAME_HEADER + alen + blen)) return -1;
    p = c->tx + c->tx_len;
    p[0] = type;
    put32be(p + 1, (uint32_t)(alen + blen));
    if (alen) memcpy(p + DERP_FRAME_HEADER, a, alen);
    if (blen) memcpy(p + DERP_FRAME_HEADER + alen, b, blen);
    c->tx_len += DERP_FRAME_HEADER + alen + blen;
    return 0;
}

// 1 when everything queued has been written, 0 when the stream would block,
// -1 on error.
//
// After a write that would block, the next one offers exactly as many bytes,
// even if more have been queued since: mbedTLS has already sealed the first
// lot into a record, and answers the retry with the length it is given then,
// so anything added would be taken for sent and never leave.
static int flush(derp_conn *c) {
    if (c->pong_owed && queue_frame(c, DERP_FRAME_PONG, c->pong_data, 8, NULL, 0) == 0)
        c->pong_owed = 0;
    while (c->tx_pos < c->tx_len) {
        size_t n = c->tx_retry ? c->tx_retry : c->tx_len - c->tx_pos;
        int w = c->io->write(c->io->ctx, c->tx + c->tx_pos, n);
        if (w == TS_IO_WOULDBLOCK || w == 0) { c->tx_retry = n; return 0; }
        if (w < 0) return -1;
        c->tx_retry = 0;
        c->tx_pos += (size_t)w;
    }
    c->tx_pos = c->tx_len = 0;
    return 1;
}

int derp_init(derp_conn *c, ts_io *io, const derp_opts *opts) {
    int len;

    memset(c, 0, sizeof(*c));
    c->io = io;
    if (!opts || !opts->host || !opts->node_priv || !opts->node_pub || !opts->nonce)
        return DERP_ERR_PROTOCOL;
    memcpy(c->node_priv, opts->node_priv, 32);
    memcpy(c->node_pub, opts->node_pub, 32);
    memcpy(c->nonce, opts->nonce, DERP_NONCE_LEN);
    c->preferred = opts->preferred ? 1 : 0;

    // The upgrade must be HTTP/1.1: the relay answers HTTP/2 with 426 and the
    // switch never happens.
    len = snprintf((char *)c->tx, sizeof(c->tx),
                   "GET /derp HTTP/1.1\r\n"
                   "Host: %s\r\n"
                   "Connection: Upgrade\r\n"
                   "Upgrade: DERP\r\n"
                   "User-Agent: tsesp/0.1\r\n"
                   "\r\n", opts->host);
    if (len < 0 || (size_t)len >= sizeof(c->tx)) return DERP_ERR_PROTOCOL;
    c->tx_len = (size_t)len;
    c->state = D_UPGRADE;
    return 0;
}

// ------------------------------------------------------------------- input

static void consume(derp_conn *c, size_t n) {
    memmove(c->rx, c->rx + n, c->rx_len - n);
    c->rx_len -= n;
}

// The server's greeting: magic plus its public key. Our reply says who we
// are, sealed to that key.
static int on_server_key(derp_conn *c, const uint8_t *p, size_t len) {
    char info[96];
    uint8_t sealed[96 + NACL_TAG_LEN];
    int jlen;

    if (len < DERP_MAGIC_LEN + DERP_KEY_LEN || memcmp(p, kDerpMagic, DERP_MAGIC_LEN) != 0)
        return DERP_ERR_PROTOCOL;
    memcpy(c->server_key, p + DERP_MAGIC_LEN, DERP_KEY_LEN);
    if (nacl_box_beforenm(c->shared, c->server_key, c->node_priv) != 0)
        return DERP_ERR_PROTOCOL;

    // CanAckPings has no omitempty in Go, so it is always present; the rest
    // are omitted.
    jlen = snprintf(info, sizeof(info),
                    "{\"version\":%d,\"CanAckPings\":true}", DERP_PROTOCOL_VERSION);
    if (jlen < 0 || (size_t)jlen > sizeof(info)) return DERP_ERR_PROTOCOL;
    nacl_secretbox(sealed, (const uint8_t *)info, (size_t)jlen, c->nonce, c->shared);
    {
        uint8_t head[32 + DERP_NONCE_LEN];
        memcpy(head, c->node_pub, 32);
        memcpy(head + 32, c->nonce, DERP_NONCE_LEN);
        if (queue_frame(c, DERP_FRAME_CLIENT_INFO, head, sizeof(head),
                        sealed, (size_t)jlen + NACL_TAG_LEN) != 0)
            return DERP_ERR_PROTOCOL;
    }
    c->state = D_SERVER_INFO;
    return 0;
}

// The server's reply proves it holds the private key it greeted us with.
static int on_server_info(derp_conn *c, const uint8_t *p, size_t len) {
    uint8_t plain[256];
    size_t clen;

    if (len < DERP_NONCE_LEN + NACL_TAG_LEN) return DERP_ERR_AUTH;
    clen = len - DERP_NONCE_LEN;
    if (clen - NACL_TAG_LEN > sizeof(plain)) return DERP_ERR_AUTH;
    if (nacl_secretbox_open(plain, p + DERP_NONCE_LEN, clen, p, c->shared) != 0)
        return DERP_ERR_AUTH;
    c->server_version = DERP_PROTOCOL_VERSION;
    c->ready = 1;
    c->state = D_READY;
    if (c->preferred) {
        uint8_t v = 1;
        queue_frame(c, DERP_FRAME_NOTE_PREFERRED, &v, 1, NULL, 0);
    }
    return 0;
}

static int on_frame(derp_conn *c, uint8_t type, uint8_t *p, size_t len,
                    derp_packet_cb cb, void *ctx) {
    c->frames++;
    switch (c->state) {
    case D_SERVER_KEY:
        if (type != DERP_FRAME_SERVER_KEY) return DERP_ERR_PROTOCOL;
        return on_server_key(c, p, len);

    case D_SERVER_INFO:
        if (type == DERP_FRAME_SERVER_INFO) return on_server_info(c, p, len);
        if (type == DERP_FRAME_HEALTH || type == DERP_FRAME_KEEPALIVE) return 0;
        return DERP_ERR_PROTOCOL;

    default:
        break;
    }

    switch (type) {
    case DERP_FRAME_RECV_PACKET:
        if (len < 32) return 0;      // not something we can use
        c->received++;
        if (cb) cb(ctx, p, p + 32, len - 32);
        return 0;
    case DERP_FRAME_PING:
        // Answering keeps the server from deciding we are gone.
        c->pings++;
        if (len == 8) {
            memcpy(c->pong_data, p, 8);
            c->pong_owed = 1;
        }
        return 0;
    case DERP_FRAME_KEEPALIVE:
        c->keepalives++;
        return 0;
    case DERP_FRAME_PEER_GONE:
        c->peer_gone++;
        return 0;
    default:
        // Health, restarting, peer-present and anything added later: the
        // protocol is explicitly forward-compatible.
        return 0;
    }
}

// Handles one unit of buffered input. 1 if it consumed something, 0 if more
// bytes are needed, a DERP_ERR_* code on failure.
static int process(derp_conn *c, derp_packet_cb cb, void *ctx) {
    uint32_t flen;
    int rc;

    if (c->skip_left) {
        size_t n = c->rx_len < c->skip_left ? c->rx_len : c->skip_left;
        if (n == 0) return 0;
        consume(c, n);
        c->skip_left -= (uint32_t)n;
        return 1;
    }

    if (c->state == D_UPGRADE) {
        size_t i;
        for (i = 0; i + 4 <= c->rx_len; i++) {
            if (memcmp(c->rx + i, "\r\n\r\n", 4) == 0) {
                if (c->rx_len < 12 || memcmp(c->rx, "HTTP/1.1 101", 12) != 0)
                    return DERP_ERR_UPGRADE;
                consume(c, i + 4);
                c->state = D_SERVER_KEY;
                return 1;
            }
        }
        return c->rx_len == sizeof(c->rx) ? DERP_ERR_UPGRADE : 0;
    }

    if (c->rx_len < DERP_FRAME_HEADER) return 0;
    flen = get32be(c->rx + 1);
    if (flen > DERP_MAX_FRAME) {
        // Too big to keep: count it as seen and drop it as it streams past.
        c->frames++;
        c->skip_left = flen;
        consume(c, DERP_FRAME_HEADER);
        return 1;
    }
    if (c->rx_len < DERP_FRAME_HEADER + flen) return 0;
    rc = on_frame(c, c->rx[0], c->rx + DERP_FRAME_HEADER, flen, cb, ctx);
    if (rc) return rc;
    consume(c, DERP_FRAME_HEADER + flen);
    return 1;
}

int derp_pump(derp_conn *c, derp_packet_cb cb, void *ctx, unsigned max_frames) {
    unsigned done = 0;
    int r;

    if (c->state == D_FAILED) return c->err;

    r = flush(c);
    if (r < 0) { fail(c, DERP_ERR_IO); return c->err; }

    while (done < max_frames) {
        r = process(c, cb, ctx);
        if (r < 0) { fail(c, r); return c->err; }
        // The callback may have queued a reply, and that write failed.
        if (c->state == D_FAILED) return c->err;
        if (r == 0) break;
        done++;
    }
    if (done) {
        // Answers and the handshake reply go out without waiting for the
        // next call.
        if (flush(c) < 0) { fail(c, DERP_ERR_IO); return c->err; }
        return 1;
    }

    r = c->io->read(c->io->ctx, c->rx + c->rx_len, sizeof(c->rx) - c->rx_len);
    if (r == TS_IO_WOULDBLOCK) return 0;
    if (r == 0) { fail(c, DERP_ERR_CLOSED); return c->err; }
    if (r < 0) { fail(c, DERP_ERR_IO); return c->err; }
    c->rx_len += (size_t)r;
    return 1;
}

int derp_ready(const derp_conn *c) { return c->ready && c->state == D_READY; }

int derp_buffered(const derp_conn *c) {
    if (c->state == D_FAILED) return 0;
    if (c->skip_left) return c->rx_len > 0;
    if (c->state == D_UPGRADE) return 0;
    return c->rx_len >= DERP_FRAME_HEADER &&
           (get32be(c->rx + 1) > DERP_MAX_FRAME ||
            c->rx_len >= DERP_FRAME_HEADER + get32be(c->rx + 1));
}

int derp_wants_write(const derp_conn *c) {
    return c->state != D_FAILED && (c->tx_pos < c->tx_len || c->pong_owed);
}

int derp_queue(derp_conn *c, const uint8_t dst_node_pub[32],
               const uint8_t *pkt, size_t len) {
    if (!derp_ready(c) || len + 32 > DERP_MAX_FRAME) return -1;
    // Packets are left to gather until the next pump, but a burst larger than
    // the queue goes to the stream now rather than being dropped.
    if (!tx_room(c, DERP_FRAME_HEADER + 32 + len) && flush(c) < 0) {
        fail(c, DERP_ERR_IO);
        return -1;
    }
    if (queue_frame(c, DERP_FRAME_SEND_PACKET, dst_node_pub, 32, pkt, len) != 0) {
        c->dropped++;
        return -1;
    }
    c->sent++;
    return 0;
}

// --------------------------------------------------------------- blocking

static int drain(derp_conn *c);

int derp_connect(derp_conn *c, ts_io *io, const derp_opts *opts) {
    int rc = derp_init(c, io, opts);
    if (rc) return -1;
    while (!derp_ready(c)) {
        rc = derp_pump(c, NULL, NULL, 1);
        if (rc >= 0) continue;
        if (rc == DERP_ERR_AUTH) return -3;
        if (rc == DERP_ERR_PROTOCOL || rc == DERP_ERR_UPGRADE) return -2;
        return -1;
    }
    // NotePreferred was queued with the handshake; make sure it left.
    return drain(c) == 0 ? 0 : -1;
}

static int drain(derp_conn *c) {
    while (derp_wants_write(c)) {
        int r = flush(c);
        if (r < 0) { fail(c, DERP_ERR_IO); return -1; }
    }
    return 0;
}

int derp_send(derp_conn *c, const uint8_t dst_node_pub[32],
              const uint8_t *pkt, size_t len) {
    if (derp_queue(c, dst_node_pub, pkt, len) != 0) return -1;
    return drain(c);
}

int derp_note_preferred(derp_conn *c, int preferred) {
    uint8_t v = preferred ? 1 : 0;
    if (!derp_ready(c)) return -1;
    if (queue_frame(c, DERP_FRAME_NOTE_PREFERRED, &v, 1, NULL, 0) != 0) return -1;
    return drain(c);
}

typedef struct {
    uint8_t *src, *buf;
    size_t   cap, *len;
    int      got;
} recv_ctx;

static void recv_one(void *ctx, const uint8_t src[32], uint8_t *pkt, size_t len) {
    recv_ctx *r = (recv_ctx *)ctx;
    if (r->got || len > r->cap) return;
    memcpy(r->src, src, 32);
    memcpy(r->buf, pkt, len);
    *r->len = len;
    r->got = 1;
}

int derp_recv(derp_conn *c, uint8_t src_node_pub[32],
              uint8_t *buf, size_t cap, size_t *len) {
    recv_ctx r;
    uint32_t before = c->frames;

    if (!derp_ready(c)) return -1;
    r.src = src_node_pub;
    r.buf = buf;
    r.cap = cap;
    r.len = len;
    r.got = 0;
    while (c->frames == before) {
        if (derp_pump(c, recv_one, &r, 1) < 0) return -1;
    }
    // A ping's answer is owed; send it now rather than at the next call.
    if (drain(c) < 0) return -1;
    return r.got;
}
