// The non-blocking DERP client against a fake relay: the HTTP upgrade, the
// key exchange, relayed packets both ways, pings, oversized frames, and a
// full send queue - through a pipe that would-blocks at random and splits
// everything differently on every run.
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "derp.h"
#include "nacl_box.h"
#include "tscrypto.h"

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

#define PIPE_CAP (64 * 1024)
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

static struct {
    pipe_buf to_client, to_server;
    int max_read, block_pct, closed;
    int write_room;          // < 0: the stream takes nothing
    int broken;              // writes fail
    // Behaves as mbedTLS does: a write that would block has already put its
    // bytes in a record, and the next write sends that record and answers
    // with whatever length it was given.
    int tls;
    uint8_t rec[DERP_TX_BUF];
    size_t rec_len;
    int mismatched;          // retries that offered another length
} L;

static int link_read(void *ctx, uint8_t *buf, size_t len) {
    size_t n = L.to_client.len - L.to_client.pos;
    (void)ctx;
    if ((int)(rnd() % 100) < L.block_pct) return TS_IO_WOULDBLOCK;
    if (n == 0) return L.closed ? 0 : TS_IO_WOULDBLOCK;
    if (n > len) n = len;
    if (n > (size_t)L.max_read) n = 1 + rnd() % (uint32_t)L.max_read;
    memcpy(buf, L.to_client.buf + L.to_client.pos, n);
    L.to_client.pos += n;
    return (int)n;
}

static int link_write(void *ctx, const uint8_t *buf, size_t len) {
    size_t n;
    (void)ctx;
    if (L.broken) return TS_IO_ERROR;
    if (L.tls) {
        int blocked = L.write_room < 0 || (int)(rnd() % 100) < L.block_pct;
        if (!L.rec_len) {
            memcpy(L.rec, buf, len);
            L.rec_len = len;
        } else if (L.rec_len != len) {
            L.mismatched++;
        }
        if (blocked) return TS_IO_WOULDBLOCK;
        pipe_put(&L.to_server, L.rec, L.rec_len);
        L.rec_len = 0;
        return (int)len;
    }
    if ((int)(rnd() % 100) < L.block_pct) return TS_IO_WOULDBLOCK;
    if (L.write_room < 0) return TS_IO_WOULDBLOCK;
    n = 1 + rnd() % (uint32_t)len;
    pipe_put(&L.to_server, buf, n);
    return (int)n;
}

// ------------------------------------------------------------ fake relay

static const uint8_t kMagic[8] = { 0x44, 0x45, 0x52, 0x50, 0xf0, 0x9f, 0x94, 0x91 };

static struct {
    int stage;                 // 0 head, 1 frames
    int bad_magic, bad_info, upgrade_status;
    uint8_t priv[32], pub[32], shared[32];
    uint8_t client_pub[32], client_nonce[24];
    int client_info_ok, preferred_seen;
    int pongs;
    uint8_t pong[8];
    int packets;               // SEND_PACKETs received
    uint8_t last_dst[32];
    size_t last_len;
    int echo;                  // send each packet back as RECV_PACKET
} R;

static void relay_frame(uint8_t type, const uint8_t *a, size_t alen,
                        const uint8_t *b, size_t blen) {
    uint8_t h[5];
    uint32_t n = (uint32_t)(alen + blen);
    h[0] = type;
    h[1] = (uint8_t)(n >> 24); h[2] = (uint8_t)(n >> 16);
    h[3] = (uint8_t)(n >> 8);  h[4] = (uint8_t)n;
    pipe_put(&L.to_client, h, 5);
    if (alen) pipe_put(&L.to_client, a, alen);
    if (blen) pipe_put(&L.to_client, b, blen);
}

static void relay_step(void) {
    pipe_buf *in = &L.to_server;

    if (R.stage == 0) {
        size_t n = in->len - in->pos, i;
        for (i = 0; i + 4 <= n; i++) {
            if (memcmp(in->buf + in->pos + i, "\r\n\r\n", 4) == 0) {
                char r[64];
                int rl = snprintf(r, sizeof(r), "HTTP/1.1 %d Switching Protocols\r\n\r\n",
                                  R.upgrade_status);
                in->pos += i + 4;
                pipe_put(&L.to_client, (const uint8_t *)r, (size_t)rl);
                if (R.upgrade_status != 101) { R.stage = 2; return; }
                {
                    uint8_t g[8 + 32];
                    memcpy(g, kMagic, 8);
                    if (R.bad_magic) g[0] ^= 1;
                    memcpy(g + 8, R.pub, 32);
                    relay_frame(0x01, g, sizeof(g), NULL, 0);
                }
                R.stage = 1;
                break;
            }
        }
        if (R.stage != 1) return;
    }
    if (R.stage != 1) return;

    for (;;) {
        size_t n = in->len - in->pos;
        const uint8_t *f = in->buf + in->pos;
        uint32_t flen;
        if (n < 5) break;
        flen = ((uint32_t)f[1] << 24) | ((uint32_t)f[2] << 16) | ((uint32_t)f[3] << 8) | f[4];
        if (n < 5 + flen) break;
        switch (f[0]) {
        case 0x02: {    // ClientInfo
            uint8_t plain[128];
            memcpy(R.client_pub, f + 5, 32);
            memcpy(R.client_nonce, f + 5 + 32, 24);
            nacl_box_beforenm(R.shared, R.client_pub, R.priv);
            if (nacl_secretbox_open(plain, f + 5 + 56, flen - 56, R.client_nonce, R.shared) == 0 &&
                memcmp(plain, "{\"version\":2,\"CanAckPings\":true}", 32) == 0)
                R.client_info_ok = 1;
            {
                static const char js[] = "{}";
                uint8_t nonce[24], sealed[2 + 16];
                memset(nonce, 7, sizeof(nonce));
                nacl_secretbox(sealed, (const uint8_t *)js, 2, nonce, R.shared);
                if (R.bad_info) sealed[3] ^= 1;
                relay_frame(0x03, nonce, 24, sealed, sizeof(sealed));
            }
            break;
        }
        case 0x07:      // NotePreferred
            if (flen == 1 && f[5] == 1) R.preferred_seen = 1;
            break;
        case 0x13:      // Pong
            if (flen == 8) { memcpy(R.pong, f + 5, 8); R.pongs++; }
            break;
        case 0x04:      // SendPacket
            R.packets++;
            memcpy(R.last_dst, f + 5, 32);
            R.last_len = flen - 32;
            if (R.echo) relay_frame(0x05, R.client_pub, 32, f + 5 + 32, flen - 32);
            break;
        default:
            break;
        }
        in->pos += 5 + flen;
    }
}

// ----------------------------------------------------------------- client

static derp_conn C;
static ts_io io = { link_read, link_write, NULL };
static uint8_t node_priv[32], node_pub[32], nonce[24];

static struct {
    int n;
    uint8_t src[32];
    uint8_t data[2048];
    size_t len;
    int bad;
} got;

static void on_packet(void *ctx, const uint8_t src[32], uint8_t *pkt, size_t len) {
    (void)ctx;
    got.n++;
    memcpy(got.src, src, 32);
    if (len <= sizeof(got.data)) { memcpy(got.data, pkt, len); got.len = len; }
    pkt[0] ^= 0xff;            // the callee may write the buffer
}

static void setup(uint32_t seed, int max_read, int block_pct) {
    derp_opts o;
    int i;
    rng = seed;
    memset(&L, 0, sizeof(L));
    memset(&R, 0, sizeof(R));
    memset(&got, 0, sizeof(got));
    L.max_read = max_read;
    L.block_pct = block_pct;
    R.upgrade_status = 101;
    for (i = 0; i < 32; i++) {
        R.priv[i] = (uint8_t)(i + 9);
        node_priv[i] = (uint8_t)(i * 3 + 4);
    }
    for (i = 0; i < 24; i++) nonce[i] = (uint8_t)rnd();
    x25519_clamp(R.priv);
    x25519_base(R.pub, R.priv);
    x25519_clamp(node_priv);
    x25519_base(node_pub, node_priv);
    memset(&o, 0, sizeof(o));
    o.host = "derp.test";
    o.node_priv = node_priv;
    o.node_pub = node_pub;
    o.nonce = nonce;
    o.preferred = 1;
    derp_init(&C, &io, &o);
}

static int run_until(int (*cond)(void), int iters) {
    int i, rc = 0;
    for (i = 0; i < iters; i++) {
        rc = derp_pump(&C, on_packet, NULL, 2);
        relay_step();
        if (cond && cond()) return 0;
        if (rc < 0) return rc;
    }
    return -999;
}

static int is_ready(void) { return derp_ready(&C); }
static int packet_in(void) { return got.n > 0; }
static int pong_back(void) { return R.pongs > 0; }

int main(void) {
    int seed, good = 0;

    printf("handshake, random splits and would-block, 40 seeds\n");
    for (seed = 1; seed <= 40; seed++) {
        setup((uint32_t)seed * 2654435761u | 1, 300, 30);
        if (run_until(is_ready, 100000) == 0 && R.client_info_ok) good++;
    }
    ok(good == 40, "every seed authenticated the server and was accepted");
    {
        int i;
        for (i = 0; i < 10000 && !R.preferred_seen; i++) run_until(NULL, 1);
    }
    ok(R.preferred_seen, "NotePreferred followed the handshake");
    ok(memcmp(R.client_nonce, nonce, 24) == 0, "ClientInfo was sealed with the caller's nonce");

    printf("packets both ways, byte at a time\n");
    setup(7, 1, 25);
    R.echo = 1;
    run_until(is_ready, 200000);
    {
        uint8_t dst[32], pkt[1300];
        int i;
        memset(dst, 0xab, 32);
        for (i = 0; i < (int)sizeof(pkt); i++) pkt[i] = (uint8_t)(i * 13);
        ok(derp_queue(&C, dst, pkt, sizeof(pkt)) == 0, "a 1300-byte packet queued");
        ok(run_until(packet_in, 400000) == 0, "it came back through the relay");
        ok(R.packets == 1 && memcmp(R.last_dst, dst, 32) == 0 && R.last_len == sizeof(pkt),
           "the relay saw it addressed to the right peer");
        ok(got.len == sizeof(pkt) && memcmp(got.data, pkt, sizeof(pkt)) == 0 &&
           memcmp(got.src, node_pub, 32) == 0, "same bytes, from the right source");
    }

    printf("housekeeping\n");
    setup(11, 500, 20);
    run_until(is_ready, 100000);
    relay_frame(0x12, (const uint8_t *)"12345678", 8, NULL, 0);    // ping
    ok(run_until(pong_back, 100000) == 0 && memcmp(R.pong, "12345678", 8) == 0,
       "a ping is answered with its own payload");
    {
        static uint8_t big[5000];
        uint8_t src[32];
        memset(src, 0x11, 32);
        relay_frame(0x05, src, 32, big, sizeof(big));                 // too big to keep
        relay_frame(0x06, NULL, 0, NULL, 0);                          // keepalive
        relay_frame(0x05, src, 32, (const uint8_t *)"after", 5);      // then a real one
        ok(run_until(packet_in, 200000) == 0 && got.n == 1 && got.len == 5 &&
           memcmp(got.data, "after", 5) == 0,
           "an oversized frame is skipped and the next packet still arrives");
        ok(C.keepalives == 1, "the keepalive was counted");
    }

    printf("a full send queue drops instead of blocking\n");
    setup(13, 500, 0);
    run_until(is_ready, 100000);
    {
        uint8_t dst[32], pkt[1200];
        int i, queued = 0;
        memset(dst, 1, 32);
        memset(pkt, 2, sizeof(pkt));
        L.write_room = -1;                       // the stream takes nothing
        for (i = 0; i < 10; i++) if (derp_queue(&C, dst, pkt, sizeof(pkt)) == 0) queued++;
        ok(queued >= 2 && queued < 10 && C.dropped == (uint32_t)(10 - queued),
           "some fit, the rest were counted as dropped");
        ok(derp_pump(&C, on_packet, NULL, 2) >= 0, "and the connection is still fine");
        L.write_room = 0;
        for (i = 0; i < 1000 && R.packets < queued; i++) run_until(NULL, 1);
        ok(R.packets == queued, "the queued ones went out once the stream drained");
    }

    printf("a burst larger than the queue, with nothing pumping in between\n");
    setup(14, 500, 0);
    run_until(is_ready, 100000);
    {
        uint8_t dst[32], pkt[1312];              // a full tunnel packet, sealed
        int i, queued = 0;
        memset(dst, 1, 32);
        memset(pkt, 2, sizeof(pkt));
        for (i = 0; i < 32; i++) if (derp_queue(&C, dst, pkt, sizeof(pkt)) == 0) queued++;
        ok(queued == 32 && C.dropped == 0, "32 packets all queue while the stream takes them");
        for (i = 0; i < 1000 && R.packets < queued; i++) run_until(NULL, 1);
        ok(R.packets == 32 && R.last_len == sizeof(pkt), "and all reach the relay");
        L.broken = 1;
        for (i = 0; i < 32 && derp_queue(&C, dst, pkt, sizeof(pkt)) == 0; i++) { }
        ok(i < 32 && !derp_ready(&C) && derp_pump(&C, on_packet, NULL, 2) == DERP_ERR_IO,
           "a write that fails while queueing is reported by the next pump");
    }

    printf("a TLS stream that must be offered the same bytes again\n");
    for (good = 0, seed = 1; seed <= 40; seed++) {
        uint8_t dst[32], pkt[700];
        int i, queued = 0;
        setup((uint32_t)seed * 2654435761u | 1, 300, 60);
        L.tls = 1;
        if (run_until(is_ready, 100000) != 0) continue;
        memset(dst, 1, 32);
        memset(pkt, 2, sizeof(pkt));
        for (i = 0; i < 200; i++) {
            if (derp_queue(&C, dst, pkt, 1 + rnd() % sizeof(pkt)) == 0) queued++;
            if (rnd() % 3 == 0) run_until(NULL, 1);
        }
        for (i = 0; i < 1000 && derp_wants_write(&C); i++) run_until(NULL, 1);
        run_until(NULL, 1);
        if (!L.mismatched && R.packets == queued && C.sent == (uint32_t)queued) good++;
    }
    ok(good == 40, "every packet counted as sent arrived, 40 seeds");

    printf("failures\n");
    setup(17, 300, 20);
    R.upgrade_status = 426;
    ok(run_until(is_ready, 100000) == DERP_ERR_UPGRADE, "no 101: upgrade error");
    setup(18, 300, 20);
    R.bad_magic = 1;
    ok(run_until(is_ready, 100000) == DERP_ERR_PROTOCOL, "wrong greeting: protocol error");
    setup(19, 300, 20);
    R.bad_info = 1;
    ok(run_until(is_ready, 100000) == DERP_ERR_AUTH, "ServerInfo that does not open: auth error");
    setup(20, 300, 0);
    L.closed = 1;
    ok(run_until(is_ready, 100000) == DERP_ERR_CLOSED, "relay hangs up: closed");
    ok(derp_queue(&C, node_pub, (const uint8_t *)"x", 1) == -1, "nothing queues on a dead link");

    if (fails) {
        printf("\n%d check(s) FAILED\n", fails);
        return 1;
    }
    printf("\nall relay tests passed\n");
    return 0;
}
