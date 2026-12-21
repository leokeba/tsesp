#include <string.h>
#include <stdio.h>
#include "ts_ctl.h"

enum { CTL_UPGRADE = 0, CTL_HANDSHAKE, CTL_RECORDS, CTL_FAILED };
enum { EARLY_HEADER = 0, EARLY_SKIP, EARLY_DONE };

// Right after the handshake the server sends either an HTTP/2 SETTINGS frame
// or a 9-byte early-payload header: the 5-byte magic, then a big-endian
// length, then that much JSON. Both start with 9 bytes, so the first 9 bytes
// of plaintext decide. Nothing in the early payload is used yet (it carries
// a node-key challenge for a signing scheme this client does not implement),
// so it is skipped by its length rather than parsed.
#define EARLY_MAGIC "\xff\xff\xffTS"
#define EARLY_MAGIC_LEN 5

static void fail(ts_ctl *c, int err) {
    if (c->state == CTL_FAILED) return;
    c->state = CTL_FAILED;
    c->err = err;
    h2_fail(&c->h2, H2_ERR_IO);
}

int ts_ctl_init(ts_ctl *c, ts_io *io, const char *host,
                const uint8_t machine_priv[32],
                const uint8_t control_pub[32],
                const uint8_t eph_priv[32]) {
    uint8_t init[TS2021_INIT_LEN];
    char b64[((TS2021_INIT_LEN + 2) / 3) * 4 + 1];
    int n;

    memset(c, 0, sizeof(*c));
    c->io = io;
    h2_init(&c->h2, host);

    if (ts2021_handshake_start(&c->hs, machine_priv, control_pub,
                               TS2021_PROTOCOL_VERSION, eph_priv, init) != 0)
        return -1;
    if (ts2021_base64(b64, sizeof(b64), init, sizeof(init)) == 0) return -1;

    n = snprintf((char *)c->tx, sizeof(c->tx),
                 "POST /ts2021 HTTP/1.1\r\n"
                 "Host: %s\r\n"
                 "Upgrade: tailscale-control-protocol\r\n"
                 "Connection: upgrade\r\n"
                 "X-Tailscale-Handshake: %s\r\n"
                 "Content-Length: 0\r\n"
                 "\r\n", host, b64);
    if (n < 0 || (size_t)n >= sizeof(c->tx)) return -1;
    c->tx_len = (size_t)n;
    c->state = CTL_UPGRADE;
    return 0;
}

int ts_ctl_ready(const ts_ctl *c) {
    return c->state == CTL_RECORDS && h2_ready(&c->h2);
}

int ts_ctl_wants_write(const ts_ctl *c) {
    if (c->state == CTL_FAILED) return 0;
    if (c->tx_pos < c->tx_len) return 1;
    return c->state == CTL_RECORDS && h2_has_output(&c->h2);
}

int ts_ctl_request(ts_ctl *c, const char *path, const uint8_t *body,
                   size_t len, const h2_stream_cbs *cb) {
    if (c->state == CTL_FAILED) return H2_ERR_IO;
    return h2_open(&c->h2, "POST", path, "application/json", body, len, cb);
}

void ts_ctl_cancel(ts_ctl *c, uint32_t id) { h2_cancel(&c->h2, id); }

void ts_ctl_close(ts_ctl *c) { fail(c, TS_CTL_ERR_CLOSED); }

// ------------------------------------------------------------------ output

// Writes what the stream will take. 1 when the buffer is empty, 0 when the
// stream would block, -1 on error.
static int flush(ts_ctl *c) {
    while (c->tx_pos < c->tx_len) {
        int w = c->io->write(c->io->ctx, c->tx + c->tx_pos, c->tx_len - c->tx_pos);
        if (w == TS_IO_WOULDBLOCK || w == 0) return 0;
        if (w < 0) return -1;
        c->tx_pos += (size_t)w;
    }
    c->tx_pos = c->tx_len = 0;
    return 1;
}

// Fills the empty send buffer with one record of whatever HTTP/2 has due,
// sealed in place. Returns 1 if it produced a record.
static int produce(ts_ctl *c) {
    size_t n, frame_len;

    if (c->state != CTL_RECORDS || !h2_has_output(&c->h2)) return 0;
    n = h2_output(&c->h2, c->tx + TS2021_HEADER_LEN, TS2021_MAX_PLAINTEXT);
    if (n == 0) return 0;
    if (ts2021_seal(&c->conn, c->tx + TS2021_HEADER_LEN, n,
                    c->tx, sizeof(c->tx), &frame_len) != 0) {
        fail(c, TS_CTL_ERR_RECORD);
        return 0;
    }
    c->tx_len = frame_len;
    c->tx_pos = 0;
    return 1;
}

// ------------------------------------------------------------------- input

static void consume(ts_ctl *c, size_t n) {
    memmove(c->rx, c->rx + n, c->rx_len - n);
    c->rx_len -= n;
}

static int h2_in(ts_ctl *c, const uint8_t *p, size_t n) {
    int rc = h2_input(&c->h2, p, n);
    if (rc) {
        c->h2_err = rc;
        fail(c, TS_CTL_ERR_H2);
        return -1;
    }
    return 0;
}

static int plaintext(ts_ctl *c, const uint8_t *p, size_t n) {
    while (n > 0 && c->state != CTL_FAILED) {
        if (c->early_state == EARLY_HEADER) {
            while (n && c->early_have < sizeof(c->early_hdr)) {
                c->early_hdr[c->early_have++] = *p++;
                n--;
            }
            if (c->early_have < sizeof(c->early_hdr)) return 0;
            if (memcmp(c->early_hdr, EARLY_MAGIC, EARLY_MAGIC_LEN) == 0) {
                c->early_left = ((uint32_t)c->early_hdr[5] << 24) |
                                ((uint32_t)c->early_hdr[6] << 16) |
                                ((uint32_t)c->early_hdr[7] << 8) | c->early_hdr[8];
                c->early_state = c->early_left ? EARLY_SKIP : EARLY_DONE;
            } else {
                c->early_state = EARLY_DONE;
                if (h2_in(c, c->early_hdr, sizeof(c->early_hdr)) != 0) return -1;
            }
        } else if (c->early_state == EARLY_SKIP) {
            size_t take = n < c->early_left ? n : c->early_left;
            p += take;
            n -= take;
            c->early_left -= (uint32_t)take;
            if (c->early_left == 0) c->early_state = EARLY_DONE;
        } else {
            return h2_in(c, p, n);
        }
    }
    return c->state == CTL_FAILED ? -1 : 0;
}

// Handles one unit of buffered input: the upgrade response head, the
// handshake response, or one record. Returns 1 if it consumed something,
// 0 if more bytes are needed, -1 once failed.
static int process(ts_ctl *c) {
    switch (c->state) {
    case CTL_UPGRADE: {
        size_t i;
        for (i = 0; i + 4 <= c->rx_len; i++) {
            if (memcmp(c->rx + i, "\r\n\r\n", 4) == 0) {
                if (c->rx_len >= 12 && memcmp(c->rx, "HTTP/1.", 7) == 0) {
                    unsigned st = 0;
                    if (sscanf((const char *)c->rx + 9, "%3u", &st) == 1)
                        c->http_status = (int)st;
                }
                if (c->http_status != 101) { fail(c, TS_CTL_ERR_UPGRADE); return -1; }
                consume(c, i + 4);
                c->state = CTL_HANDSHAKE;
                return 1;
            }
        }
        if (c->rx_len == sizeof(c->rx)) { fail(c, TS_CTL_ERR_UPGRADE); return -1; }
        return 0;
    }

    case CTL_HANDSHAKE: {
        ts2021_conn conn;
        if (c->rx_len >= 1 && c->rx[0] == TS2021_MSG_ERROR) {
            fail(c, TS_CTL_ERR_REFUSED);
            return -1;
        }
        if (c->rx_len < TS2021_RESP_LEN) return 0;
        if (ts2021_handshake_finish(&c->hs, c->rx, &conn) != 0) {
            fail(c, TS_CTL_ERR_HANDSHAKE);
            return -1;
        }
        c->conn = conn;
        memset(&c->hs, 0, sizeof(c->hs));
        consume(c, TS2021_RESP_LEN);
        c->state = CTL_RECORDS;
        return 1;
    }

    case CTL_RECORDS: {
        size_t len, plain_len;
        if (c->rx_len < TS2021_HEADER_LEN) return 0;
        len = ((size_t)c->rx[1] << 8) | c->rx[2];
        if (c->rx[0] == TS2021_MSG_ERROR) { fail(c, TS_CTL_ERR_REFUSED); return -1; }
        if (c->rx[0] != TS2021_MSG_RECORD || len < 16 || len > TS2021_MAX_CIPHER) {
            fail(c, TS_CTL_ERR_RECORD);
            return -1;
        }
        if (c->rx_len < TS2021_HEADER_LEN + len) return 0;
        // Decrypted in place: the open authenticates before it writes.
        if (ts2021_open(&c->conn, c->rx + TS2021_HEADER_LEN, len,
                        c->rx + TS2021_HEADER_LEN, len, &plain_len) != 0) {
            fail(c, TS_CTL_ERR_RECORD);
            return -1;
        }
        if (plaintext(c, c->rx + TS2021_HEADER_LEN, plain_len) != 0) return -1;
        consume(c, TS2021_HEADER_LEN + len);
        return 1;
    }

    default:
        return -1;
    }
}

int ts_ctl_pump(ts_ctl *c, unsigned max_records) {
    unsigned done = 0;
    int r;

    if (c->state == CTL_FAILED) return c->err;

    // Out first: everything due, as far as the stream will take it.
    for (;;) {
        r = flush(c);
        if (r < 0) { fail(c, TS_CTL_ERR_IO); return c->err; }
        if (r == 0 || !produce(c)) break;
    }
    if (c->state == CTL_FAILED) return c->err;

    // Then whatever is already buffered.
    while (done < max_records) {
        r = process(c);
        if (r < 0) return c->err;
        if (r == 0) break;
        done++;
    }
    if (done) return 1;

    // Nothing complete is buffered: one read. A full buffer always holds a
    // complete record (one fits exactly), so it never gets here full.
    if (c->rx_len == sizeof(c->rx)) { fail(c, TS_CTL_ERR_RECORD); return c->err; }
    r = c->io->read(c->io->ctx, c->rx + c->rx_len, sizeof(c->rx) - c->rx_len);
    if (r == TS_IO_WOULDBLOCK) return 0;
    if (r == 0) { fail(c, TS_CTL_ERR_CLOSED); return c->err; }
    if (r < 0) { fail(c, TS_CTL_ERR_IO); return c->err; }
    c->rx_len += (size_t)r;
    return 1;
}
