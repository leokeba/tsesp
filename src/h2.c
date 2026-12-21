#include <string.h>
#include <stdio.h>
#include "h2.h"

#define FRAME_DATA          0x0
#define FRAME_HEADERS       0x1
#define FRAME_PRIORITY      0x2
#define FRAME_RST_STREAM    0x3
#define FRAME_SETTINGS      0x4
#define FRAME_PUSH_PROMISE  0x5
#define FRAME_PING          0x6
#define FRAME_GOAWAY        0x7
#define FRAME_WINDOW_UPDATE 0x8
#define FRAME_CONTINUATION  0x9

#define FLAG_END_STREAM  0x01
#define FLAG_ACK         0x01
#define FLAG_END_HEADERS 0x04
#define FLAG_PADDED      0x08
#define FLAG_PRIORITY    0x20

#define SETTING_HEADER_TABLE_SIZE      0x1
#define SETTING_ENABLE_PUSH            0x2
#define SETTING_MAX_CONCURRENT_STREAMS 0x3
#define SETTING_INITIAL_WINDOW_SIZE    0x4
#define SETTING_MAX_FRAME_SIZE         0x5
#define SETTING_MAX_HEADER_LIST_SIZE   0x6

#define ERR_CANCEL 0x8

#define H2_PREFACE "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
#define PREFACE_LEN (sizeof(H2_PREFACE) - 1)
#define OUR_SETTINGS_LEN (6 * 4)

// We never raise SETTINGS_MAX_FRAME_SIZE, so the server may not exceed this.
#define OUR_MAX_FRAME 16384
// A request header block bigger than this is a bug on our side, not a
// matter of waiting for more room.
#define MAX_REQUEST_HEADERS 512

enum { ST_HEAD = 0, ST_PADLEN, ST_PRIO, ST_BODY, ST_PAD };
enum { PH_FREE = 0, PH_HEADERS, PH_BODY, PH_WAIT };

static void put24(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 16); p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)v;
}
static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}
static uint32_t get24(const uint8_t *p) {
    return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
}
static uint32_t get32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | p[3];
}

static size_t put_frame_header(uint8_t *out, uint32_t len, uint8_t type,
                               uint8_t flags, uint32_t stream) {
    put24(out, len);
    out[3] = type;
    out[4] = flags;
    put32(out + 5, stream & 0x7fffffff);
    return 9;
}

static h2_stream *find_stream(h2_conn *c, uint32_t id) {
    int i;
    if (id == 0) return NULL;
    for (i = 0; i < H2_MAX_STREAMS; i++)
        if (c->streams[i].id == id) return &c->streams[i];
    return NULL;
}

// Frees the slot first, then tells the owner, so on_end can open the next
// request in the same slot.
static void end_stream(h2_stream *s, int err) {
    h2_stream_cbs cb = s->cb;
    int status = s->status;
    memset(s, 0, sizeof(*s));
    if (cb.on_end) cb.on_end(cb.ctx, status, err);
}

static void owe_rst(h2_conn *c, uint32_t id) {
    int i;
    for (i = 0; i < H2_MAX_STREAMS; i++) {
        if (c->rst_owed[i] == 0) { c->rst_owed[i] = id; return; }
    }
    // No room: the reset is dropped. The server keeps sending for a stream
    // we ignore, which costs only connection credit, given straight back.
}

void h2_init(h2_conn *c, const char *authority) {
    memset(c, 0, sizeof(*c));
    snprintf(c->authority, sizeof(c->authority), "%s", authority ? authority : "");
    c->next_stream_id = 1;
    c->conn_send_window = 65535;
    c->peer_max_frame = 16384;
    c->peer_initial_window = 65535;
    hpack_decoder_init(&c->hpack, HPACK_DYN_ARENA);
}

int h2_ready(const h2_conn *c) { return c->ready && !c->failed; }

void h2_fail(h2_conn *c, int err) {
    int i;
    if (c->failed) return;
    c->failed = 1;
    for (i = 0; i < H2_MAX_STREAMS; i++)
        if (c->streams[i].id) end_stream(&c->streams[i], err);
}

// ------------------------------------------------------------- frame input

static void on_header(void *ctx, const char *n, size_t nl, const char *v, size_t vl) {
    h2_conn *c = (h2_conn *)ctx;
    h2_stream *s = find_stream(c, c->hdr_stream);

    if (!s) return;
    if (nl == 7 && memcmp(n, ":status", 7) == 0) {
        int st = 0;
        size_t i;
        for (i = 0; i < vl && i < 4; i++) {
            if (v[i] < '0' || v[i] > '9') { st = 0; break; }
            st = st * 10 + (v[i] - '0');
        }
        s->status = st;
    }
    if (s->cb.on_header) s->cb.on_header(s->cb.ctx, n, nl, v, vl);
}

static int apply_setting(h2_conn *c, const uint8_t *p) {
    uint16_t id = (uint16_t)((p[0] << 8) | p[1]);
    uint32_t val = get32(p + 2);
    int i;

    switch (id) {
    case SETTING_MAX_FRAME_SIZE:
        if (val < 16384 || val > 0xffffff) return H2_ERR_PROTOCOL;
        c->peer_max_frame = val;
        break;
    case SETTING_INITIAL_WINDOW_SIZE: {
        // Applies retroactively to open streams (RFC 7540 6.9.2).
        int64_t delta;
        if (val > 0x7fffffff) return H2_ERR_PROTOCOL;
        delta = (int64_t)val - (int64_t)c->peer_initial_window;
        c->peer_initial_window = val;
        for (i = 0; i < H2_MAX_STREAMS; i++)
            if (c->streams[i].id) c->streams[i].send_window += (int32_t)delta;
        break;
    }
    default:
        break;   // the rest do not constrain us
    }
    return 0;
}

// The header block is complete: decode it, whoever it belongs to, because
// HPACK state is shared by the whole connection.
static int finish_header_block(h2_conn *c) {
    h2_stream *s;
    c->in_headers = 0;
    if (hpack_decode(&c->hpack, c->hdrbuf, c->hdrlen, on_header, c) != 0)
        return H2_ERR_PROTOCOL;
    c->hdrlen = 0;
    s = find_stream(c, c->hdr_stream);
    if (s && c->hdr_end_stream) end_stream(s, 0);
    return 0;
}

static int frame_begin(h2_conn *c) {
    uint32_t len = get24(c->fh);
    uint8_t type = c->fh[3], flags = c->fh[4];
    uint32_t stream = get32(c->fh + 5) & 0x7fffffff;
    h2_stream *s;

    c->f_type = type;
    c->f_flags = flags;
    c->f_stream = stream;
    c->f_pad = 0;
    c->small_len = 0;

    if (len > OUR_MAX_FRAME) return H2_ERR_PROTOCOL;
    // A CONTINUATION sequence must not be interleaved with anything else.
    if (c->in_headers && (type != FRAME_CONTINUATION || stream != c->hdr_stream))
        return H2_ERR_PROTOCOL;

    switch (type) {
    case FRAME_DATA:
        if (stream == 0) return H2_ERR_PROTOCOL;
        // Padding counts against flow control too, so credit the whole frame.
        c->conn_credit_owed += len;
        s = find_stream(c, stream);
        if (s && !(flags & FLAG_END_STREAM)) s->credit_owed += len;
        break;
    case FRAME_HEADERS:
        if (stream == 0) return H2_ERR_PROTOCOL;
        c->hdr_stream = stream;
        c->hdr_end_stream = (uint8_t)(flags & FLAG_END_STREAM);
        c->hdrlen = 0;
        break;
    case FRAME_CONTINUATION:
        if (!c->in_headers) return H2_ERR_PROTOCOL;
        break;
    case FRAME_SETTINGS:
        if (stream != 0) return H2_ERR_PROTOCOL;
        if ((flags & FLAG_ACK) && len != 0) return H2_ERR_PROTOCOL;
        if (len % 6) return H2_ERR_PROTOCOL;
        break;
    case FRAME_PING:
        if (stream != 0 || len != 8) return H2_ERR_PROTOCOL;
        break;
    case FRAME_WINDOW_UPDATE:
        if (len != 4) return H2_ERR_PROTOCOL;
        break;
    case FRAME_RST_STREAM:
        if (stream == 0 || len != 4) return H2_ERR_PROTOCOL;
        break;
    case FRAME_GOAWAY:
        if (stream != 0 || len < 8) return H2_ERR_PROTOCOL;
        break;
    case FRAME_PUSH_PROMISE:
        return H2_ERR_PROTOCOL;      // we disabled push in SETTINGS
    default:
        break;                       // unknown types are ignored (RFC 7540 4.1)
    }

    // Lay out the stages: [pad length][priority][body][padding].
    c->f_rest = len;
    if ((type == FRAME_DATA || type == FRAME_HEADERS) && (flags & FLAG_PADDED)) {
        if (c->f_rest < 1) return H2_ERR_PROTOCOL;
        c->in_stage = ST_PADLEN;
        c->f_left = 1;
        c->f_rest -= 1;
    } else if (type == FRAME_HEADERS && (flags & FLAG_PRIORITY)) {
        if (c->f_rest < 5) return H2_ERR_PROTOCOL;
        c->in_stage = ST_PRIO;
        c->f_left = 5;
        c->f_rest -= 5;
    } else {
        c->in_stage = ST_BODY;
        c->f_left = c->f_rest;
        c->f_rest = 0;
    }
    return 0;
}

static int frame_end(h2_conn *c) {
    h2_stream *s;

    switch (c->f_type) {
    case FRAME_DATA:
        if (c->f_flags & FLAG_END_STREAM) {
            s = find_stream(c, c->f_stream);
            if (s) end_stream(s, 0);
        }
        return 0;

    case FRAME_HEADERS:
    case FRAME_CONTINUATION:
        if (!(c->f_flags & FLAG_END_HEADERS)) {
            c->in_headers = 1;
            return 0;
        }
        return finish_header_block(c);

    case FRAME_SETTINGS:
        if (!(c->f_flags & FLAG_ACK)) {
            if (c->settings_acks_owed < 255) c->settings_acks_owed++;
            c->ready = 1;
        }
        return 0;

    case FRAME_PING:
        if (!(c->f_flags & FLAG_ACK)) {
            memcpy(c->ping_data, c->small, 8);
            c->ping_ack_owed = 1;
        }
        return 0;

    case FRAME_WINDOW_UPDATE: {
        uint32_t inc = get32(c->small) & 0x7fffffff;
        if (inc == 0) return H2_ERR_PROTOCOL;
        if (c->f_stream == 0) {
            if ((int64_t)c->conn_send_window + inc > 0x7fffffff) return H2_ERR_PROTOCOL;
            c->conn_send_window += (int32_t)inc;
        } else if ((s = find_stream(c, c->f_stream)) != NULL) {
            if ((int64_t)s->send_window + inc > 0x7fffffff) return H2_ERR_PROTOCOL;
            s->send_window += (int32_t)inc;
        }
        return 0;
    }

    case FRAME_RST_STREAM:
        s = find_stream(c, c->f_stream);
        if (s) end_stream(s, H2_ERR_RST);
        return 0;

    case FRAME_GOAWAY:
        // The server is closing the connection. Streams below its last id
        // could still finish, but control only sends this on its way down;
        // a fresh connection is the simpler and safer answer.
        return H2_ERR_GOAWAY;

    default:
        return 0;
    }
}

static int consume_body(h2_conn *c, const uint8_t *p, size_t n) {
    h2_stream *s;
    size_t i;

    switch (c->f_type) {
    case FRAME_DATA:
        s = find_stream(c, c->f_stream);
        if (s && s->cb.on_data && s->cb.on_data(s->cb.ctx, p, n) != 0) {
            // The callback may have cancelled the stream itself.
            s = find_stream(c, c->f_stream);
            if (s) {
                owe_rst(c, s->id);
                end_stream(s, H2_ERR_ABORTED);
            }
        }
        return 0;

    case FRAME_HEADERS:
    case FRAME_CONTINUATION:
        if (c->hdrlen + n > sizeof(c->hdrbuf)) return H2_ERR_TOOBIG;
        memcpy(c->hdrbuf + c->hdrlen, p, n);
        c->hdrlen += n;
        return 0;

    case FRAME_SETTINGS:
        if (c->f_flags & FLAG_ACK) return 0;
        for (i = 0; i < n; i++) {
            c->small[c->small_len++] = p[i];
            if (c->small_len == 6) {
                int rc = apply_setting(c, c->small);
                if (rc) return rc;
                c->small_len = 0;
            }
        }
        return 0;

    case FRAME_PING:
    case FRAME_WINDOW_UPDATE:
    case FRAME_RST_STREAM:
    case FRAME_GOAWAY:
        for (i = 0; i < n && c->small_len < sizeof(c->small); i++)
            c->small[c->small_len++] = p[i];
        return 0;

    default:
        return 0;
    }
}

// The current stage has run out: move to the next, or end the frame.
static int stage_done(h2_conn *c) {
    switch (c->in_stage) {
    case ST_PADLEN:
        c->f_pad = c->small[0];
        c->small_len = 0;
        if (c->f_type == FRAME_HEADERS && (c->f_flags & FLAG_PRIORITY)) {
            if (c->f_rest < 5) return H2_ERR_PROTOCOL;
            c->in_stage = ST_PRIO;
            c->f_left = 5;
            c->f_rest -= 5;
            return 0;
        }
        /* fall through */
    case ST_PRIO:
        if (c->f_rest < c->f_pad) return H2_ERR_PROTOCOL;
        c->in_stage = ST_BODY;
        c->f_left = c->f_rest - c->f_pad;
        c->f_rest = c->f_pad;
        return 0;
    case ST_BODY:
        c->in_stage = ST_PAD;
        c->f_left = c->f_rest;
        c->f_rest = 0;
        return 0;
    default:
        c->in_stage = ST_HEAD;
        c->fh_len = 0;
        return frame_end(c);
    }
}

static int input(h2_conn *c, const uint8_t *data, size_t len) {
    int rc;

    for (;;) {
        if (c->in_stage == ST_HEAD) {
            if (len == 0) return 0;
            while (len && c->fh_len < 9) { c->fh[c->fh_len++] = *data++; len--; }
            if (c->fh_len < 9) return 0;
            rc = frame_begin(c);
            if (rc) return rc;
        }
        // Advance through stages that are already empty, which is how a
        // zero-length frame ends without waiting for another byte.
        while (c->in_stage != ST_HEAD && c->f_left == 0) {
            rc = stage_done(c);
            if (rc) return rc;
        }
        if (c->in_stage == ST_HEAD) continue;
        if (len == 0) return 0;
        {
            size_t take = len < c->f_left ? len : c->f_left;
            if (c->in_stage == ST_PADLEN) {
                c->small[0] = data[0];
            } else if (c->in_stage == ST_BODY) {
                rc = consume_body(c, data, take);
                if (rc) return rc;
            }
            data += take;
            len -= take;
            c->f_left -= (uint32_t)take;
        }
    }
}

int h2_input(h2_conn *c, const uint8_t *data, size_t len) {
    int rc;
    if (c->failed) return H2_ERR_IO;
    rc = input(c, data, len);
    if (rc) h2_fail(c, rc);
    return rc;
}

// ------------------------------------------------------------ frame output

static h2_stream *next_headers(h2_conn *c) {
    h2_stream *best = NULL;
    int i;
    // Stream ids must reach the server in increasing order.
    for (i = 0; i < H2_MAX_STREAMS; i++) {
        h2_stream *s = &c->streams[i];
        if (s->id && s->phase == PH_HEADERS && (!best || s->id < best->id)) best = s;
    }
    return best;
}

static int32_t body_window(const h2_conn *c, const h2_stream *s) {
    return c->conn_send_window < s->send_window ? c->conn_send_window : s->send_window;
}

int h2_has_output(const h2_conn *c) {
    int i;
    if (c->failed) return 0;
    if (!c->preface_sent || c->settings_acks_owed || c->ping_ack_owed ||
        c->conn_credit_owed)
        return 1;
    for (i = 0; i < H2_MAX_STREAMS; i++) {
        const h2_stream *s = &c->streams[i];
        if (c->rst_owed[i]) return 1;
        if (!s->id) continue;
        if (s->credit_owed && s->phase != PH_HEADERS) return 1;
        if (!c->ready) continue;
        if (s->phase == PH_HEADERS) return 1;
        if (s->phase == PH_BODY && body_window(c, s) > 0) return 1;
    }
    return 0;
}

size_t h2_output(h2_conn *c, uint8_t *buf, size_t cap) {
    size_t o = 0;
    h2_stream *s;
    int i;

    if (c->failed) return 0;

    if (!c->preface_sent) {
        uint8_t *p;
        if (cap < PREFACE_LEN + 9 + OUR_SETTINGS_LEN) return 0;
        memcpy(buf, H2_PREFACE, PREFACE_LEN);
        o = PREFACE_LEN;
        o += put_frame_header(buf + o, OUR_SETTINGS_LEN, FRAME_SETTINGS, 0, 0);
        p = buf + o;
        // Tell the peer's encoder to stay within the table we can hold.
        p[0] = 0; p[1] = SETTING_HEADER_TABLE_SIZE;      put32(p + 2, HPACK_DYN_ARENA);     p += 6;
        p[0] = 0; p[1] = SETTING_ENABLE_PUSH;            put32(p + 2, 0);                   p += 6;
        p[0] = 0; p[1] = SETTING_MAX_CONCURRENT_STREAMS; put32(p + 2, 1);                   p += 6;
        p[0] = 0; p[1] = SETTING_MAX_HEADER_LIST_SIZE;   put32(p + 2, H2_MAX_HEADER_BLOCK); p += 6;
        o += OUR_SETTINGS_LEN;
        c->preface_sent = 1;
    }

    while (c->settings_acks_owed && cap - o >= 9) {
        o += put_frame_header(buf + o, 0, FRAME_SETTINGS, FLAG_ACK, 0);
        c->settings_acks_owed--;
    }
    if (c->ping_ack_owed && cap - o >= 17) {
        o += put_frame_header(buf + o, 8, FRAME_PING, FLAG_ACK, 0);
        memcpy(buf + o, c->ping_data, 8);
        o += 8;
        c->ping_ack_owed = 0;
    }
    // Credit goes straight back: nothing here holds received bytes.
    if (c->conn_credit_owed && cap - o >= 13) {
        o += put_frame_header(buf + o, 4, FRAME_WINDOW_UPDATE, 0, 0);
        put32(buf + o, c->conn_credit_owed);
        o += 4;
        c->conn_credit_owed = 0;
    }
    for (i = 0; i < H2_MAX_STREAMS; i++) {
        s = &c->streams[i];
        if (s->id && s->credit_owed && s->phase != PH_HEADERS && cap - o >= 13) {
            o += put_frame_header(buf + o, 4, FRAME_WINDOW_UPDATE, 0, s->id);
            put32(buf + o, s->credit_owed);
            o += 4;
            s->credit_owed = 0;
        }
    }
    for (i = 0; i < H2_MAX_STREAMS; i++) {
        if (c->rst_owed[i] && cap - o >= 13) {
            o += put_frame_header(buf + o, 4, FRAME_RST_STREAM, 0, c->rst_owed[i]);
            put32(buf + o, ERR_CANCEL);
            o += 4;
            c->rst_owed[i] = 0;
        }
    }

    // Requests wait for the server's SETTINGS, so its limits are known.
    if (!c->ready) return o;

    while ((s = next_headers(c)) != NULL) {
        hpack_encoder enc;
        size_t block_len;
        char clen[24];

        if (cap - o <= 9) break;
        hpack_encoder_init(&enc, buf + o + 9, cap - o - 9);
        hpack_encode_header(&enc, ":method", s->method);
        hpack_encode_header(&enc, ":scheme", "https");
        hpack_encode_header(&enc, ":authority", c->authority);
        hpack_encode_header(&enc, ":path", s->path);
        if (s->content_type) hpack_encode_header(&enc, "content-type", s->content_type);
        if (s->body_len) {
            snprintf(clen, sizeof(clen), "%u", (unsigned)s->body_len);
            hpack_encode_header(&enc, "content-length", clen);
        }
        if (hpack_encoder_finish(&enc, &block_len) != 0) {
            if (cap - o - 9 >= MAX_REQUEST_HEADERS) end_stream(s, H2_ERR_TOOBIG);
            break;          // otherwise: wait for a buffer with more room
        }
        o += put_frame_header(buf + o, (uint32_t)block_len, FRAME_HEADERS,
                              (uint8_t)(FLAG_END_HEADERS |
                                        (s->body_len ? 0 : FLAG_END_STREAM)),
                              s->id);
        o += block_len;
        s->phase = s->body_len ? PH_BODY : PH_WAIT;
    }

    for (i = 0; i < H2_MAX_STREAMS; i++) {
        size_t chunk;
        int32_t window;
        int last;

        s = &c->streams[i];
        if (!s->id || s->phase != PH_BODY) continue;
        window = body_window(c, s);
        if (window <= 0 || cap - o <= 9) continue;
        chunk = s->body_len - s->body_sent;
        if (chunk > (size_t)window) chunk = (size_t)window;
        if (chunk > c->peer_max_frame) chunk = c->peer_max_frame;
        if (chunk > cap - o - 9) chunk = cap - o - 9;
        last = (s->body_sent + chunk == s->body_len);
        o += put_frame_header(buf + o, (uint32_t)chunk, FRAME_DATA,
                              last ? FLAG_END_STREAM : 0, s->id);
        memcpy(buf + o, s->body + s->body_sent, chunk);
        o += chunk;
        s->body_sent += chunk;
        c->conn_send_window -= (int32_t)chunk;
        s->send_window -= (int32_t)chunk;
        if (last) s->phase = PH_WAIT;
    }
    return o;
}

// ------------------------------------------------------------------ streams

int h2_open(h2_conn *c, const char *method, const char *path,
            const char *content_type, const uint8_t *body, size_t body_len,
            const h2_stream_cbs *cb) {
    h2_stream *s = NULL;
    int i;

    if (c->failed) return H2_ERR_IO;
    if (c->next_stream_id > 0x7ffffff0u) return H2_ERR_GOAWAY;   // ids used up
    for (i = 0; i < H2_MAX_STREAMS; i++)
        if (!c->streams[i].id) { s = &c->streams[i]; break; }
    if (!s) return H2_ERR_BUSY;

    memset(s, 0, sizeof(*s));
    s->id = c->next_stream_id;
    c->next_stream_id += 2;
    s->phase = PH_HEADERS;
    s->method = method;
    s->path = path;
    s->content_type = content_type;
    s->body = body;
    s->body_len = body ? body_len : 0;
    s->send_window = (int32_t)c->peer_initial_window;
    if (cb) s->cb = *cb;
    return (int)s->id;
}

void h2_cancel(h2_conn *c, uint32_t id) {
    h2_stream *s = find_stream(c, id);
    if (!s) return;
    // A stream whose HEADERS never left does not exist for the server yet.
    if (s->phase != PH_HEADERS) owe_rst(c, id);
    memset(s, 0, sizeof(*s));
}
