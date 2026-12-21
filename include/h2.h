// Minimal HTTP/2 client - exactly what the Tailscale control server needs
// inside the ts2021 Noise tunnel, and nothing more.
//
// No I/O of its own: received bytes go in through h2_input, frames to send
// come out of h2_output, and the caller moves them. Input may arrive in any
// split, a byte at a time included, so the connection can be driven from a
// non-blocking loop that never waits on a socket.
//
// Deliberate limits, all of them safe for this one server:
//   * at most H2_MAX_STREAMS requests in flight (the map long-poll plus one
//     short request beside it)
//   * response bodies are streamed to a callback, never buffered, so a
//     300-peer netmap costs no more RAM than a 3-peer one
//   * response header blocks must fit H2_MAX_HEADER_BLOCK
//   * we never send Huffman or grow the peer's dynamic table
//
// Things the protocol owes the server - SETTINGS and PING acknowledgements,
// flow-control credit, stream resets - are kept as counters and flags, never
// as queued bytes, so receiving can never fail for want of send space.
#ifndef H2_H
#define H2_H

#include <stddef.h>
#include <stdint.h>
#include "hpack.h"

#ifndef H2_MAX_HEADER_BLOCK
#define H2_MAX_HEADER_BLOCK 2048
#endif
#ifndef H2_MAX_STREAMS
#define H2_MAX_STREAMS 2
#endif

#define H2_ERR_IO        -1
#define H2_ERR_PROTOCOL  -2
#define H2_ERR_TOOBIG    -3
#define H2_ERR_GOAWAY    -4
#define H2_ERR_RST       -5
#define H2_ERR_ABORTED   -6   // a callback asked us to stop
#define H2_ERR_BUSY      -7   // no free stream slot, or not ready yet

typedef struct {
    // Optional: one response header, HPACK-decoded.
    void (*on_header)(void *ctx, const char *name, size_t name_len,
                      const char *value, size_t value_len);
    // Optional: response body bytes as they arrive. Return non-zero to
    // cancel the stream; on_end then reports H2_ERR_ABORTED.
    int  (*on_data)(void *ctx, const uint8_t *data, size_t len);
    // Called exactly once for every stream h2_open accepted, unless the
    // caller cancels it with h2_cancel: err is 0 when the response ended
    // normally, else an H2_ERR_* code. `status` is the HTTP status, 0 if the
    // headers never arrived. The slot is already free when this runs, so it
    // may open the next request.
    void (*on_end)(void *ctx, int status, int err);
    void *ctx;
} h2_stream_cbs;

typedef struct {
    uint32_t       id;            // 0 when the slot is free
    uint8_t        phase;
    int            status;
    const char    *method, *path, *content_type;
    const uint8_t *body;
    size_t         body_len, body_sent;
    int32_t        send_window;
    uint32_t       credit_owed;   // receive window to hand back
    h2_stream_cbs  cb;
} h2_stream;

typedef struct {
    hpack_decoder hpack;
    char          authority[80];

    // Frame parser.
    uint8_t  in_stage;
    uint8_t  fh[9];
    uint8_t  fh_len;
    uint8_t  f_type, f_flags;
    uint32_t f_stream;
    uint32_t f_left;          // bytes left in the current stage
    uint32_t f_rest;          // body + padding still to come after the stage
    uint8_t  f_pad;
    uint8_t  small[8];
    uint8_t  small_len;

    uint8_t  hdrbuf[H2_MAX_HEADER_BLOCK];
    size_t   hdrlen;
    uint32_t hdr_stream;
    uint8_t  in_headers;      // a CONTINUATION sequence is open
    uint8_t  hdr_end_stream;

    // Owed to the server.
    uint8_t  preface_sent;
    uint8_t  settings_acks_owed;
    uint8_t  ping_ack_owed;
    uint8_t  ping_data[8];
    uint32_t conn_credit_owed;
    uint32_t rst_owed[H2_MAX_STREAMS];   // streams we cancelled, to reset

    // Sending limits the server set.
    int32_t  conn_send_window;
    uint32_t peer_max_frame;
    uint32_t peer_initial_window;

    uint32_t next_stream_id;
    uint8_t  ready;           // the server's SETTINGS arrived
    uint8_t  failed;
    h2_stream streams[H2_MAX_STREAMS];
} h2_conn;

// Prepares a connection. Nothing is sent until h2_output is called: the
// client preface and our SETTINGS come out first.
void   h2_init(h2_conn *c, const char *authority);

// True once the server's SETTINGS have arrived and requests can go out.
int    h2_ready(const h2_conn *c);

// Feeds received bytes. Returns 0, or an H2_ERR_* code once the connection
// is unusable; every open stream has then been ended with that code.
int    h2_input(h2_conn *c, const uint8_t *data, size_t len);

// Writes whole frames that are ready to go into buf, at most cap bytes, and
// returns how many. Zero means nothing fits or nothing is due.
size_t h2_output(h2_conn *c, uint8_t *buf, size_t cap);

// True if h2_output has something to write.
int    h2_has_output(const h2_conn *c);

// Starts a request ("https" scheme, the connection's authority). The
// strings and body must stay valid until the stream ends. Returns the stream
// id (> 0), or H2_ERR_BUSY / H2_ERR_GOAWAY / H2_ERR_IO.
int    h2_open(h2_conn *c, const char *method, const char *path,
               const char *content_type, const uint8_t *body, size_t body_len,
               const h2_stream_cbs *cb);

// Abandons a stream: the server is told with RST_STREAM and no further
// callback is made for it.
void   h2_cancel(h2_conn *c, uint32_t id);

// The transport under the connection is gone: ends every open stream with
// `err` and refuses further use.
void   h2_fail(h2_conn *c, int err);

#endif
