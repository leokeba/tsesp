// The control connection, driven without blocking: the HTTP upgrade, the
// ts2021 Noise handshake and records, and HTTP/2 inside them.
//
// It reads and writes through a ts_io whose calls may return
// TS_IO_WOULDBLOCK, and never waits for anything. The caller calls
// ts_ctl_pump whenever the stream may be readable or writable, or a request
// was queued, and again for as long as it returns 1. A blocking ts_io works
// as well (ts_control.c drives one that way); the pump then simply waits
// inside its single read.
//
// Memory: one record's worth of receive buffer and one of send buffer
// (TS2021_MAX_FRAME each), plus the HTTP/2 state. Records are decrypted and
// sealed in place.
#ifndef TS_CTL_H
#define TS_CTL_H

#include <stddef.h>
#include <stdint.h>
#include "ts_io.h"
#include "ts2021.h"
#include "h2.h"

// Why a connection failed (ts_ctl.err).
#define TS_CTL_ERR_IO         -1   // the stream reported an error
#define TS_CTL_ERR_CLOSED     -2   // the server closed the stream
#define TS_CTL_ERR_UPGRADE    -3   // no "101 Switching Protocols"
#define TS_CTL_ERR_REFUSED    -4   // the server sent a Noise error message
#define TS_CTL_ERR_HANDSHAKE  -5   // the response did not authenticate: wrong
                                   // control key, tampering, version mismatch
#define TS_CTL_ERR_RECORD     -6   // a malformed or unauthentic record
#define TS_CTL_ERR_H2         -7   // HTTP/2 protocol error or GOAWAY

typedef struct {
    ts_io             *io;
    uint8_t            state;
    int                err;          // TS_CTL_ERR_*, once failed
    int                h2_err;       // the H2_ERR_* behind TS_CTL_ERR_H2
    int                http_status;  // of the upgrade response

    ts2021_handshake   hs;
    ts2021_conn        conn;

    uint8_t            rx[TS2021_MAX_FRAME];
    size_t             rx_len;
    uint8_t            tx[TS2021_MAX_FRAME];
    size_t             tx_len, tx_pos;

    // The server may open the tunnel with an "early payload" before HTTP/2.
    uint8_t            early_hdr[9];
    uint8_t            early_have;
    uint8_t            early_state;
    uint32_t           early_left;

    h2_conn            h2;
} ts_ctl;

// Prepares a connection over `io`, already connected (or connecting: reads
// and writes may say TS_IO_WOULDBLOCK until it is). `eph_priv` must be 32
// fresh random bytes. Returns 0, or -1 if the handshake could not be built.
int  ts_ctl_init(ts_ctl *c, ts_io *io, const char *host,
                 const uint8_t machine_priv[32],
                 const uint8_t control_pub[32],
                 const uint8_t eph_priv[32]);

// Moves the connection forward: writes what is due, processes at most
// `max_records` received records, and reads at most once. Returns 1 if it
// made progress (call again), 0 if it is waiting for the stream, or the
// TS_CTL_ERR_* code once failed - every open request has then been ended.
int  ts_ctl_pump(ts_ctl *c, unsigned max_records);

// True once the tunnel is up and requests can be sent.
int  ts_ctl_ready(const ts_ctl *c);

// True if there is something to write that the stream has not taken yet.
int  ts_ctl_wants_write(const ts_ctl *c);

// POSTs a JSON body (kept by the caller until the request ends). The request
// may be queued before the tunnel is up. Returns the stream id (> 0) or an
// H2_ERR_* code.
int  ts_ctl_request(ts_ctl *c, const char *path, const uint8_t *body,
                    size_t len, const h2_stream_cbs *cb);

// Abandons one request without a further callback.
void ts_ctl_cancel(ts_ctl *c, uint32_t id);

// Gives up on the connection: every open request ends with H2_ERR_IO. The
// stream itself belongs to the caller, who closes it.
void ts_ctl_close(ts_ctl *c);

#endif
