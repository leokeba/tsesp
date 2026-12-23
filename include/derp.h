// DERP: Tailscale's relay, and the reason a node exists as far as its peers
// are concerned.
//
// It carries packets when no direct path works, but it does more than that:
// the control plane will not hand a node's disco key or endpoints to anyone
// until that node is present on a DERP server. Without this a device is
// listed in the tailnet and reachable by nobody.
//
// Wire format, all frames being [1B type][4B big-endian length][payload]:
//
//   server -> FrameServerKey  (0x01)  8B "DERP<key emoji>" + 32B server key
//   client -> FrameClientInfo (0x02)  32B our key + 24B nonce + naclbox(json)
//   server -> FrameServerInfo (0x03)  24B nonce + naclbox(json)
//   client -> FrameSendPacket (0x04)  32B destination node key + packet
//   server -> FrameRecvPacket (0x05)  32B source node key + packet
//
// Transport-agnostic like everything else here: the caller supplies a ts_io,
// which on the device is a TLS stream and in the tests is OpenSSL or a pipe.
//
// Driven without blocking: derp_init queues the upgrade, derp_pump moves the
// connection forward whenever the stream may be readable or writable, and
// received packets come out through a callback straight from the receive
// buffer. Packets to send are queued into a bounded buffer, written out early
// if it fills, and dropped when the stream will not take them, as UDP would.
// The blocking calls at the end are loops around the pump, for the host tools.
#ifndef DERP_H
#define DERP_H

#include <stddef.h>
#include <stdint.h>
#include "ts_io.h"

#define DERP_KEY_LEN      32
#define DERP_MAGIC_LEN    8
#define DERP_FRAME_HEADER 5
#define DERP_NONCE_LEN    24
#define DERP_PROTOCOL_VERSION 2

#define DERP_FRAME_SERVER_KEY     0x01
#define DERP_FRAME_CLIENT_INFO    0x02
#define DERP_FRAME_SERVER_INFO    0x03
#define DERP_FRAME_SEND_PACKET    0x04
#define DERP_FRAME_RECV_PACKET    0x05
#define DERP_FRAME_KEEPALIVE      0x06
#define DERP_FRAME_NOTE_PREFERRED 0x07
#define DERP_FRAME_PEER_GONE      0x08
#define DERP_FRAME_PEER_PRESENT   0x09
#define DERP_FRAME_PING           0x12
#define DERP_FRAME_PONG           0x13
#define DERP_FRAME_HEALTH         0x14
#define DERP_FRAME_RESTARTING     0x15

// Frames larger than this are skipped rather than buffered. Real relayed
// packets are one MTU; anything huge is not for us.
#ifndef DERP_MAX_FRAME
#define DERP_MAX_FRAME 1600
#endif
// Outbound queue: room for a few full-size packets.
#ifndef DERP_TX_BUF
#define DERP_TX_BUF 4096
#endif
#define DERP_RX_BUF (DERP_FRAME_HEADER + DERP_MAX_FRAME)

#define DERP_ERR_IO       -1   // the stream reported an error
#define DERP_ERR_PROTOCOL -2   // wrong greeting, or a frame out of place
#define DERP_ERR_AUTH     -3   // the server's reply did not authenticate
#define DERP_ERR_CLOSED   -4   // the server closed the stream
#define DERP_ERR_UPGRADE  -5   // no "101 Switching Protocols"

// A relayed packet. `pkt` points into the receive buffer: valid only during
// the call, and the callee may modify it in place.
typedef void (*derp_packet_cb)(void *ctx, const uint8_t src_node_pub[32],
                               uint8_t *pkt, size_t len);

typedef struct {
    ts_io  *io;
    uint8_t state;
    int     err;
    uint8_t server_key[DERP_KEY_LEN];
    uint8_t shared[32];              // naclbox key shared with the server
    uint8_t node_priv[32];
    uint8_t node_pub[32];
    uint8_t nonce[DERP_NONCE_LEN];
    uint8_t preferred;
    int     server_version;
    int     ready;

    uint8_t  rx[DERP_RX_BUF];
    size_t   rx_len;
    uint32_t skip_left;              // of a frame too large to keep
    uint8_t  tx[DERP_TX_BUF];
    size_t   tx_len, tx_pos;
    size_t   tx_retry;               // length of the write that would block
    uint8_t  pong_owed;
    uint8_t  pong_data[8];
    uint32_t frames;                 // processed, for the blocking wrappers

    // Counters worth showing on a status page.
    uint32_t sent, received, keepalives, pings, peer_gone, dropped;
} derp_conn;

// Everything the caller must supply to reach a relay.
typedef struct {
    const char *host;        // e.g. "derp4h.tailscale.com"
    const uint8_t *node_priv;
    const uint8_t *node_pub;
    // 24 random bytes, fresh for each connection: the nonce that seals our
    // ClientInfo to the server.
    const uint8_t *nonce;
    // Whether to tell the server this is our home relay. The control plane
    // watches this to decide our HomeDERP.
    int preferred;
} derp_opts;

// Prepares a connection over `io`, already connected (or connecting) and,
// in production, TLS-wrapped. Queues the HTTP upgrade. Returns 0, or
// DERP_ERR_PROTOCOL if the options are unusable.
int  derp_init(derp_conn *c, ts_io *io, const derp_opts *opts);

// Writes what is due, processes at most `max_frames` received frames
// (relayed packets go to `cb`), and reads at most once. Returns 1 if it made
// progress (call again), 0 if it is waiting for the stream, or a DERP_ERR_*
// code once failed. The handshake's X25519 runs inside the call that
// receives the server's key.
int  derp_pump(derp_conn *c, derp_packet_cb cb, void *ctx, unsigned max_frames);

// True once the server has authenticated itself and packets can be sent.
int  derp_ready(const derp_conn *c);

// True if a whole frame is already buffered, so the stream being quiet does
// not mean there is nothing to do.
int  derp_buffered(const derp_conn *c);

// True if queued bytes are waiting for the stream to take them.
int  derp_wants_write(const derp_conn *c);

// Queues one packet for a peer, addressed by its node key. Writes to the
// stream only when the queue has no room for it. Returns 0, or -1 if not
// ready, too large, or the queue is full and the stream would block (counted
// in `dropped`). A write that fails here is reported by the next derp_pump.
int  derp_queue(derp_conn *c, const uint8_t dst_node_pub[32],
                const uint8_t *pkt, size_t len);

// ---- blocking, for the host tools and the firmware's relay task

// The whole handshake. Returns 0, -1 on I/O trouble, -2 if the greeting is
// wrong, -3 if the server's reply does not authenticate.
int derp_connect(derp_conn *c, ts_io *io, const derp_opts *opts);

// Relays one packet and waits until the stream has taken it.
int derp_send(derp_conn *c, const uint8_t dst_node_pub[32],
              const uint8_t *pkt, size_t len);

// Processes the next frame. Returns 1 with a packet copied out, 0 if the
// frame was housekeeping (call again), -1 on error.
int derp_recv(derp_conn *c, uint8_t src_node_pub[32],
              uint8_t *buf, size_t cap, size_t *len);

int derp_note_preferred(derp_conn *c, int preferred);

#endif
