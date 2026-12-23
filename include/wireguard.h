// WireGuard, the layer that finally carries data.
//
// Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s, which is the same family as the
// ts2021 control channel with a different pattern and its own framing, so
// the primitives are already here. Tailscale runs stock WireGuard with the
// node keys as the static keys and no preshared key.
//
// Messages (all little-endian where numeric):
//   initiation  148B  type=1, sender, 32B eph, 48B enc static, 28B enc
//                     timestamp, 16B mac1, 16B mac2
//   response     92B  type=2, sender, receiver, 32B eph, 16B enc empty,
//                     16B mac1, 16B mac2
//   transport   16B+  type=4, receiver, 8B counter, ciphertext
#ifndef WIREGUARD_H
#define WIREGUARD_H

#include <stddef.h>
#include <stdint.h>

#define WG_MSG_INITIATION 1
#define WG_MSG_RESPONSE   2
#define WG_MSG_COOKIE     3
#define WG_MSG_TRANSPORT  4

#define WG_INITIATION_SIZE 148
#define WG_RESPONSE_SIZE   92
#define WG_TRANSPORT_HEADER 16
#define WG_TAG_LEN         16

// A convenient table size for callers with no better idea.
#ifndef WG_MAX_PEERS
#define WG_MAX_PEERS 8
#endif
#ifndef WG_MAX_PACKET
#define WG_MAX_PACKET 1420          // leaves room for the outer headers
#endif

// Timers, from the WireGuard paper.
#define WG_REKEY_AFTER_MS   120000
#define WG_REJECT_AFTER_MS  180000
#define WG_REKEY_TIMEOUT_MS   5000
#define WG_KEEPALIVE_MS      10000
// Ceiling on the handshake retry backoff. Each attempt costs two X25519s,
// about 360 ms on a classic ESP32 before the 32-bit field arithmetic (not
// measured there since), so a peer that is switched off must not be
// retried every five seconds for as long as it stays off.
#define WG_HANDSHAKE_MAX_MS  60000

typedef enum {
    WG_HS_NONE = 0,
    WG_HS_INITIATION_SENT,
    WG_HS_INITIATION_RECEIVED,
    WG_HS_ESTABLISHED
} wg_hs_state;

// The keypair a rekey is replacing.
//
// WireGuard keeps one generation back on purpose. Without it a rekey
// black-holes the tunnel in both directions for a round trip - inbound
// packets carry an index that no longer exists, outbound has no key to use -
// and if the rekey is never answered the session dies although the old keys
// were good for another sixty seconds (REKEY_AFTER is 120 s, REJECT_AFTER
// is 180 s; that gap exists for exactly this).
typedef struct {
    uint8_t  send_key[32], recv_key[32];
    uint64_t send_counter;
    uint64_t recv_highest, recv_window;
    uint32_t local_index, remote_index;
    uint32_t established_ms;
    int      valid;
} wg_keypair;

typedef struct {
    uint8_t  remote_static[32];
    uint8_t  precomputed_ss[32];    // X25519(our static, their static)
    int      in_use;

    // Handshake in flight.
    uint8_t  ck[32], h[32];
    uint8_t  eph_priv[32];
    uint32_t local_index, remote_index;
    uint8_t  state;
    uint32_t handshake_started_ms;

    // TAI64N of the newest initiation this peer sent us. One that is not
    // newer is a replay and is refused: answering it would throw away the
    // live session for a handshake nobody can finish. Zero until the first;
    // a caller that evicts idle peers can carry it across wg_remove_peer and
    // wg_add_peer to keep the protection for them too.
    uint8_t  last_timestamp[12];

    // Live session.
    uint8_t  send_key[32], recv_key[32];
    uint64_t send_counter;
    uint64_t recv_highest;
    uint64_t recv_window;           // bitmap of the 64 below recv_highest
    uint32_t established_ms;
    int      initiator;

    // Still usable while the next handshake is in flight.
    wg_keypair prev;

    // Initiations sent since the last completed handshake, so retries can
    // back off instead of repeating at a fixed five seconds forever.
    uint32_t hs_attempts;

    uint32_t tx_packets, rx_packets;
    uint32_t last_send_ms, last_recv_ms;

    // WireGuard's two timers for a session that has gone one-sided. Data
    // sent and nothing heard back for Keepalive-Timeout + Rekey-Timeout
    // means the other side may have lost its keys: start a new handshake.
    // Data received and nothing sent back for Keepalive-Timeout: send an
    // empty packet, so the sender does not conclude the same about us.
    uint8_t  unanswered, owe_keepalive;
    uint32_t unanswered_since_ms, owe_keepalive_since_ms;
} wg_peer;

typedef struct {
    uint8_t static_priv[32];
    uint8_t static_pub[32];
    uint8_t mac1_key[32];           // BLAKE2s("mac1----" || our public key)
    wg_peer *peers;                 // caller's storage, max_peers entries
    int      max_peers;
    uint32_t (*now_ms)(void *ctx);
    void (*random)(void *ctx, uint8_t *out, size_t n);
    // Real seconds since the Unix epoch, for the handshake timestamp. A
    // peer refuses a timestamp older than the last it saw, so a device that
    // reboots with a bad clock cannot re-handshake.
    uint64_t (*unix_time)(void *ctx);
    // Optional: a handshake initiation authenticated a static key that is
    // not in the table. Return the index of a peer just added for it
    // (wg_add_peer), or -1 to refuse. This is how a caller that keeps
    // sessions only for peers in use lets an idle peer start one.
    int (*on_unknown_peer)(void *ctx, const uint8_t remote_static[32]);
    void *ctx;
    // The last TAI64N we sent, so two initiations in the same second still
    // carry increasing timestamps; peers refuse one that is not newer.
    uint8_t last_sent_ts[12];
} wg_device;

// `peers` is the caller's table of `max_peers` entries; it must outlive the
// device and is cleared here. Callbacks are left as they were.
void wg_device_init(wg_device *d, const uint8_t static_priv[32],
                    wg_peer *peers, int max_peers);

// The same for a caller that already holds the public key, which saves the
// X25519 that deriving it costs. `static_pub` must belong to `static_priv`.
void wg_device_init_pub(wg_device *d, const uint8_t static_priv[32],
                        const uint8_t static_pub[32],
                        wg_peer *peers, int max_peers);

// Returns the peer index, or -1 if the table is full or the key is unusable.
int  wg_add_peer(wg_device *d, const uint8_t remote_static[32]);
int  wg_find_peer(const wg_device *d, const uint8_t remote_static[32]);
void wg_remove_peer(wg_device *d, int idx);

// True when this peer needs a (re)handshake before it can carry traffic.
int  wg_needs_handshake(wg_device *d, int idx);

// True when we received data and have sent nothing back for
// WG_KEEPALIVE_MS: send wg_keepalive now.
int  wg_keepalive_due(wg_device *d, int idx);
int  wg_is_established(wg_device *d, int idx);

// Builds a handshake initiation. `out` must hold WG_INITIATION_SIZE bytes.
int  wg_create_initiation(wg_device *d, int idx, uint8_t *out);

// Handles an inbound message.
//   type 1: writes a WG_RESPONSE_SIZE reply into `reply`
//   type 2: completes a handshake we started
//   type 4: decrypts into `plain`
// Returns the peer index on success, or negative on failure. *plain_len and
// *reply_len say which output was produced.
int  wg_handle(wg_device *d, const uint8_t *msg, size_t len,
               uint8_t *plain, size_t plain_cap, size_t *plain_len,
               uint8_t *reply, size_t reply_cap, size_t *reply_len);

// Encrypts one IP packet for a peer. `out` needs len + 32 bytes.
int  wg_encrypt(wg_device *d, int idx, const uint8_t *plain, size_t len,
                uint8_t *out, size_t out_cap, size_t *out_len);

// A zero-length transport message, which is how WireGuard says "still here".
int  wg_keepalive(wg_device *d, int idx, uint8_t *out, size_t out_cap, size_t *out_len);

#endif
