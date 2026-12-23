#include <string.h>
#include "wireguard.h"
#include "tscrypto.h"

static const char kConstruction[] = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
static const char kIdentifier[]   = "WireGuard v1 zx2c4 Jason@zx2c4.com";
static const char kLabelMac1[]    = "mac1----";

// TAI64 puts the epoch at 2^62, and adds 10 leap seconds for the Unix epoch.
#define TAI64_BASE 4611686018427387914ULL

static const uint8_t kZeroNonce[12] = {0};

static void put32le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static uint32_t get32le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static void put64le(uint8_t *p, uint64_t v) {
    int i;
    for (i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i));
}
static uint64_t get64le(const uint8_t *p) {
    uint64_t v = 0;
    int i;
    for (i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

// ------------------------------------------------------- noise helpers

static void mix_hash(uint8_t h[32], const uint8_t *data, size_t len) {
    blake2s_ctx ctx;
    blake2s_init(&ctx, 32);
    blake2s_update(&ctx, h, 32);
    blake2s_update(&ctx, data, len);
    blake2s_final(&ctx, h);
}

// KDF1: chaining key only.
static void mix_key(uint8_t ck[32], const uint8_t *input, size_t len) {
    uint8_t out[32];
    hkdf_blake2s(out, 32, input, len, ck, 32);
    memcpy(ck, out, 32);
}

// KDF2: advances the chaining key and produces one cipher key.
static void kdf2(uint8_t ck[32], uint8_t key[32], const uint8_t *input, size_t len) {
    uint8_t out[64];
    hkdf_blake2s(out, 64, input, len, ck, 32);
    memcpy(ck, out, 32);
    memcpy(key, out + 32, 32);
    memset(out, 0, sizeof(out));
}

// KDF3: as above plus the tau value the response mixes into the hash.
static void kdf3(uint8_t ck[32], uint8_t tau[32], uint8_t key[32],
                 const uint8_t *input, size_t len) {
    uint8_t out[96];
    hkdf_blake2s(out, 96, input, len, ck, 32);
    memcpy(ck, out, 32);
    memcpy(tau, out + 32, 32);
    memcpy(key, out + 64, 32);
    memset(out, 0, sizeof(out));
}

// mac1 proves the sender knows the recipient's public key, which lets a
// server discard floods cheaply. mac2 is only demanded under load; an empty
// one is correct until a cookie reply says otherwise.
static void compute_mac1(const uint8_t mac1_key[32],
                         const uint8_t *msg, size_t len, uint8_t out[16]) {
    blake2s_keyed(out, 16, mac1_key, 32, msg, len);
}

static void mac1_key_for(const uint8_t static_pub[32], uint8_t out[32]) {
    blake2s_ctx ctx;
    blake2s_init(&ctx, 32);
    blake2s_update(&ctx, kLabelMac1, sizeof(kLabelMac1) - 1);
    blake2s_update(&ctx, static_pub, 32);
    blake2s_final(&ctx, out);
}

static void initial_state(uint8_t ck[32], uint8_t h[32]) {
    blake2s(ck, 32, kConstruction, sizeof(kConstruction) - 1);
    memcpy(h, ck, 32);
    mix_hash(h, (const uint8_t *)kIdentifier, sizeof(kIdentifier) - 1);
}

// ------------------------------------------------------------- device

void wg_device_init(wg_device *d, const uint8_t static_priv[32],
                    wg_peer *peers, int max_peers) {
    uint8_t pub[32];
    x25519_base(pub, static_priv);
    wg_device_init_pub(d, static_priv, pub, peers, max_peers);
}

void wg_device_init_pub(wg_device *d, const uint8_t static_priv[32],
                        const uint8_t static_pub[32],
                        wg_peer *peers, int max_peers) {
    d->peers = peers;
    d->max_peers = peers ? max_peers : 0;
    if (peers && max_peers > 0) memset(peers, 0, sizeof(*peers) * (size_t)max_peers);
    memcpy(d->static_priv, static_priv, 32);
    memcpy(d->static_pub, static_pub, 32);
    mac1_key_for(d->static_pub, d->mac1_key);
    memset(d->last_sent_ts, 0, sizeof(d->last_sent_ts));
}

int wg_find_peer(const wg_device *d, const uint8_t remote_static[32]) {
    int i;
    for (i = 0; i < d->max_peers; i++)
        if (d->peers[i].in_use && memcmp(d->peers[i].remote_static, remote_static, 32) == 0)
            return i;
    return -1;
}

int wg_add_peer(wg_device *d, const uint8_t remote_static[32]) {
    int idx = wg_find_peer(d, remote_static), i;
    wg_peer *p;

    if (idx >= 0) return idx;
    for (i = 0; i < d->max_peers; i++) if (!d->peers[i].in_use) { idx = i; break; }
    if (idx < 0) return -1;

    p = &d->peers[idx];
    memset(p, 0, sizeof(*p));
    memcpy(p->remote_static, remote_static, 32);
    // Precomputed because every handshake needs it and X25519 is the most
    // expensive thing this chip does.
    if (x25519(p->precomputed_ss, d->static_priv, remote_static) != 0) return -1;
    p->in_use = 1;
    return idx;
}

void wg_remove_peer(wg_device *d, int idx) {
    if (idx >= 0 && idx < d->max_peers) memset(&d->peers[idx], 0, sizeof(d->peers[idx]));
}

static uint32_t now(wg_device *d) { return d->now_ms ? d->now_ms(d->ctx) : 0; }

// The previous-keypair slot: defined below, used by the handshake and the
// data path above it.
static int  prev_usable(wg_device *d, wg_peer *p);
static void stash_current(wg_device *d, wg_peer *p);

int wg_is_established(wg_device *d, int idx) {
    wg_peer *p;
    if (idx < 0 || idx >= d->max_peers) return 0;
    p = &d->peers[idx];
    if (!p->in_use) return 0;
    if (p->state == WG_HS_ESTABLISHED &&
        (uint32_t)(now(d) - p->established_ms) < WG_REJECT_AFTER_MS) return 1;
    // A handshake being in flight is not the same as having no session: the
    // keypair it is replacing still carries traffic until it ages out.
    return prev_usable(d, p);
}

int wg_needs_handshake(wg_device *d, int idx) {
    wg_peer *p;
    uint32_t t;
    if (idx < 0 || idx >= d->max_peers) return 0;
    p = &d->peers[idx];
    if (!p->in_use) return 0;
    t = now(d);

    if (p->state == WG_HS_INITIATION_SENT) {
        // Doubling, capped. A peer that is switched off used to cost two
        // X25519s - about 360 ms here at the time - every five seconds for as
        // long as it stayed off, which is most of a core spent on nobody.
        uint32_t wait = WG_REKEY_TIMEOUT_MS;
        uint32_t n = p->hs_attempts > 1 ? p->hs_attempts - 1 : 0;
        if (n > 4) n = 4;
        wait <<= n;
        if (wait > WG_HANDSHAKE_MAX_MS) wait = WG_HANDSHAKE_MAX_MS;
        return (uint32_t)(t - p->handshake_started_ms) > wait;
    }
    if (p->state != WG_HS_ESTABLISHED) return 1;
    // We have been talking into silence: the other side may have dropped
    // its keys (rebooted, or reclaimed the session), and only a handshake
    // tells it ours again. Either side may do this.
    if (p->unanswered &&
        (uint32_t)(t - p->unanswered_since_ms) > WG_KEEPALIVE_MS + WG_REKEY_TIMEOUT_MS)
        return 1;
    // Only the side that started the last handshake rekeys, so both do not
    // fire at once.
    if (!p->initiator) return (uint32_t)(t - p->established_ms) > WG_REJECT_AFTER_MS;
    return (uint32_t)(t - p->established_ms) > WG_REKEY_AFTER_MS;
}

// ---------------------------------------------------------- initiator

int wg_create_initiation(wg_device *d, int idx, uint8_t *out) {
    wg_peer *p;
    uint8_t eph_pub[32], dh[32], key[32], ts[12];
    uint64_t secs;

    if (idx < 0 || idx >= d->max_peers) return -1;
    p = &d->peers[idx];
    if (!p->in_use) return -1;

    // Everything below overwrites the session that may still be carrying
    // traffic, so put it somewhere the data path can still reach it.
    stash_current(d, p);

    initial_state(p->ck, p->h);
    mix_hash(p->h, p->remote_static, 32);

    d->random(d->ctx, p->eph_priv, 32);
    x25519_clamp(p->eph_priv);
    x25519_base(eph_pub, p->eph_priv);

    d->random(d->ctx, (uint8_t *)&p->local_index, 4);

    out[0] = WG_MSG_INITIATION;
    out[1] = out[2] = out[3] = 0;
    put32le(out + 4, p->local_index);
    memcpy(out + 8, eph_pub, 32);

    mix_key(p->ck, eph_pub, 32);
    mix_hash(p->h, eph_pub, 32);

    // es
    if (x25519(dh, p->eph_priv, p->remote_static) != 0) return -1;
    kdf2(p->ck, key, dh, 32);
    chacha20poly1305_seal(out + 40, key, kZeroNonce, d->static_pub, 32, p->h, 32);
    mix_hash(p->h, out + 40, 48);

    // ss, then the timestamp that stops replays
    kdf2(p->ck, key, p->precomputed_ss, 32);
    secs = (d->unix_time ? d->unix_time(d->ctx) : 0) + TAI64_BASE;
    {
        int i;
        for (i = 0; i < 8; i++) ts[i] = (uint8_t)(secs >> (56 - 8 * i));
        memset(ts + 8, 0, 4);       // nanoseconds; whole seconds are enough
        // ...unless a retry or a second peer lands in the same second: the
        // nanoseconds then count up from the last one sent.
        if (memcmp(ts, d->last_sent_ts, 12) <= 0) {
            memcpy(ts, d->last_sent_ts, 12);
            for (i = 11; i >= 8 && ++ts[i] == 0; i--) {}
        }
        memcpy(d->last_sent_ts, ts, 12);
    }
    chacha20poly1305_seal(out + 88, key, kZeroNonce, ts, 12, p->h, 32);
    mix_hash(p->h, out + 88, 28);

    // mac1 over everything so far; mac2 stays zero until a cookie says no.
    {
        uint8_t peer_mac1_key[32];
        mac1_key_for(p->remote_static, peer_mac1_key);
        compute_mac1(peer_mac1_key, out, 116, out + 116);
    }
    memset(out + 132, 0, 16);

    p->state = WG_HS_INITIATION_SENT;
    p->handshake_started_ms = now(d);
    p->hs_attempts++;
    memset(dh, 0, sizeof(dh));
    memset(key, 0, sizeof(key));
    return 0;
}

// Turns the finished handshake into session keys.
static void begin_session(wg_device *d, wg_peer *p, int initiator) {
    uint8_t out[64];
    hkdf_blake2s(out, 64, NULL, 0, p->ck, 32);
    if (initiator) {
        memcpy(p->send_key, out, 32);
        memcpy(p->recv_key, out + 32, 32);
    } else {
        memcpy(p->recv_key, out, 32);
        memcpy(p->send_key, out + 32, 32);
    }
    p->send_counter = 0;
    p->recv_highest = 0;
    p->recv_window = 0;
    p->initiator = initiator;
    p->state = WG_HS_ESTABLISHED;
    p->established_ms = now(d);
    p->hs_attempts = 0;
    p->unanswered = 0;
    p->owe_keepalive = 0;
    memset(out, 0, sizeof(out));
    memset(p->ck, 0, 32);
    memset(p->eph_priv, 0, 32);
}

static int consume_response(wg_device *d, const uint8_t *msg, size_t len) {
    int i;
    uint8_t ck[32], h[32], tau[32], key[32], dh[32], nothing[1];
    uint32_t receiver;

    if (len != WG_RESPONSE_SIZE) return -1;
    receiver = get32le(msg + 8);

    for (i = 0; i < d->max_peers; i++) {
        wg_peer *p = &d->peers[i];
        if (!p->in_use || p->state != WG_HS_INITIATION_SENT) continue;
        if (p->local_index != receiver) continue;

        memcpy(ck, p->ck, 32);
        memcpy(h, p->h, 32);

        mix_hash(h, msg + 12, 32);          // their ephemeral
        mix_key(ck, msg + 12, 32);

        // ee
        if (x25519(dh, p->eph_priv, msg + 12) != 0) return -1;
        mix_key(ck, dh, 32);
        // se
        if (x25519(dh, d->static_priv, msg + 12) != 0) return -1;
        mix_key(ck, dh, 32);

        // psk is all zeros for Tailscale
        {
            uint8_t psk[32];
            memset(psk, 0, sizeof(psk));
            kdf3(ck, tau, key, psk, 32);
        }
        mix_hash(h, tau, 32);

        if (chacha20poly1305_open(nothing, key, kZeroNonce, msg + 44, 16, h, 32) != 0)
            return -2;

        p->remote_index = get32le(msg + 4);
        memcpy(p->ck, ck, 32);
        begin_session(d, p, 1);
        memset(ck, 0, 32); memset(key, 0, 32); memset(dh, 0, 32);
        return i;
    }
    return -1;
}

// ---------------------------------------------------------- responder

static int consume_initiation(wg_device *d, const uint8_t *msg, size_t len,
                              uint8_t *reply, size_t reply_cap, size_t *reply_len) {
    uint8_t ck[32], h[32], key[32], dh[32], remote_static[32], ts[12];
    uint8_t eph_pub[32], eph_priv[32], tau[32];
    int idx;
    wg_peer *p;

    if (len != WG_INITIATION_SIZE || reply_cap < WG_RESPONSE_SIZE) return -1;

    // mac1 first: it is cheap and rejects anything not meant for us.
    {
        uint8_t mac[16];
        compute_mac1(d->mac1_key, msg, 116, mac);
        if (ts_memcmp_ct(mac, msg + 116, 16) != 0) return -1;
    }

    initial_state(ck, h);
    mix_hash(h, d->static_pub, 32);
    mix_key(ck, msg + 8, 32);
    mix_hash(h, msg + 8, 32);

    // es
    if (x25519(dh, d->static_priv, msg + 8) != 0) return -1;
    kdf2(ck, key, dh, 32);
    if (chacha20poly1305_open(remote_static, key, kZeroNonce, msg + 40, 48, h, 32) != 0)
        return -2;
    mix_hash(h, msg + 40, 48);

    // A stranger, unless the caller keeps sessions only for peers in use
    // and makes room for this one now.
    idx = wg_find_peer(d, remote_static);
    if (idx < 0 && d->on_unknown_peer) idx = d->on_unknown_peer(d->ctx, remote_static);
    if (idx < 0 || idx >= d->max_peers || !d->peers[idx].in_use) return -3;
    p = &d->peers[idx];

    // ss
    kdf2(ck, key, p->precomputed_ss, 32);
    if (chacha20poly1305_open(ts, key, kZeroNonce, msg + 88, 28, h, 32) != 0) return -2;
    mix_hash(h, msg + 88, 28);

    // Big-endian seconds then nanoseconds, so bytewise order is time order.
    // Checked before anything about the peer changes.
    if (memcmp(ts, p->last_timestamp, 12) <= 0) return -4;
    memcpy(p->last_timestamp, ts, 12);

    // Now the response.
    d->random(d->ctx, eph_priv, 32);
    x25519_clamp(eph_priv);
    x25519_base(eph_pub, eph_priv);
    // The peer is rekeying. Its packets already in flight under the old keys
    // are still on their way, so keep that keypair before taking a new index.
    stash_current(d, p);
    d->random(d->ctx, (uint8_t *)&p->local_index, 4);
    p->remote_index = get32le(msg + 4);

    reply[0] = WG_MSG_RESPONSE;
    reply[1] = reply[2] = reply[3] = 0;
    put32le(reply + 4, p->local_index);
    put32le(reply + 8, p->remote_index);
    memcpy(reply + 12, eph_pub, 32);

    mix_hash(h, eph_pub, 32);
    mix_key(ck, eph_pub, 32);

    // ee, then se from their static
    if (x25519(dh, eph_priv, msg + 8) != 0) return -1;
    mix_key(ck, dh, 32);
    if (x25519(dh, eph_priv, remote_static) != 0) return -1;
    mix_key(ck, dh, 32);

    {
        uint8_t psk[32];
        memset(psk, 0, sizeof(psk));
        kdf3(ck, tau, key, psk, 32);
    }
    mix_hash(h, tau, 32);
    chacha20poly1305_seal(reply + 44, key, kZeroNonce, NULL, 0, h, 32);
    mix_hash(h, reply + 44, 16);

    {
        uint8_t peer_mac1_key[32];
        mac1_key_for(p->remote_static, peer_mac1_key);
        compute_mac1(peer_mac1_key, reply, 60, reply + 60);
    }
    memset(reply + 76, 0, 16);
    *reply_len = WG_RESPONSE_SIZE;

    memcpy(p->ck, ck, 32);
    begin_session(d, p, 0);
    memset(ck, 0, 32); memset(key, 0, 32); memset(dh, 0, 32);
    memset(eph_priv, 0, 32);
    return idx;
}

// --------------------------------------------------------- transport

static void counter_nonce(uint8_t nonce[12], uint64_t counter) {
    memset(nonce, 0, 4);
    put64le(nonce + 4, counter);
}

// A 64-packet sliding window: enough for the reordering a WiFi link causes,
// and it is what stops a replayed packet from being accepted twice.
static int window_check_and_set(uint64_t *highest, uint64_t *window,
                                uint64_t counter) {
    if (counter > *highest) {
        uint64_t shift = counter - *highest;
        *window = shift >= 64 ? 0 : (*window << shift);
        *window |= 1;
        *highest = counter;
        return 0;
    }
    {
        uint64_t back = *highest - counter;
        if (back >= 64) return -1;                 // too old
        if (*window & (1ULL << back)) return -1;   // already seen
        *window |= (1ULL << back);
        return 0;
    }
}

// True while the keypair a rekey replaced can still be used. Expiring it here
// is also where its key material gets wiped.
static int prev_usable(wg_device *d, wg_peer *p) {
    if (!p->prev.valid) return 0;
    if ((uint32_t)(now(d) - p->prev.established_ms) < WG_REJECT_AFTER_MS) return 1;
    memset(&p->prev, 0, sizeof(p->prev));
    return 0;
}

// Sets the live session aside before a handshake overwrites it, so traffic
// keeps flowing while the new one is negotiated.
static void stash_current(wg_device *d, wg_peer *p) {
    if (p->state != WG_HS_ESTABLISHED) return;
    if ((uint32_t)(now(d) - p->established_ms) >= WG_REJECT_AFTER_MS) return;
    memcpy(p->prev.send_key, p->send_key, 32);
    memcpy(p->prev.recv_key, p->recv_key, 32);
    p->prev.send_counter   = p->send_counter;
    p->prev.recv_highest   = p->recv_highest;
    p->prev.recv_window    = p->recv_window;
    p->prev.local_index    = p->local_index;
    p->prev.remote_index   = p->remote_index;
    p->prev.established_ms = p->established_ms;
    p->prev.valid          = 1;
}

int wg_encrypt(wg_device *d, int idx, const uint8_t *plain, size_t len,
               uint8_t *out, size_t out_cap, size_t *out_len) {
    wg_peer *p;
    uint8_t nonce[12];
    const uint8_t *key;
    uint64_t *send_counter;
    uint32_t remote;

    if (idx < 0 || idx >= d->max_peers) return -1;
    p = &d->peers[idx];
    if (!p->in_use) return -1;
    if (len > WG_MAX_PACKET) return -1;
    if (out_cap < WG_TRANSPORT_HEADER + len + WG_TAG_LEN) return -1;

    if (p->state == WG_HS_ESTABLISHED &&
        (uint32_t)(now(d) - p->established_ms) < WG_REJECT_AFTER_MS) {
        key = p->send_key;
        send_counter = &p->send_counter;
        remote = p->remote_index;
    } else if (prev_usable(d, p)) {
        // A handshake is in flight and the keys it will replace are still
        // good. Refusing here would stop the tunnel for a round trip every
        // two minutes, and for good if the handshake went missing.
        key = p->prev.send_key;
        send_counter = &p->prev.send_counter;
        remote = p->prev.remote_index;
    } else {
        return -1;
    }

    out[0] = WG_MSG_TRANSPORT;
    out[1] = out[2] = out[3] = 0;
    put32le(out + 4, remote);
    put64le(out + 8, *send_counter);

    counter_nonce(nonce, *send_counter);
    chacha20poly1305_seal(out + WG_TRANSPORT_HEADER, key, nonce,
                          plain, len, NULL, 0);
    (*send_counter)++;
    p->tx_packets++;
    p->last_send_ms = now(d);
    p->owe_keepalive = 0;
    if (len > 0 && !p->unanswered) {
        p->unanswered = 1;
        p->unanswered_since_ms = p->last_send_ms;
    }
    *out_len = WG_TRANSPORT_HEADER + len + WG_TAG_LEN;
    return 0;
}

int wg_keepalive_due(wg_device *d, int idx) {
    wg_peer *p;
    if (idx < 0 || idx >= d->max_peers) return 0;
    p = &d->peers[idx];
    return p->in_use && p->owe_keepalive &&
           (uint32_t)(now(d) - p->owe_keepalive_since_ms) >= WG_KEEPALIVE_MS;
}

int wg_keepalive(wg_device *d, int idx, uint8_t *out, size_t out_cap, size_t *out_len) {
    return wg_encrypt(d, idx, NULL, 0, out, out_cap, out_len);
}

static int consume_transport(wg_device *d, const uint8_t *msg, size_t len,
                             uint8_t *plain, size_t plain_cap, size_t *plain_len) {
    uint32_t receiver;
    uint64_t counter;
    uint8_t nonce[12];
    size_t ctlen;
    int i;

    if (len < WG_TRANSPORT_HEADER + WG_TAG_LEN) return -1;
    receiver = get32le(msg + 4);
    counter = get64le(msg + 8);
    ctlen = len - WG_TRANSPORT_HEADER;
    if (ctlen - WG_TAG_LEN > plain_cap) return -1;
    counter_nonce(nonce, counter);

    for (i = 0; i < d->max_peers; i++) {
        wg_peer *p = &d->peers[i];
        const uint8_t *key = NULL;
        uint64_t *highest = NULL, *window = NULL;

        if (!p->in_use) continue;

        if (p->state == WG_HS_ESTABLISHED && p->local_index == receiver &&
            (uint32_t)(now(d) - p->established_ms) <= WG_REJECT_AFTER_MS) {
            key = p->recv_key;
            highest = &p->recv_highest;
            window = &p->recv_window;
        } else if (prev_usable(d, p) && p->prev.local_index == receiver) {
            // Sent under the keypair a rekey replaced. Dropping these is what
            // made every rekey look like a burst of packet loss.
            key = p->prev.recv_key;
            highest = &p->prev.recv_highest;
            window = &p->prev.recv_window;
        } else {
            continue;
        }

        if (chacha20poly1305_open(plain, key, nonce,
                                  msg + WG_TRANSPORT_HEADER, ctlen, NULL, 0) != 0)
            return -2;
        // Only after the tag verifies: an attacker must not be able to poke
        // holes in the replay window with forged packets.
        if (window_check_and_set(highest, window, counter) != 0) return -4;

        *plain_len = ctlen - WG_TAG_LEN;
        p->rx_packets++;
        p->last_recv_ms = now(d);
        p->unanswered = 0;
        if (*plain_len && !p->owe_keepalive) {
            p->owe_keepalive = 1;
            p->owe_keepalive_since_ms = p->last_recv_ms;
        }
        return i;
    }
    return -1;
}

int wg_handle(wg_device *d, const uint8_t *msg, size_t len,
              uint8_t *plain, size_t plain_cap, size_t *plain_len,
              uint8_t *reply, size_t reply_cap, size_t *reply_len) {
    if (len < 4) return -1;
    if (plain_len) *plain_len = 0;
    if (reply_len) *reply_len = 0;

    switch (msg[0]) {
    case WG_MSG_INITIATION:
        return consume_initiation(d, msg, len, reply, reply_cap, reply_len);
    case WG_MSG_RESPONSE:
        return consume_response(d, msg, len);
    case WG_MSG_TRANSPORT:
        return consume_transport(d, msg, len, plain, plain_cap, plain_len);
    case WG_MSG_COOKIE:
        // Only sent when a peer is under load. Ignoring it costs a retry.
        return -1;
    default:
        return -1;
    }
}
