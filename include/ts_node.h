// A Tailscale node as a library: control plane, relay, path discovery and
// WireGuard behind one non-blocking API.
//
// The tailnet's ACLs are enforced here (ts_filter.h): tun_output sees only
// what they allow a peer to send, and replies to what this node sent. Until
// control has sent the rules, nothing new gets in.
//
// The engine owns no task, no socket and no clock. The integrator runs it in
// one task and serialises every call:
//
//     for (;;) {
//         uint32_t now = now_ms();
//         uint32_t next = ts_node_tick(node, now);
//         wait until a socket is readable, a tunnel packet is queued, or
//         `next` arrives - whichever is first - feeding what arrived through
//         ts_node_udp_input() / ts_node_tun_input() on the way.
//     }
//
// Nothing here blocks on I/O. Streams are pulled until they say
// TS_IO_WOULDBLOCK; datagrams are pushed in by the caller. Crypto does run
// inside calls, and X25519 is what costs: 34 ms each on an ESP32-S3 at
// 160 MHz. A tick starts at most one WireGuard handshake (two of
// them) and feeds at most a bounded slice of netmap, returning a deadline of
// `now` when more is waiting; but a tick that also opens a connection, or a
// datagram that gives a peer its first session (two more), adds to that.
//
// Callbacks are made from inside ts_node_* calls, on the caller's task. They
// must not call back into the engine. Which ones each call can make:
//
//   ts_node_init                 none
//   ts_node_start                state_load, state_save (first boot only),
//                                random, unix_time, log, on_event(STATE)
//   ts_node_stop                 stream_close, log,
//                                on_event(STATE, ADDRESS, RELAY)
//   ts_node_set_link             stream_close, log, on_event(STATE, RELAY)
//   ts_node_logout               log, on_event(STATE); the request itself and
//                                the erase go out in later ticks
//   ts_node_tick                 any of them
//   ts_node_udp_input            udp_send, stream_write, tun_output, random,
//                                unix_time, log, on_event(PEERS)
//   ts_node_tun_input            udp_send, stream_write, log
//   ts_node_resolve, get_status,
//   peer_at, login_url, mem_size none, and they change nothing
//
// Nothing outside tick opens a stream or reads one. The input calls write to
// a relay's only when a burst has filled its queue.
//
// Configuration is fixed at init. To change the hostname, the auth key or the
// limits, call ts_node_stop, then ts_node_init and ts_node_start again: the
// identity and registration come back through state_load.
//
// Secrets never leave through the log: no auth key, no private key, and no
// login URL (it grants a login while it is valid; use ts_node_login_url).
// The auth key is not stored in the state blob either: the integrator keeps
// it and passes it in every config.
//
// Memory is decided once, at init, from ts_node_limits: the engine lives in
// one block the caller provides and never allocates afterwards. The netmap is
// streamed and forgotten, never held whole.
#ifndef TS_NODE_H
#define TS_NODE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// ------------------------------------------------------------------ basics

// Stream results, the same as ts_io.h's.
#ifndef TS_IO_ERROR
#define TS_IO_ERROR      (-1)
#define TS_IO_WOULDBLOCK (-2)
#endif

// Addresses are always 16 bytes; IPv4 is v4-mapped (::ffff:a.b.c.d), as on
// the DISCO wire. The first version sends and accepts IPv4 only.
typedef struct { uint8_t b[16]; } ts_node_ip;

// The tunnel MTU the integrator's interface should use: Tailscale's default.
#define TS_NODE_MTU 1280

// Largest opaque state blob the engine will ask to save.
#define TS_NODE_STATE_MAX 256

#define TS_NODE_NAME_MAX 64     // a DNS label or a MagicDNS FQDN, with NUL

// Subnets one node can advertise, and peers it can insist on keeping.
#define TS_NODE_MAX_ROUTES 4
#define TS_NODE_MAX_WANTED 8

typedef struct ts_node ts_node;

// ------------------------------------------------------------------ config

typedef enum {
    TS_NODE_STREAM_CONTROL = 0,   // plain TCP; Noise runs inside it
    TS_NODE_STREAM_RELAY          // TLS, certificate checked against `host`
} ts_node_stream_kind;

typedef enum {
    TS_NODE_LOG_ERROR = 0,
    TS_NODE_LOG_WARN,
    TS_NODE_LOG_INFO,
    TS_NODE_LOG_DEBUG
} ts_node_log_level;

typedef enum {
    TS_NODE_EV_STATE = 0,      // ev->state changed
    TS_NODE_EV_ADDRESS,        // our tailnet address was given (ev->has_addr)
                               // or lost; bring the interface up or down
    TS_NODE_EV_LOGIN_URL,      // interactive login: show ts_node_login_url()
    TS_NODE_EV_PEERS,          // the peer table changed
    TS_NODE_EV_RELAY,          // relay connected (ev->region) or lost (0)
    TS_NODE_EV_KEY_EXPIRY,     // ev->key_expiry changed
    TS_NODE_EV_LOGGED_OUT,     // ts_node_logout() finished; state erased
    TS_NODE_EV_ROUTES          // the subnets ts_node_route_at() lists changed
} ts_node_event_kind;

typedef enum {
    TS_NODE_STOPPED = 0,       // before start, after stop
    TS_NODE_NO_LINK,           // set_link said the network is down
    TS_NODE_CONNECTING,        // opening the control connection
    TS_NODE_REGISTERING,
    TS_NODE_NEEDS_LOGIN,       // no auth key: waiting for a human at the URL
    TS_NODE_RUNNING,           // netmap received, address assigned
    TS_NODE_BACKOFF,           // waiting to retry after a failure
    TS_NODE_KEY_EXPIRED,       // re-registering; see ts_node_status.key_expiry
    TS_NODE_LOGGED_OUT,
    TS_NODE_FAILED             // retrying will not help: last_error says why
} ts_node_state;

typedef enum {
    TS_NODE_ERR_NONE = 0,
    TS_NODE_ERR_CONTROL,       // control plane unreachable or broke the session;
                               // cleared by the next map, as RATE_LIMITED is
    TS_NODE_ERR_AUTH,          // auth key or login refused
    TS_NODE_ERR_RATE_LIMITED,  // 429; backing off for minutes
    TS_NODE_ERR_KEY_EXPIRED,   // cleared once a new key is registered
    TS_NODE_ERR_CLOCK,         // unix_time() says the clock is not set; no
                               // WireGuard handshake is possible without it;
                               // cleared once it is
    TS_NODE_ERR_STATE_SAVE,    // state_save failed; keys are not persisted
    TS_NODE_ERR_RELAY,         // relay unreachable; cleared once one is up
    TS_NODE_ERR_TABLE_FULL,    // more peers than max_peers; some dropped
    TS_NODE_ERR_FILTER_FULL    // packet filter larger than its limit; inbound
                               // connections are refused (fail closed)
} ts_node_error;

typedef struct {
    ts_node_event_kind kind;
    ts_node_state      state;        // TS_NODE_EV_STATE
    ts_node_ip         addr;         // TS_NODE_EV_ADDRESS
    int                has_addr;
    uint8_t            prefix_len;   // TS_NODE_EV_ADDRESS: 32 for IPv4
    uint16_t           region;       // TS_NODE_EV_RELAY: 0 when lost
    int64_t            key_expiry;   // TS_NODE_EV_KEY_EXPIRY: unix s, 0 = never
} ts_node_event;

typedef struct {
    // --- streams. At most 1 + max_relays handles are open at any time.

    // Starts connecting and returns at once: a handle >= 0, or < 0 if no
    // stream can be opened now (the engine backs off and retries). Name
    // resolution, TCP connect and the TLS handshake all happen behind this;
    // until they finish, read and write return TS_IO_WOULDBLOCK.
    int  (*stream_open)(void *ctx, ts_node_stream_kind kind,
                        const char *host, uint16_t port);
    // > 0 bytes read, 0 on clean EOF, TS_IO_WOULDBLOCK or TS_IO_ERROR.
    int  (*stream_read)(void *ctx, int h, uint8_t *buf, size_t len);
    // Bytes accepted (1..len; partial is fine), TS_IO_WOULDBLOCK or
    // TS_IO_ERROR. On a relay stream, a write that would block is repeated
    // with the same bytes and length, though perhaps from another address,
    // which is what mbedTLS asks for. While a write is pending, tick returns
    // short deadlines rather than asking the caller to watch for writability.
    // A write that blocks instead stalls the whole engine for as long,
    // direct-path WireGuard traffic included, so it should not.
    int  (*stream_write)(void *ctx, int h, const uint8_t *buf, size_t len);
    void (*stream_close)(void *ctx, int h);

    // --- UDP, from the socket bound to ts_node_config.udp_port.
    // Returns 0 if sent. Failures are dropped, as UDP would.
    int  (*udp_send)(void *ctx, const ts_node_ip *ip, uint16_t port,
                     const uint8_t *buf, size_t len);

    // --- tunnel. A decrypted packet that passed the filter, for the stack:
    // IPv4, from the address of the peer that sent it, to ours or to a
    // subnet we advertise.
    void (*tun_output)(void *ctx, const uint8_t *pkt, size_t len);

    // --- everything else that happens.
    void (*on_event)(void *ctx, const ts_node_event *ev);

    // --- persistent state: keys, registration, the last relay that worked.
    // An opaque blob of at most TS_NODE_STATE_MAX bytes, saved only when it
    // changes (rarely: first boot, re-registration, a new relay region).
    // load returns its length, 0 if there is none, < 0 on error.
    // save with len 0 means erase. Returns 0 on success.
    int  (*state_load)(void *ctx, uint8_t *buf, size_t cap);
    int  (*state_save)(void *ctx, const uint8_t *buf, size_t len);

    // --- platform.
    void     (*random)(void *ctx, uint8_t *buf, size_t n);   // a CSPRNG
    // Wall-clock seconds since 1970, or 0 if not known yet.
    int64_t  (*unix_time)(void *ctx);
    // Optional. Messages are complete lines; see the secrets rule above.
    void     (*log)(void *ctx, ts_node_log_level level, const char *msg);

    void *ctx;
} ts_node_callbacks;

// Zero in any field means its default: 32 peers, 8 sessions, 64 filter
// entries, 16 flows, 1 relay, 4 staged packets. Except max_routes, where zero
// means none.
typedef struct {
    // Peer records kept from the netmap: identity, keys, address, name.
    // Cheap (~150 B). A tailnet with more peers than this keeps the ones it
    // has room for, preferring wanted_peers and online peers, and reports
    // TS_NODE_ERR_TABLE_FULL with the count dropped.
    uint16_t max_peers;
    // Peers with live state: path discovery and a WireGuard session
    // (~1 KB). Given only to peers that send or receive traffic, and
    // reclaimed from the least recently used one when full. Peers without
    // a session get no probes and no handshakes.
    uint16_t max_sessions;
    // Packet filter entries, 16 bytes each. A rule takes one, plus one for
    // each IPv4 source range and each destination port range; each named
    // group of rules control sends takes one more. Rules for other
    // destinations are discarded while parsing. Control lists sources by
    // address, so a rule for a group of 50 devices is some 50 entries.
    uint16_t max_filter_entries;
    // UDP flows this node opened, whose replies the filter lets back in
    // although no rule would (a DNS lookup, say). TCP needs none: a reply
    // cannot open a connection. When full, the one idle longest goes.
    uint16_t max_flows;
    // Simultaneous relay (DERP) connections; each one is a TLS session on
    // the integrator's side. With 1, a peer homed in another region is
    // reachable only over a direct path.
    uint8_t  max_relays;
    // Outbound packets held while their sessions' handshakes are in
    // progress, so the first packet of a connection is not lost while the
    // session comes up. One pool shared by every handshake (~1.3 KB each);
    // a packet waits at most 10 s.
    uint8_t  staged_packets;
    // Subnets behind other peers this node may use, 8 bytes each. Zero, the
    // default, ignores them all, like Tailscale's --accept-routes=false:
    // anything for a subnet is then TS_NODE_TX_NO_ROUTE. See ts_node_route_at.
    uint16_t max_routes;
} ts_node_limits;

typedef struct {
    const char *hostname;
    // NULL selects interactive login: the engine raises TS_NODE_EV_LOGIN_URL
    // and waits. At most 127 characters. Real devices use a tagged,
    // non-ephemeral key: the node keys of tagged devices do not expire by
    // default. When a node key does expire, the engine replaces it and stays
    // the same device, using this key if control still takes it, and an
    // interactive login if not.
    const char *auth_key;
    int         ephemeral;
    // Tags to ask for when registering, "tag:sensor,tag:home", at most 95
    // characters; NULL for none. The tailnet's policy must let the key, or
    // whoever logs in, own them (tagOwners), else control refuses the
    // registration. They make an interactive login as good as a tagged key:
    // the node key doesn't expire. A node already registered keeps asking for
    // the ones it registered with, whatever this says, until it logs out:
    // control expires the key of a node that asks for others.
    const char *tags;

    // NULL / 0 / NULL select Tailscale's: controlplane.tailscale.com:80 and
    // its pinned key.
    const char    *control_host;
    uint16_t       control_port;
    const uint8_t *control_key;     // 32 bytes

    // The local port the integrator's UDP socket is bound to (41641 by
    // convention). Advertised to peers as part of our endpoints.
    uint16_t udp_port;

    // Subnets offered to the tailnet, e.g. "192.168.1.0/24" (at most 23
    // characters each). Forwarding them
    // is the integrator's job; the engine only advertises them and lets
    // packets for them through to tun_output. NULL / 0 for none; at most
    // TS_NODE_MAX_ROUTES.
    const char *const *advertise_routes;
    int                nroutes;

    // Peers to keep whatever the table pressure, by MagicDNS short name
    // (an MQTT broker, say). NULL / 0 for none; at most TS_NODE_MAX_WANTED.
    const char *const *wanted_peers;
    int                nwanted;

    ts_node_limits    limits;
    ts_node_callbacks cb;
} ts_node_config;

// ------------------------------------------------------------- lifecycle

// For a device that held a machine key and a node key before it used this
// engine: writes the state blob the engine would have saved for that
// identity, for state_load to return, so the device stays the same node in
// the tailnet across the change. `registered` says whether control had
// accepted that node key; `relay_region` is a relay known to work, or 0.
// Returns the blob's length, or -1 if `cap` is too small.
int      ts_node_state_import(uint8_t *out, size_t cap,
                              const uint8_t machine_priv[32],
                              const uint8_t node_priv[32],
                              int registered, uint16_t relay_region);

// Bytes of memory the engine needs for these limits.
size_t   ts_node_mem_size(const ts_node_limits *limits);

// Builds the engine inside `mem`, which must stay valid until it is no longer
// used and be aligned for any type (malloc's alignment). Strings in `cfg` are
// copied. Returns NULL if `size` is too small or `cfg` is unusable: a
// required callback missing (all but tun_output, on_event, state_load,
// state_save, unix_time and log are required), a string too long, or limits
// out of range (more sessions than peers, say). No callback is made here.
ts_node *ts_node_init(void *mem, size_t size, const ts_node_config *cfg);

// Loads state (or creates and saves fresh keys) and starts connecting once
// a link is set.
int      ts_node_start(ts_node *n, uint32_t now_ms);

// Closes every stream and goes quiet, keeping keys and registration.
// ts_node_start resumes.
void     ts_node_stop(ts_node *n);

// Does whatever is due and returns the time of the next deadline, in the same
// clock as now_ms. Comparisons are wrap-safe: wait (int32_t)(next - now) ms,
// treating zero or negative as "call again now".
uint32_t ts_node_tick(ts_node *n, uint32_t now_ms);

typedef struct {
    ts_node_ip addr;          // this device's address on its local network
    uint8_t    prefix_len;    // of that network, for scoring peers' endpoints
} ts_node_link;

// The local network came up or changed (`link` set), or went down (NULL).
// Up or changed: stale streams are dropped, backoff is reset, endpoints are
// re-learned and re-announced. Down: everything waits for the next call.
void     ts_node_set_link(ts_node *n, uint32_t now_ms, const ts_node_link *link);

// Tells the control plane this node is leaving, then erases the stored state
// (state_save with len 0). Finishes over later ticks with
// TS_NODE_EV_LOGGED_OUT; the node is then in TS_NODE_LOGGED_OUT until a new
// ts_node_start registers it afresh.
int      ts_node_logout(ts_node *n, uint32_t now_ms);

// --------------------------------------------------------------- traffic

// A datagram that arrived on the UDP socket. The engine may decrypt it in
// place, so `buf` must be writable.
void     ts_node_udp_input(ts_node *n, uint32_t now_ms,
                           const ts_node_ip *src, uint16_t src_port,
                           uint8_t *buf, size_t len);

typedef enum {
    TS_NODE_TX_SENT = 0,
    TS_NODE_TX_STAGED,        // held until a handshake completes
    TS_NODE_TX_NO_ROUTE,      // no peer has this destination
    TS_NODE_TX_NO_PATH,       // the peer is known but unreachable right now
    TS_NODE_TX_DROPPED        // full staging, oversize, malformed, stopped
} ts_node_tx;

// An IP packet from the stack, for a tailnet destination. Copied; the caller
// keeps `pkt`. The destination is a peer's own tailnet address or, with
// max_routes set, an address in a subnet ts_node_route_at lists: the
// narrowest one that has it wins. The source should be our tailnet address,
// the only one a subnet router can be expected to answer.
ts_node_tx ts_node_tun_input(ts_node *n, uint32_t now_ms,
                             const uint8_t *pkt, size_t len);

// ---------------------------------------------------------------- lookups

// Resolves a peer's name from the netmap: "host", "host.tailnet.ts.net" or
// "host.tailnet.ts.net.", case-insensitive. Also answers for this node.
// Returns 0 and fills `out`, or -1 if no such peer is known (or the table
// dropped it; wanted_peers prevents that).
int      ts_node_resolve(const ts_node *n, const char *name, ts_node_ip *out);

// -------------------------------------------------------------- status

typedef enum {
    TS_NODE_PATH_NONE = 0,
    TS_NODE_PATH_DIRECT,
    TS_NODE_PATH_RELAY
} ts_node_path;

typedef struct {
    ts_node_state state;
    ts_node_error last_error;
    char          last_error_msg[160];

    ts_node_ip    addr;
    int           has_addr;
    char          name[TS_NODE_NAME_MAX];     // our MagicDNS FQDN, no final dot
    char          tailnet[TS_NODE_NAME_MAX];  // e.g. "tail1234.ts.net"
    int64_t       key_expiry;                 // unix seconds; 0 = never

    uint16_t      relay_region;               // 0 when not connected
    char          relay_code[8];              // "fra", "ams", ...
    ts_node_ip    public_ip;                  // as STUN or a peer saw us
    uint16_t      public_port;
    int           has_public;

    // peers_dropped: peers the last full netmap listed that the table had
    // no room for.
    uint16_t      peers_known, peers_online, peers_dropped;
    uint16_t      sessions, peers_direct, peers_relayed;

    // Per advertised route, in config order: 1 approved, 0 not, -1 unknown.
    int8_t        route_approved[TS_NODE_MAX_ROUTES];

    // Subnets in use, and those left out for want of room: max_routes, or
    // more than TS_MAX_PEER_ROUTES behind one peer. A subnet left out is
    // taken up the next time control describes its peer.
    uint16_t      routes, routes_dropped;

    uint32_t      tx_packets, rx_packets;
    uint32_t      filter_dropped, staged_dropped, no_route;
    uint32_t      control_sessions, relay_reconnects, handshakes;
} ts_node_status;

typedef struct {
    uint64_t     id;
    char         name[TS_NODE_NAME_MAX];      // short name
    // What it says it runs, cut to fit: "linux", "windows", "iOS"; every
    // node of this engine says "esp32". Empty if control did not tell.
    char         os[12];
    ts_node_ip   addr;
    int          online;
    uint16_t     home_region;
    ts_node_path path;
    ts_node_ip   direct_ip;                   // when path is DIRECT
    uint16_t     direct_port;
    uint16_t     latency_ms;                  // last DISCO round trip
    int          has_session;
    uint32_t     last_handshake_ms;           // in the now_ms clock; 0 = never
    uint32_t     tx_packets, rx_packets;
} ts_node_peer_info;

void        ts_node_get_status(const ts_node *n, ts_node_status *out);
// Peers by index, 0 .. peers_known - 1. Returns -1 past the end.
int         ts_node_peer_at(const ts_node *n, int index, ts_node_peer_info *out);

typedef struct {
    ts_node_ip   net;
    uint8_t      prefix_len;                  // of the IPv4 network, 1..32
    uint64_t     peer_id;                     // who it goes through now
    int          online;
} ts_node_route;

// The subnets reachable through peers, by index: what the integrator must
// route into the tunnel besides the tailnet's own 100.64.0.0/10, and no more.
// Read them again on TS_NODE_EV_ROUTES. -1 past the end.
//
// Left out: the local network and the subnets we advertise ourselves, which
// win over the same subnet or a narrower one behind a peer; default routes,
// since exit nodes are not supported; and IPv6. A subnet two peers offer is
// listed once and goes through one that is online; no event tells when that
// changes hands.
int         ts_node_route_at(const ts_node *n, int index, ts_node_route *out);
// The interactive login URL, or "" when none is pending. Valid until the
// next call into the engine.
const char *ts_node_login_url(const ts_node *n);

#ifdef __cplusplus
}
#endif

#endif
