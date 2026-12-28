// Netmap parsing: /machine/map response -> one peer at a time.
//
// The response body is a sequence of [4-byte little-endian length][JSON]
// messages, and each message can be hundreds of kilobytes. Nothing here ever
// holds a whole message: the framer strips lengths incrementally, the JSON
// parser runs in push mode, and each peer is handed to a callback and then
// forgotten. That is what keeps a 300-peer tailnet inside a WROOM-32U.
#ifndef TS_NETMAP_H
#define TS_NETMAP_H

#include <stddef.h>
#include <stdint.h>
#include "json_stream.h"
#include "ts_filter.h"

#ifndef TS_MAX_ADDRS
#define TS_MAX_ADDRS 2          // one IPv4 + one IPv6 per node
#endif
#ifndef TS_MAX_ENDPOINTS
#define TS_MAX_ENDPOINTS 6
#endif
// Subnets kept from one peer's AllowedIPs; its own address takes a place too.
#ifndef TS_MAX_PEER_ROUTES
#define TS_MAX_PEER_ROUTES 16
#endif
#define TS_ADDR_STR 48
#define TS_NAME_STR 64
#define TS_OS_STR 12

typedef struct {
    uint32_t net;                       // IPv4, host order, no host bits set
    uint8_t  bits;                      // prefix length
} ts_route4;

typedef struct {
    uint64_t id;                        // NodeID, stable across updates
    char     name[TS_NAME_STR];
    char     os[TS_OS_STR];             // Hostinfo.OS: "linux", "iOS", "esp32"
    uint8_t  node_key[32];
    uint8_t  disco_key[32];
    int      has_node_key;
    int      has_disco_key;
    char     addrs[TS_MAX_ADDRS][TS_ADDR_STR];
    int      naddrs;
    // What control wants routed to this peer: its AllowedIPs, IPv4 only, its
    // own address included.
    ts_route4 routes[TS_MAX_PEER_ROUTES];
    int      nroutes;
    int      dropped_routes;         // did not fit
    char     endpoints[TS_MAX_ENDPOINTS][TS_ADDR_STR];
    uint8_t  endpoint_score[TS_MAX_ENDPOINTS];
    int      nendpoints;
    int      has_endpoints;          // the list was there, even if empty
    int      dropped_endpoints;      // did not beat anything we already had
    uint16_t home_derp;
    int      online;
    int      has_online;
    // Control marks a peer whose node key has expired. Its key is no good
    // for a handshake any more, so nothing should be sent to it.
    int      expired;
    int64_t  key_expiry;             // Unix seconds, 0 for never
    int      has_key_expiry;
    // May answer us but not start anything: shared into the tailnet, or not
    // signed by its lock, whatever the packet filter says.
    int      jailed;
    int      from_changed;              // arrived in PeersChanged, not Peers
} ts_peer;

#ifndef TS_MAX_DERP_REGIONS
// The whole map. Keeping a prefix of it does not work: the regions arrive in
// no particular order, so the one our peers use may simply not be in the
// first handful. At 58 bytes each this is under 2 KB.
#define TS_MAX_DERP_REGIONS 32
#endif
#define TS_DERP_HOST_STR 48

// One region, described by its first node that is a relay (a node marked
// STUNOnly is passed over). The address lets a caller reach the relay and
// send STUN to it without a DNS lookup.
typedef struct {
    uint16_t region_id;
    char     host[TS_DERP_HOST_STR];
    char     code[8];                  // "fra", "ams", ...
    uint8_t  ipv4[4];                  // all zero: not given, use the name
    uint16_t stun_port;                // 3478 unless told otherwise; 0: no STUN
    uint16_t derp_port;                // 443 unless told otherwise
    uint8_t  avoid;                    // control asks clients not to pick it
} ts_derp_region;

// We only ever advertise one network, and control could in principle approve
// more; two is enough to notice that and not so many that it costs anything.
#define TS_MAX_SELF_ROUTES 2

typedef struct {
    // What this message carried. A streaming session sends most things only
    // when they change, so a field left out means "as before", not "none":
    // the self_* fields below mean something only when has_self is set, and
    // derp[] only when has_derp_map is.
    int  has_self;            // our own Node record
    int  has_derp_map;
    // The message listed every peer ("Peers"), not just the changes. Any
    // peer the caller knows that it did not name has gone. An empty tailnet
    // is sent without the key at all, so this never says "zero peers".
    int  full_peers;

    uint64_t self_id;
    char self_name[TS_NAME_STR];
    char self_addrs[TS_MAX_ADDRS][TS_ADDR_STR];
    int  self_naddrs;
    // What the control plane believes our endpoints are. Empty means peers
    // have been given no way to reach us.
    char self_endpoints[TS_MAX_ENDPOINTS][TS_ADDR_STR];
    int  self_nendpoints;
    int  self_has_disco;      // the server kept the disco key we sent
    // When our node key expires, in Unix seconds; 0 if it never does (keys
    // from a tagged auth key) or the record did not say. Past it, control
    // stops answering for this key and the device has to register again.
    int64_t self_key_expiry;
    int     self_expired;     // control says it already has
    // Control's own clock when it sent this message, in Unix seconds; 0 if
    // the message did not say. What self_key_expiry is to be compared with.
    int64_t control_time;
    // Subnet routes the control plane has approved for us. Advertising a
    // route is one-sided: it does nothing until somebody clicks approve in
    // the admin console, and until then peers are never told to send that
    // traffic here. The approved ones come back in our own AllowedIPs -
    // everything there that is not one of our own host addresses - so this
    // is the one place the device can tell "advertised" from "in use".
    char self_routes[TS_MAX_SELF_ROUTES][TS_ADDR_STR];
    int  self_nroutes;
    // Whether the record carried AllowedIPs at all. Without it, an empty
    // route list means "we were not told", not "not approved" - and the two
    // deserve different words on the status page.
    int  self_has_allowed_ips;
    char domain[TS_NAME_STR];
    int  peer_count;
    int  message_count;
    int  patch_count;         // changes to peers already described

    // A handful of relays from the DERP map. The stale derpN.tailscale.com
    // names do not resolve to anything useful any more; these are the real
    // ones and they arrive with every full netmap.
    ts_derp_region derp[TS_MAX_DERP_REGIONS];
    int            nderp;
} ts_netmap_info;

typedef void (*ts_peer_cb)(void *ctx, const ts_peer *peer);

// A peer left the tailnet or is no longer visible to us.
typedef void (*ts_peer_removed_cb)(void *ctx, uint64_t node_id);

// A change to a peer control described earlier (PeersChangedPatch and
// OnlineChange). Only `id` and what the has_* fields mark mean anything, plus
// home_derp when it is not 0; the rest stays as it was.
typedef void (*ts_peer_patch_cb)(void *ctx, const ts_peer *patch);

// Fired once per complete framed message. Return non-zero to stop reading,
// which is how a one-shot fetch ends a streaming connection.
typedef int (*ts_netmap_msg_cb)(void *ctx, const ts_netmap_info *info);

// Optional: the packet filter, piece by piece as it is read; see ts_filter.h.
// PacketFilter is expected before PacketFilters, as control writes them.
typedef void (*ts_netmap_filter_cb)(void *ctx, const ts_pf_event *ev);

// Optional: sees each message's raw bytes as they stream past, before
// parsing. Only for logging - the device never keeps them.
typedef void (*ts_netmap_raw_cb)(void *ctx, int message_index,
                                 const uint8_t *data, size_t len);

typedef struct {
    // Length framing.
    uint8_t  size_buf[4];
    int      size_len;
    uint32_t msg_remaining;
    int      in_message;

    json_stream    js;
    ts_netmap_info info;
    ts_peer        peer;
    int            in_peer;
    int            in_patch;   // ... and it is a patch, not a whole record
    ts_derp_region derp_node;  // the DERP node being read, until it ends
    int            in_derp_node;
    int            derp_node_stun_only;
    int            pf_named;       // inside PacketFilters
    int            pf_depth;       // JSON depth of the chunk being read, or 0
    size_t         pf_path;        // length of its path
    int            pf_skipped;     // sources not understood; ts_node logs it
    ts_pf_event    pf_dst;         // the destination being read
    int            pf_dst_ok;
    uint8_t        local_v4[4];
    uint8_t        local_prefix;   // 0: not known

    ts_peer_cb        peer_cb;
    ts_peer_removed_cb removed_cb;
    ts_peer_patch_cb  patch_cb;
    ts_netmap_msg_cb  msg_cb;
    ts_netmap_raw_cb  raw_cb;
    ts_netmap_filter_cb filter_cb;
    void             *cb_ctx;
    int               error;
    int               stop;      // a callback asked us to stop
} ts_netmap_parser;

void ts_netmap_parser_init(ts_netmap_parser *p, ts_peer_cb cb, void *ctx);

// Tells the parser which IPv4 network this device sits on, so a peer's
// address on that same network can be ranked above everything else. Without
// it the scoring cannot tell a useful LAN address from a stale one.
// ts_netmap_parser_init forgets it; set it again after each init.
void ts_netmap_set_local_v4(ts_netmap_parser *p, const uint8_t v4[4],
                            uint8_t prefix_len);

// Parses an RFC 3339 time ("2027-03-01T12:00:00Z", fractions and offsets
// allowed) into Unix seconds. Anything before 1970, which includes Go's zero
// time, and anything malformed gives 0.
int64_t ts_netmap_parse_time(const char *v, size_t len);

// Optional: called after each complete message.
void ts_netmap_parser_on_message(ts_netmap_parser *p, ts_netmap_msg_cb cb);
void ts_netmap_parser_on_removed(ts_netmap_parser *p, ts_peer_removed_cb cb);
void ts_netmap_parser_on_patch(ts_netmap_parser *p, ts_peer_patch_cb cb);
void ts_netmap_parser_on_filter(ts_netmap_parser *p, ts_netmap_filter_cb cb);
void ts_netmap_parser_on_raw(ts_netmap_parser *p, ts_netmap_raw_cb cb);

// Feed response body bytes as they arrive. Returns 0 while things look sane,
// 1 once a callback has asked to stop, -1 on a malformed response.
int ts_netmap_feed(ts_netmap_parser *p, const uint8_t *data, size_t len);

#endif
