// The node engine's insides, shared by ts_node*.c and nothing else.
//
// Everything lives in the one block the integrator hands to ts_node_init:
// struct ts_node first, then the tables whose sizes come from
// ts_node_limits. Nothing is allocated afterwards.
#ifndef TS_NODE_INT_H
#define TS_NODE_INT_H

#include <stdarg.h>
#include "ts_node.h"
#include "ts_ctl.h"
#include "ts_control.h"
#include "ts_netmap.h"
#include "ts_client.h"
#include "ts_filter.h"
#include "ts_path.h"
#include "wireguard.h"
#include "derp.h"
#include "stun.h"

_Static_assert(TS_FILTER_MAX_LOCAL >= 1 + TS_NODE_MAX_ROUTES,
               "the filter must know our address and every route we offer");

// ------------------------------------------------------------ peer records

// Endpoints kept per peer for when it gets a session. IPv4 only for now.
#define NODE_PEER_EPS 4

// What the netmap said about one peer. Kept for every peer the table has
// room for, whether or not it has a session.
typedef struct {
    uint64_t id;
    uint8_t  node_key[32];
    uint8_t  disco_key[32];
    uint8_t  in_use;
    uint8_t  has_disco;
    uint8_t  online;
    uint8_t  expired;
    uint8_t  jailed;               // may answer us, not start anything
    uint8_t  wanted;               // named in cfg.wanted_peers
    uint8_t  seen;                 // named by the full map being read
    uint8_t  addr[4];              // its tailnet IPv4; zero if none
    uint16_t home_derp;
    uint8_t  neps;
    uint8_t  routes_left_out;      // subnets there was no room for
    uint8_t  ep_score[NODE_PEER_EPS];
    uint8_t  ep_ip[NODE_PEER_EPS][4];
    uint16_t ep_port[NODE_PEER_EPS];
    // The newest WireGuard initiation it sent us, carried across the times
    // its session is reclaimed so a replay is refused then too.
    uint8_t  last_ts[12];
    int16_t  session;              // index into sessions, or -1
    char     name[TS_NODE_NAME_MAX];   // first DNS label, lower case
    char     os[TS_OS_STR];
} node_peer;

// ---------------------------------------------------------------- sessions

// Live state for a peer in use: its path discovery and WireGuard slots.
typedef struct {
    int16_t  peer;                 // index into peers, or -1 when free
    int16_t  path;                 // index into the path engine, or -1
    int16_t  wg;                   // index into the WireGuard table
    uint8_t  established;          // last seen state, to notice a new one
    uint32_t last_used_ms;         // last packet either way, for eviction
    uint32_t last_tx_ms;           // last packet we sent, for handshakes
} node_session;

// An outbound packet waiting for its session's handshake.
typedef struct {
    int16_t  session;              // -1 when the slot is free
    uint16_t len;
    uint32_t at_ms;
    uint8_t  data[TS_NODE_MTU];
} node_staged;

// ------------------------------------------------------------------ relays

enum { RELAY_IDLE = 0, RELAY_CONNECTING, RELAY_UP };

typedef struct node_relay {
    struct ts_node *node;
    int      handle;               // the integrator's stream, or -1
    uint8_t  state;
    uint8_t  delivered;            // a peer's packet arrived on this one
    uint16_t region;               // 0: slot unused
    uint32_t retry_at_ms;
    uint32_t backoff_ms;
    uint32_t last_used_ms;
    uint32_t rx_ms;                // last bytes from it, for the watchdog
    char     host[TS_DERP_HOST_STR];
    uint16_t port;
    ts_io    io;
    derp_conn conn;
} node_relay;

// ------------------------------------------------------------------ control

// What the control connection is doing for ts_client's current action.
enum {
    CTL_ACT_NONE = 0,
    CTL_ACT_CONNECT,
    CTL_ACT_REGISTER,
    CTL_ACT_POLL_LOGIN,
    CTL_ACT_MAP,
    CTL_ACT_LOGOUT
};

#define NODE_BODY_MAX 1024
#define NODE_MAX_WANTED TS_NODE_MAX_WANTED
#define NODE_AUTH_KEY_MAX 128
#define NODE_HOST_MAX 80
#define NODE_ROUTE_STR 24
#define NODE_EP_STR 24

typedef struct {
    uint8_t  v4[4];
    uint16_t port;
} node_ep4;

// A subnet behind a peer.
typedef struct {
    uint32_t net;                  // host order
    uint8_t  bits;
    int16_t  peer;                 // index into peers
} node_route;

// ------------------------------------------------------------------- node

struct ts_node {
    // Configuration, with its strings copied in.
    ts_node_config cfg;
    ts_node_limits lim;
    char hostname[TS_NODE_NAME_MAX];
    char auth_key[NODE_AUTH_KEY_MAX];
    char tags[TS_TAGS_MAX];
    char control_host[NODE_HOST_MAX];
    uint8_t control_key[32];
    char routes[TS_NODE_MAX_ROUTES][NODE_ROUTE_STR];
    int  nroutes;
    char wanted[NODE_MAX_WANTED][TS_NODE_NAME_MAX];
    int  nwanted;

    // Tables, inside the same block.
    node_peer    *peers;
    node_session *sessions;
    ts_path_peer *path_peers;
    wg_peer      *wg_peers;
    node_staged  *staged;
    ts_filter_entry *filter_entries;
    ts_filter_flow  *flows;
    node_relay   *relays;
    node_route   *rt;
    int           nrt;

    // Identity.
    uint8_t machine_priv[32];
    uint8_t node_priv[32], node_pub[32];
    uint8_t disco_priv[32], disco_pub[32];
    int     have_keys;
    int     registered;
    char    joined_tags[TS_TAGS_MAX]; // asked for when it registered; "" for none
    uint16_t saved_region;         // the relay region that last delivered

    // Lifecycle.
    uint32_t now;
    int      started;
    int      have_link;
    uint8_t  lan_v4[4];
    uint8_t  lan_prefix;
    int      logout_wanted;
    int      logged_out;
    int      auth_key_refused;     // fall back to interactive login
    int      was_registered;       // a re-registration means expiry
    // Replacing a node key control no longer accepts. The old one is tried
    // first, then a new one beside it, which takes over only once control
    // has authorised it: until then the old one is still our identity.
    uint8_t  next_priv[32], next_pub[32];
    int      have_next;
    int      use_next;             // register next_*, not node_*
    uint32_t use_next_at;
    int      old_vouched;          // control said yes to the old key, last time
    // Our key's expiry is judged by control's clock, never by ours.
    int      self_seen;            // in this map session
    int      self_expired;
    int64_t  ctl_time;             // 0 if control did not say
    uint32_t ctl_time_at;
    ts_node_state reported_state;
    ts_node_error last_error;
    char     last_error_msg[160];
    int      peers_changed;        // TS_NODE_EV_PEERS owed
    int      routes_changed;       // TS_NODE_EV_ROUTES owed

    // Control plane.
    ts_client client;
    int       ctl_act;             // CTL_ACT_*
    int       ctl_sent;            // the action's request has gone out
    uint32_t  ctl_act_at;
    int       ctl_handle;          // the integrator's stream, or -1
    struct ts_node *ctl_self;      // ts_io ctx
    ts_io     ctl_io;
    ts_ctl    ctl;
    int       ctl_up;              // ts_ctl_init succeeded on ctl_handle
    // The request in flight on the first stream and how it ended.
    uint32_t  req_id;
    int       req_done, req_status, req_err;
    char      req_body[NODE_BODY_MAX];
    ts_register_parser reg_parser;
    ts_register_resp   reg_resp;
    char      login_url[TS_LOGIN_URL_MAX];
    // The endpoint update on the second stream.
    uint32_t  upd_id;
    int       upd_wanted;
    uint32_t  upd_last_ms;
    char      upd_body[NODE_BODY_MAX];
    // The map session.
    ts_netmap_parser parser;
    int       map_failed;
    char      refusal[64];          // what control said instead of a netmap
    uint32_t  map_rx_ms;           // last byte of netmap, for the watchdog
    int       have_netmap;

    // What the netmap told us about ourselves.
    uint8_t  addr[4];
    int      has_addr;
    char     name[TS_NODE_NAME_MAX];
    char     tailnet[TS_NODE_NAME_MAX];
    int64_t  key_expiry;
    int8_t   route_approved[TS_NODE_MAX_ROUTES];
    uint16_t peers_dropped;
    uint16_t full_dropped;         // counted while a full map is read

    // The DERP map, kept between messages: most of them leave it out.
    ts_derp_region derp[TS_MAX_DERP_REGIONS];
    int      nderp;
    uint16_t home_region;          // 0 until chosen
    uint16_t relay_wanted;         // a region to open a relay to, next tick

    // STUN and our endpoints.
    int      stun_inflight;
    uint8_t  stun_txid[STUN_TXID_LEN];
    uint32_t stun_sent_ms, stun_next_ms;
    int      stun_tries;
    uint8_t  public_v4[4];
    uint16_t public_port;
    int      has_public;
    char     eps[TS_MAX_SELF_ENDPOINTS][NODE_EP_STR];
    node_ep4 eps_addr[TS_MAX_SELF_ENDPOINTS];  // what eps was written from
    int      neps;
    uint16_t announced_region;

    // What the tailnet's ACLs let peers send us.
    ts_filter filter;
    uint32_t  filter_log_ms;       // last dropped packet logged

    // Data path.
    ts_path_engine path;
    wg_device      wg;
    int            hs_cursor;      // round-robin start for handshakes
    uint8_t        scratch[WG_TRANSPORT_HEADER + WG_MAX_PACKET + WG_TAG_LEN + 16];
    uint8_t        reply[WG_RESPONSE_SIZE + 16];

    // Counters.
    uint32_t tx_packets, rx_packets;
    uint32_t filter_dropped, staged_dropped, no_route;
    uint32_t control_sessions, relay_reconnects, handshakes;

    // The deadline being assembled by the current call.
    uint32_t next;
    int      again;                // more work is waiting: call again now
};

// ts_node.c
void node_log(ts_node *n, ts_node_log_level lvl, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));
void node_event(ts_node *n, const ts_node_event *ev);
void node_want(ts_node *n, uint32_t at_ms);
void node_set_error(ts_node *n, ts_node_error err, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));
int  node_save_state(ts_node *n);
void node_finish_logout(ts_node *n);
void node_make_next_key(ts_node *n);
void node_drop_next_key(ts_node *n);
void node_take_next_key(ts_node *n);
int64_t node_unix_time(ts_node *n);

// ts_node_ctl.c
void node_ctl_tick(ts_node *n);
void node_ctl_close(ts_node *n);
void node_ctl_endpoints_changed(ts_node *n);

// ts_node_net.c
void node_net_init(ts_node *n);
void node_net_tick(ts_node *n);
void node_net_close(ts_node *n);
void node_net_rekeyed(ts_node *n);
void node_net_link_changed(ts_node *n);
void node_peer_from_netmap(ts_node *n, const ts_peer *pe);
void node_peer_patch(ts_node *n, const ts_peer *pe);
void node_peer_removed(ts_node *n, uint64_t id);
void node_peers_new_session(ts_node *n);
void node_peers_sweep(ts_node *n);
void node_derp_map(ts_node *n, const ts_netmap_info *info);
int  node_find_peer_by_addr(const ts_node *n, const uint8_t v4[4]);
int  node_route_listed(const ts_node *n, int ri);
void node_update_endpoints(ts_node *n);

#endif
