// The packet filter: which decrypted packets this node takes from its peers.
//
// Control compiles the tailnet's ACLs into rules - these sources may reach
// these destinations - and streams them in the netmap. A rule can only allow,
// so whatever is missing, malformed or not understood here blocks traffic
// rather than letting it in, and with no rules at all nothing gets in.
//
// Replies to what this node started come back whatever the rules say, the
// way Tailscale does it: a TCP packet that is not a bare SYN cannot open a
// connection, ICMP errors and echo replies answer something we sent, and UDP
// flows we opened are remembered for as long as the table has room.
//
// IPv4 only, like the rest of the engine: IPv6 ranges in a rule are skipped.
// No I/O and no clock: the caller passes the time in.
#ifndef TS_FILTER_H
#define TS_FILTER_H

#include <stddef.h>
#include <stdint.h>

// ------------------------------------------------------ rules as they arrive

// What the netmap parser reports, in the order it reads it. Rules come in
// named chunks that control replaces or deletes one at a time
// (MapResponse.PacketFilters); the older MapResponse.PacketFilter is the chunk
// "base". Inside BEGIN..END, each rule is RULE, its parts in any order, then
// RULE_END.
typedef enum {
    TS_PF_UPDATE = 0,  // PacketFilters starts; its chunks follow
    TS_PF_CLEAR,       // "*": null - drop every chunk this update did not set
    TS_PF_REMOVE,      // a chunk named null: drop it
    TS_PF_BEGIN,       // a chunk starts, replacing any of the same name
    TS_PF_END,
    TS_PF_RULE,
    TS_PF_SRC,         // lo..hi
    TS_PF_DST,         // lo..hi, port_lo..port_hi
    TS_PF_PROTO,       // proto; none at all means TCP, UDP and ICMP
    TS_PF_BAD,         // the rule being read is not usable: leave it out
    TS_PF_RULE_END
} ts_pf_kind;

typedef struct {
    ts_pf_kind kind;
    uint32_t   name[2];            // BEGIN, REMOVE: a hash of the chunk's name
    int        bad_name;           // BEGIN: too long to tell from another
    uint32_t   lo, hi;             // IPv4, host order, inclusive
    uint16_t   port_lo, port_hi;
    int        proto;              // outside 0..255: reserved, matches nothing
} ts_pf_event;

// An address, a CIDR, a range "a-b" or "*", as rules spell them. Returns 0 and
// the range, or -1 for anything else, IPv6 and "cap:..." included.
int ts_filter_parse_range(const char *v, size_t len, uint32_t *lo, uint32_t *hi);

// ------------------------------------------------------------------- tables

// Protocols one rule can name. A rule that names more is left out.
#define TS_FILTER_PROTOS 12

// Rules lie one after another in a single table: a chunk's header, then for
// each of its rules a header and that rule's sources and destinations. A rule
// therefore costs one entry plus the sum of its two lists, not their product.
typedef struct {
    uint8_t  kind;
    uint8_t  n;                    // chunk: flags; rule: protocols named
    uint16_t len;                  // chunk, rule: entries after this one
    union {
        uint32_t name[2];
        uint8_t  proto[TS_FILTER_PROTOS];
        struct { uint32_t lo, hi; uint16_t port_lo, port_hi; } net;
    } u;
} ts_filter_entry;

typedef struct {
    uint32_t local_ip, peer_ip;
    uint16_t local_port, peer_port;
    uint8_t  proto;                // 0: free
    uint32_t last_ms;
} ts_filter_flow;

typedef struct { uint32_t lo, hi; } ts_filter_range;

// This node's own address and the subnets it advertises.
#define TS_FILTER_MAX_LOCAL 5

typedef struct {
    ts_filter_entry *e;
    ts_filter_flow  *flows;
    int      max, max_flows;
    int      n;                    // entries in force
    ts_filter_range local[TS_FILTER_MAX_LOCAL];
    int      nlocal;
    int      full;                 // rules did not fit: none of them count
    int      lost;                 // a chunk had no room even for its header
    int      stale;                // a new map session: what is here is old
    int      unsupported;          // rules left out since the last clear
    // The chunk and rule being read.
    int      chunk;                // its header, or -1
    int      in_rule, rule_bad, rule_full;
    int      pend;                 // entries past n, not in force yet
    int      nsrc, ndst;
} ts_filter;

void ts_filter_init(ts_filter *f, ts_filter_entry *e, int max,
                    ts_filter_flow *flows, int max_flows);

// The addresses packets may be for. Anything else is dropped, and rules read
// from now on keep only the destinations that overlap these. With none set,
// rules are kept whole and every packet is dropped.
void ts_filter_set_local(ts_filter *f, const ts_filter_range *r, int n);

// A new map session starts. Control sends the whole filter again, so the old
// rules stay in force only until the new ones begin.
void ts_filter_new_session(ts_filter *f);
// The session's first full message is in. If it carried no filter there is
// none, and nothing is allowed.
void ts_filter_session_ready(ts_filter *f);

void ts_filter_event(ts_filter *f, const ts_pf_event *ev);

// ------------------------------------------------------------------ packets

typedef enum {
    TS_FILTER_DROP = 0,
    TS_FILTER_ACCEPT,
    TS_FILTER_TSMP                 // Tailscale's own messages between nodes:
                                   // fine, but nothing for the IP stack
} ts_filter_verdict;

// A packet a peer sent, just decrypted. `peer_v4` is that peer's tailnet
// address: a packet claiming any other source is dropped, since the rules go
// by source and would otherwise believe it. `jailed` peers may only answer.
ts_filter_verdict ts_filter_in(ts_filter *f, const uint8_t *pkt, size_t len,
                               const uint8_t peer_v4[4], int jailed, uint32_t now_ms);

// A packet on its way to a peer, so that its replies are let back in.
void ts_filter_out(ts_filter *f, const uint8_t *pkt, size_t len, int jailed,
                   uint32_t now_ms);

#endif
