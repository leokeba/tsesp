// The packet filter. The rules it follows are those of Tailscale's
// wgengine/filter and net/packet, reduced to IPv4.
#include <string.h>
#include "ts_filter.h"

enum { NF_CHUNK = 1, NF_RULE, NF_SRC, NF_DST };
enum { CHUNK_FULL = 1, CHUNK_FRESH = 2 };

#define P_ICMP   1
#define P_TCP    6
#define P_UDP    17
#define P_ICMP6  58
#define P_TSMP   99
#define P_SCTP   132

// ------------------------------------------------------------------ parsing

// Strict dotted quad. Returns the characters used, or 0.
static size_t parse_quad(const char *v, size_t len, uint32_t *out) {
    size_t i = 0;
    uint32_t ip = 0;
    int k;
    for (k = 0; k < 4; k++) {
        unsigned d = 0, nd = 0;
        if (k) {
            if (i >= len || v[i] != '.') return 0;
            i++;
        }
        while (i < len && v[i] >= '0' && v[i] <= '9' && nd < 3) {
            d = d * 10 + (unsigned)(v[i++] - '0');
            nd++;
        }
        if (!nd || d > 255) return 0;
        ip = (ip << 8) | d;
    }
    *out = ip;
    return i;
}

int ts_filter_parse_range(const char *v, size_t len, uint32_t *lo, uint32_t *hi) {
    size_t i;
    if (len == 1 && v[0] == '*') { *lo = 0; *hi = 0xffffffffu; return 0; }
    i = parse_quad(v, len, lo);
    if (!i) return -1;
    if (i == len) { *hi = *lo; return 0; }
    if (v[i] == '-') {
        i++;
        if (parse_quad(v + i, len - i, hi) != len - i || len == i || *hi < *lo) return -1;
        return 0;
    }
    if (v[i] == '/') {
        unsigned bits = 0, nd = 0;
        uint32_t host;
        for (i++; i < len && nd < 3; i++, nd++) {
            if (v[i] < '0' || v[i] > '9') return -1;
            bits = bits * 10 + (unsigned)(v[i] - '0');
        }
        if (i != len || !nd || bits > 32) return -1;
        host = bits ? (bits == 32 ? 0 : 0xffffffffu >> bits) : 0xffffffffu;
        if (*lo & host) return -1;
        *hi = *lo | host;
        return 0;
    }
    return -1;
}

// ------------------------------------------------------------------- tables

void ts_filter_init(ts_filter *f, ts_filter_entry *e, int max,
                    ts_filter_flow *flows, int max_flows) {
    memset(f, 0, sizeof(*f));
    f->e = e;
    f->max = max;
    f->flows = flows;
    f->max_flows = max_flows;
    f->chunk = -1;
    memset(flows, 0, sizeof(*flows) * (size_t)max_flows);
}

void ts_filter_set_local(ts_filter *f, const ts_filter_range *r, int n) {
    if (n > TS_FILTER_MAX_LOCAL) n = TS_FILTER_MAX_LOCAL;
    if (n > 0) memcpy(f->local, r, sizeof(*r) * (size_t)n);
    f->nlocal = n;
}

static void wipe(ts_filter *f) {
    f->n = 0;
    f->pend = 0;
    f->chunk = -1;
    f->in_rule = 0;
    f->full = f->lost = 0;
    f->unsupported = 0;
}

void ts_filter_new_session(ts_filter *f) {
    // The last session may have ended in the middle of a rule.
    f->pend = 0;
    f->chunk = -1;
    f->in_rule = 0;
    f->stale = 1;
}

void ts_filter_session_ready(ts_filter *f) {
    if (f->stale) wipe(f);
    f->stale = 0;
}

static void recount_full(ts_filter *f) {
    int i;
    f->full = f->lost;
    for (i = 0; i < f->n; i += 1 + f->e[i].len)
        if (f->e[i].n & CHUNK_FULL) f->full = 1;
}

static void remove_chunk(ts_filter *f, int at) {
    int size = 1 + f->e[at].len;
    memmove(f->e + at, f->e + at + size, sizeof(*f->e) * (size_t)(f->n - at - size));
    f->n -= size;
}

static void remove_named(ts_filter *f, const uint32_t name[2]) {
    int i;
    for (i = 0; i < f->n; i += 1 + f->e[i].len)
        if (f->e[i].u.name[0] == name[0] && f->e[i].u.name[1] == name[1]) {
            remove_chunk(f, i);
            return;
        }
}

static void clear_chunks(ts_filter *f) {
    int i = 0;
    while (i < f->n) {
        if (f->e[i].n & CHUNK_FRESH) i += 1 + f->e[i].len;
        else remove_chunk(f, i);
    }
    if (!f->n) f->lost = 0;
    f->unsupported = 0;
}

// The next free entry, past the ones in force.
static ts_filter_entry *append(ts_filter *f, uint8_t kind) {
    ts_filter_entry *e;
    if (f->n + f->pend >= f->max) return NULL;
    e = &f->e[f->n + f->pend++];
    memset(e, 0, sizeof(*e));
    e->kind = kind;
    return e;
}

static int overlaps_local(const ts_filter *f, uint32_t lo, uint32_t hi) {
    int i;
    if (!f->nlocal) return 1;
    for (i = 0; i < f->nlocal; i++)
        if (lo <= f->local[i].hi && hi >= f->local[i].lo) return 1;
    return 0;
}

static void begin_chunk(ts_filter *f, const ts_pf_event *ev) {
    ts_filter_entry *e;
    f->chunk = -1;
    f->in_rule = 0;
    f->pend = 0;
    if (ev->bad_name) { f->lost = 1; recount_full(f); return; }
    // Gone before its replacement is read, not after: holding both would
    // need twice the table. What it allowed is refused for that moment.
    remove_named(f, ev->name);
    e = append(f, NF_CHUNK);
    if (!e) { f->lost = 1; recount_full(f); return; }
    e->u.name[0] = ev->name[0];
    e->u.name[1] = ev->name[1];
    e->n = CHUNK_FRESH;
    f->chunk = f->n;
    f->n++;
    f->pend = 0;
    recount_full(f);
}

static void end_rule(ts_filter *f) {
    ts_filter_entry *c = &f->e[f->chunk];
    int pend = f->pend;
    f->pend = 0;
    f->in_rule = 0;
    if (f->rule_bad) { f->unsupported++; return; }
    // Nothing here is about us.
    if (!f->nsrc || !f->ndst || (c->n & CHUNK_FULL)) return;
    if (f->rule_full) {
        // Room for some of the rules is no filter anyone wrote: refuse all
        // of them, visibly, until control sends one that fits.
        f->n = f->chunk + 1;
        c->len = 0;
        c->n |= CHUNK_FULL;
        f->full = 1;
        return;
    }
    f->e[f->n].len = (uint16_t)(pend - 1);
    f->n += pend;
    c->len = (uint16_t)(c->len + pend);
}

void ts_filter_event(ts_filter *f, const ts_pf_event *ev) {
    ts_filter_entry *e;

    switch (ev->kind) {
    case TS_PF_UPDATE: case TS_PF_CLEAR: case TS_PF_REMOVE: case TS_PF_BEGIN:
        ts_filter_session_ready(f);
        break;
    default:
        break;
    }

    switch (ev->kind) {
    case TS_PF_UPDATE: {
        int i;
        for (i = 0; i < f->n; i += 1 + f->e[i].len) f->e[i].n &= (uint8_t)~CHUNK_FRESH;
        return;
    }
    case TS_PF_CLEAR:
        clear_chunks(f);
        recount_full(f);
        return;
    case TS_PF_REMOVE:
        remove_named(f, ev->name);
        recount_full(f);
        return;
    case TS_PF_BEGIN:
        begin_chunk(f, ev);
        return;
    case TS_PF_END:
        f->chunk = -1;
        f->pend = 0;
        f->in_rule = 0;
        return;
    default:
        break;
    }

    if (f->chunk < 0) return;
    if (ev->kind == TS_PF_RULE) {
        f->in_rule = 1;
        f->rule_bad = f->rule_full = 0;
        f->nsrc = f->ndst = 0;
        f->pend = 0;
        if (!append(f, NF_RULE)) f->rule_full = 1;
        return;
    }
    if (!f->in_rule) return;

    switch (ev->kind) {
    case TS_PF_SRC:
        f->nsrc++;
        e = f->rule_full ? NULL : append(f, NF_SRC);
        if (!e) { f->rule_full = 1; return; }
        e->u.net.lo = ev->lo;
        e->u.net.hi = ev->hi;
        return;
    case TS_PF_DST:
        if (!overlaps_local(f, ev->lo, ev->hi)) return;
        f->ndst++;
        e = f->rule_full ? NULL : append(f, NF_DST);
        if (!e) { f->rule_full = 1; return; }
        e->u.net.lo = ev->lo;
        e->u.net.hi = ev->hi;
        e->u.net.port_lo = ev->port_lo;
        e->u.net.port_hi = ev->port_hi;
        return;
    case TS_PF_PROTO:
        if (f->rule_full) return;
        e = &f->e[f->n];
        if (e->n >= TS_FILTER_PROTOS) { f->rule_bad = 1; return; }
        // A reserved number still makes the list non-empty: without a trace
        // of it the rule would fall back to TCP, UDP and ICMP. 0 is no
        // protocol we ever look up.
        e->u.proto[e->n++] = ev->proto >= 0 && ev->proto <= 255 ? (uint8_t)ev->proto : 0;
        return;
    case TS_PF_BAD:
        f->rule_bad = 1;
        return;
    case TS_PF_RULE_END:
        end_rule(f);
        return;
    default:
        return;
    }
}

// ------------------------------------------------------------------ packets

typedef struct {
    uint32_t src, dst;
    uint16_t sport, dport;
    uint8_t  proto;                // 0: not something to pass on
    uint8_t  later_fragment;       // no transport header in this one
    uint8_t  tcp_flags;
    uint8_t  icmp_type, icmp_code;
} packet;

static uint32_t get32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static uint16_t get16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }

// Returns 0, or -1 for a packet that cannot be judged.
static int decode(packet *q, const uint8_t *b, size_t len) {
    size_t total, ihl, sub;
    unsigned frag;

    memset(q, 0, sizeof(*q));
    if (len < 20 || (b[0] >> 4) != 4) return -1;
    total = get16(b + 2);
    ihl = (size_t)(b[0] & 15) * 4;
    if (ihl < 20 || total < ihl || total > len) return -1;
    q->src = get32(b + 12);
    q->dst = get32(b + 16);
    q->proto = b[9];
    if (!q->proto) return -1;
    sub = total - ihl;
    frag = get16(b + 6);

    if (frag & 0x1fff) {
        // A later fragment carries no ports. It passes, for it is worthless
        // without a first one that had to pass on its own; but not at an
        // offset where it could rewrite the header that first one showed us
        // (60 bytes of IP and 20 of TCP, in units of 8).
        if ((frag & 0x1fff) < (60 + 20) / 8) return -1;
        q->later_fragment = 1;
        return 0;
    }
    b += ihl;
    switch (q->proto) {
    case P_ICMP:
        if (sub < 4) return -1;
        // Errors and replies count as such only when whole.
        q->icmp_type = sub >= 8 ? b[0] : 8;
        q->icmp_code = b[1];
        break;
    case P_TCP:
        if (sub < 20) return -1;
        q->tcp_flags = b[13];
        q->sport = get16(b);
        q->dport = get16(b + 2);
        break;
    case P_UDP:
    case P_SCTP:
        if (sub < (q->proto == P_UDP ? 8u : 12u)) return -1;
        q->sport = get16(b);
        q->dport = get16(b + 2);
        break;
    case P_TSMP:
        if ((frag & 0x2000) || sub < 1) return -1;
        break;
    default:
        break;
    }
    return 0;
}

static int rule_names(const ts_filter_entry *r, uint8_t proto) {
    int i;
    if (!r->n) return proto == P_TCP || proto == P_UDP || proto == P_ICMP || proto == P_ICMP6;
    for (i = 0; i < r->n; i++)
        if (r->u.proto[i] == proto) return 1;
    return 0;
}

// Whether a rule lets src reach dst. ICMP needs only an open address,
// whatever port or protocol it is open for; protocols without ports need a
// rule for all of them.
static int rules_allow(const ts_filter *f, uint8_t proto, uint32_t src, uint32_t dst,
                       uint16_t dport) {
    int i, k;
    int ports = proto == P_TCP || proto == P_UDP || proto == P_SCTP;

    if (f->full) return 0;
    for (i = 0; i < f->n; ) {
        const ts_filter_entry *r = &f->e[i];
        int src_ok = 0, dst_ok = 0;
        if (r->kind != NF_RULE) { i++; continue; }
        i += 1 + r->len;
        if (proto != P_ICMP && !rule_names(r, proto)) continue;
        for (k = 1; k <= r->len && !(src_ok && dst_ok); k++) {
            const ts_filter_entry *e = &r[k];
            if (e->kind == NF_SRC) {
                if (src >= e->u.net.lo && src <= e->u.net.hi) src_ok = 1;
                continue;
            }
            if (dst < e->u.net.lo || dst > e->u.net.hi) continue;
            if (proto == P_ICMP) dst_ok = 1;
            else if (ports) dst_ok |= dport >= e->u.net.port_lo && dport <= e->u.net.port_hi;
            else dst_ok |= e->u.net.port_lo == 0 && e->u.net.port_hi == 65535;
        }
        if (src_ok && dst_ok) return 1;
    }
    return 0;
}

static ts_filter_flow *find_flow(ts_filter *f, uint8_t proto, uint32_t local_ip,
                                 uint16_t local_port, uint32_t peer_ip, uint16_t peer_port) {
    int i;
    for (i = 0; i < f->max_flows; i++) {
        ts_filter_flow *w = &f->flows[i];
        if (w->proto == proto && w->local_ip == local_ip && w->peer_ip == peer_ip &&
            w->local_port == local_port && w->peer_port == peer_port)
            return w;
    }
    return NULL;
}

ts_filter_verdict ts_filter_in(ts_filter *f, const uint8_t *pkt, size_t len,
                               const uint8_t peer_v4[4], int jailed, uint32_t now_ms) {
    packet q;
    ts_filter_flow *w;
    uint32_t peer = get32(peer_v4);

    if (decode(&q, pkt, len) != 0) return TS_FILTER_DROP;
    if (!peer || q.src != peer) return TS_FILTER_DROP;
    if (!f->nlocal || !overlaps_local(f, q.dst, q.dst)) return TS_FILTER_DROP;
    // Never ours, even behind an advertised 0.0.0.0/0.
    if ((q.dst >> 28) == 0xe || (q.dst >> 16) == 0xa9fe) return TS_FILTER_DROP;
    if (q.later_fragment) return TS_FILTER_ACCEPT;

    switch (q.proto) {
    case P_TSMP:
        return TS_FILTER_TSMP;
    case P_ICMP:
        if ((q.icmp_type == 0 && q.icmp_code == 0) || q.icmp_type == 3 ||
            q.icmp_type == 11 || q.icmp_type == 12)
            return TS_FILTER_ACCEPT;
        break;
    case P_TCP:
        // SYN without ACK is the only packet that opens a connection.
        if ((q.tcp_flags & 0x12) != 0x02) return TS_FILTER_ACCEPT;
        break;
    case P_UDP:
    case P_SCTP:
        w = find_flow(f, q.proto, q.dst, q.dport, q.src, q.sport);
        if (w) { w->last_ms = now_ms; return TS_FILTER_ACCEPT; }
        break;
    default:
        break;
    }
    if (jailed) return TS_FILTER_DROP;
    return rules_allow(f, q.proto, q.src, q.dst, q.dport) ? TS_FILTER_ACCEPT : TS_FILTER_DROP;
}

void ts_filter_out(ts_filter *f, const uint8_t *pkt, size_t len, int jailed,
                   uint32_t now_ms) {
    packet q;
    ts_filter_flow *w;
    int i;

    if (len < 20 || (pkt[9] != P_UDP && pkt[9] != P_SCTP)) return;
    if (decode(&q, pkt, len) != 0 || q.later_fragment) return;
    w = find_flow(f, q.proto, q.src, q.sport, q.dst, q.dport);
    if (!w) {
        // What the rules let in needs no slot; answering a busy service's
        // clients would otherwise push out the flows that do.
        if (!jailed && rules_allow(f, q.proto, q.dst, q.src, q.sport)) return;
        for (i = 0; i < f->max_flows; i++) {
            ts_filter_flow *c = &f->flows[i];
            if (!c->proto) { w = c; break; }
            if (!w || (uint32_t)(now_ms - c->last_ms) > (uint32_t)(now_ms - w->last_ms)) w = c;
        }
        if (!w) return;
        w->proto = q.proto;
        w->local_ip = q.src;
        w->peer_ip = q.dst;
        w->local_port = q.sport;
        w->peer_port = q.dport;
    }
    w->last_ms = now_ms;
}
