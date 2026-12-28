#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include "ts_netmap.h"

// Parses "nodekey:<64 hex>" / "discokey:<64 hex>" into raw bytes.
static int parse_prefixed_key(const char *v, size_t len, const char *prefix,
                              uint8_t out[32]) {
    size_t plen = strlen(prefix);
    size_t i;

    if (len != plen + 64) return -1;
    if (memcmp(v, prefix, plen) != 0) return -1;
    v += plen;
    for (i = 0; i < 32; i++) {
        int hi, lo;
        char a = v[2 * i], b = v[2 * i + 1];
        hi = (a >= '0' && a <= '9') ? a - '0' : (a >= 'a' && a <= 'f') ? a - 'a' + 10 : -1;
        lo = (b >= '0' && b <= '9') ? b - '0' : (b >= 'a' && b <= 'f') ? b - 'a' + 10 : -1;
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static void set_str(char *dst, size_t cap, const char *v, size_t len);

// A peer can advertise a dozen endpoints and we only have room for a few, so
// the ones we keep have to be the ones most likely to yield a direct path.
//
// A peer sitting on our own network wins outright: no NAT is involved, the
// latency is a millisecond, and it always works. It also rescues the case
// where a peer shares our public address, since routers commonly refuse to
// hairpin a packet back in through their own external side.
//
// Public IPv4 comes next, because that is what hole punching uses. Private
// addresses on some other network are nearly always stale. IPv6 is last,
// because we cannot even send to it on this build.
#define EP_SCORE_OUR_LAN    4
#define EP_SCORE_PUBLIC_V4  3
#define EP_SCORE_PRIVATE_V4 2
#define EP_SCORE_V6         1

void ts_netmap_set_local_v4(ts_netmap_parser *p, const uint8_t v4[4],
                            uint8_t prefix_len) {
    memcpy(p->local_v4, v4, 4);
    p->local_prefix = prefix_len;
}

static int on_our_network(const ts_netmap_parser *p,
                          unsigned a, unsigned b, unsigned c, unsigned d) {
    uint32_t ours, theirs, mask;
    if (!p->local_prefix || p->local_prefix > 32) return 0;
    ours = ((uint32_t)p->local_v4[0] << 24) | ((uint32_t)p->local_v4[1] << 16) |
           ((uint32_t)p->local_v4[2] << 8) | p->local_v4[3];
    theirs = ((uint32_t)a << 24) | ((uint32_t)b << 16) | ((uint32_t)c << 8) | d;
    mask = p->local_prefix == 32 ? 0xffffffffu
                                 : ~((1u << (32 - p->local_prefix)) - 1);
    return (ours & mask) == (theirs & mask);
}

static int endpoint_score(const ts_netmap_parser *p, const char *v, size_t len) {
    unsigned a, b, c, d, port;
    char tmp[TS_ADDR_STR];

    if (len >= TS_ADDR_STR) return EP_SCORE_V6;
    memcpy(tmp, v, len);
    tmp[len] = '\0';
    if (tmp[0] == '[') return EP_SCORE_V6;
    if (sscanf(tmp, "%u.%u.%u.%u:%u", &a, &b, &c, &d, &port) != 5) return EP_SCORE_V6;
    if (a == 127) return 0;                                            // useless
    if (on_our_network(p, a, b, c, d)) return EP_SCORE_OUR_LAN;
    if (a == 10) return EP_SCORE_PRIVATE_V4;
    if (a == 192 && b == 168) return EP_SCORE_PRIVATE_V4;
    if (a == 172 && b >= 16 && b <= 31) return EP_SCORE_PRIVATE_V4;
    if (a == 169 && b == 254) return EP_SCORE_PRIVATE_V4;
    if (a == 100 && b >= 64 && b <= 127) return EP_SCORE_PRIVATE_V4;   // CGNAT
    return EP_SCORE_PUBLIC_V4;
}

// Keeps the best TS_MAX_ENDPOINTS seen so far, evicting the weakest.
static void peer_add_endpoint(const ts_netmap_parser *p, ts_peer *pe,
                              const char *v, size_t len) {
    int score = endpoint_score(p, v, len);
    int i, worst = 0;

    if (score == 0) return;
    if (pe->nendpoints < TS_MAX_ENDPOINTS) {
        pe->endpoint_score[pe->nendpoints] = (uint8_t)score;
        set_str(pe->endpoints[pe->nendpoints], TS_ADDR_STR, v, len);
        pe->nendpoints++;
        return;
    }
    for (i = 1; i < TS_MAX_ENDPOINTS; i++)
        if (pe->endpoint_score[i] < pe->endpoint_score[worst]) worst = i;
    if (pe->endpoint_score[worst] < score) {
        pe->endpoint_score[worst] = (uint8_t)score;
        set_str(pe->endpoints[worst], TS_ADDR_STR, v, len);
    }
    pe->dropped_endpoints++;
}

static void set_str(char *dst, size_t cap, const char *v, size_t len) {
    if (len >= cap) len = cap - 1;
    memcpy(dst, v, len);
    dst[len] = '\0';
}

// "DERPMap.Regions.<id>.<rest>": the region id is a map key, so it is part
// of the path. Returns the region's slot, adding it if there is room, and
// points *rest at the '.' after the id; -1 for anything else.
static int derp_region_slot(ts_netmap_parser *p, const char *path, const char **rest) {
    const char *id, *dot;
    char idbuf[8];
    size_t idlen;
    int i, region;

    if (strncmp(path, "DERPMap.Regions.", 16) != 0) return -1;
    id = path + 16;
    dot = strchr(id, '.');
    if (!dot) return -1;
    idlen = (size_t)(dot - id);
    if (!idlen || idlen >= sizeof(idbuf)) return -1;
    memcpy(idbuf, id, idlen);
    idbuf[idlen] = '\0';
    region = atoi(idbuf);
    if (region <= 0 || region > 65535) return -1;
    *rest = dot;
    for (i = 0; i < p->info.nderp; i++)
        if (p->info.derp[i].region_id == region) return i;
    if (p->info.nderp >= TS_MAX_DERP_REGIONS) return -1;
    memset(&p->info.derp[i], 0, sizeof(p->info.derp[i]));
    p->info.derp[i].region_id = (uint16_t)region;
    p->info.nderp++;
    return i;
}

static long parse_long(const char *v, size_t len) {
    char tmp[24];
    if (len >= sizeof(tmp)) return 0;
    memcpy(tmp, v, len);
    tmp[len] = '\0';
    return strtol(tmp, NULL, 10);
}

static int parse_v4(const char *v, size_t len, uint8_t out[4]) {
    char tmp[16];
    unsigned a, b, c, d;
    char extra;
    if (len >= sizeof(tmp)) return -1;
    memcpy(tmp, v, len);
    tmp[len] = '\0';
    if (sscanf(tmp, "%u.%u.%u.%u%c", &a, &b, &c, &d, &extra) != 4) return -1;
    if (a > 255 || b > 255 || c > 255 || d > 255) return -1;
    out[0] = (uint8_t)a; out[1] = (uint8_t)b; out[2] = (uint8_t)c; out[3] = (uint8_t)d;
    return 0;
}

// Days from 1970-01-01 to a proleptic Gregorian date.
static int64_t days_from_civil(int64_t y, unsigned m, unsigned d) {
    int64_t era;
    unsigned yoe, doy, doe;
    y -= m <= 2;
    era = (y >= 0 ? y : y - 399) / 400;
    yoe = (unsigned)(y - era * 400);
    doy = (153 * (m + (m > 2 ? (unsigned)-3 : 9)) + 2) / 5 + d - 1;
    doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + (int64_t)doe - 719468;
}

static int digits(const char *v, int n) {
    int i, r = 0;
    for (i = 0; i < n; i++) {
        if (v[i] < '0' || v[i] > '9') return -1;
        r = r * 10 + (v[i] - '0');
    }
    return r;
}

int64_t ts_netmap_parse_time(const char *v, size_t len) {
    int y, mo, d, h, mi, sec, off = 0;
    size_t i = 19;
    int64_t t;

    if (len < 20 || v[4] != '-' || v[7] != '-' || (v[10] != 'T' && v[10] != 't') ||
        v[13] != ':' || v[16] != ':')
        return 0;
    y = digits(v, 4); mo = digits(v + 5, 2); d = digits(v + 8, 2);
    h = digits(v + 11, 2); mi = digits(v + 14, 2); sec = digits(v + 17, 2);
    if (y < 1970 || mo < 1 || mo > 12 || d < 1 || d > 31 || h < 0 || h > 23 ||
        mi < 0 || mi > 59 || sec < 0 || sec > 60)
        return 0;
    if (v[i] == '.') {                       // fractions: whole seconds will do
        i++;
        while (i < len && v[i] >= '0' && v[i] <= '9') i++;
    }
    if (i < len && (v[i] == 'Z' || v[i] == 'z') && i + 1 == len) {
        off = 0;
    } else if (i + 6 == len && (v[i] == '+' || v[i] == '-') && v[i + 3] == ':') {
        int oh = digits(v + i + 1, 2), om = digits(v + i + 4, 2);
        if (oh < 0 || om < 0) return 0;
        off = (oh * 60 + om) * 60;
        if (v[i] == '-') off = -off;
    } else {
        return 0;
    }
    t = days_from_civil(y, (unsigned)mo, (unsigned)d) * 86400 +
        h * 3600 + mi * 60 + sec - off;
    return t > 0 ? t : 0;
}

// A one-shot fetch answers with "Peers"; a streaming session answers with
// "PeersChanged" instead, and sends "Peers" only rarely. Both carry complete
// Node objects, so both are handled the same way here. Getting this wrong is
// invisible in a one-shot test and produces an empty peer list in the mode
// the device actually runs.
static int is_peer_object(const char *path, int *from_changed) {
    if (strcmp(path, "Peers[]") == 0)        { *from_changed = 0; return 1; }
    if (strcmp(path, "PeersChanged[]") == 0) { *from_changed = 1; return 1; }
    if (strcmp(path, "PeersChangedPatch[]") == 0) { *from_changed = 1; return 1; }
    return 0;
}

// Returns the field name inside a peer object, or NULL if the path is not
// inside one.
static const char *peer_field(const char *path) {
    if (strncmp(path, "Peers[].", 8) == 0) return path + 8;
    if (strncmp(path, "PeersChanged[].", 15) == 0) return path + 15;
    if (strncmp(path, "PeersChangedPatch[].", 20) == 0) return path + 20;
    return NULL;
}

// ------------------------------------------------------------ packet filter
//
// PacketFilter is an array of rules; PacketFilters an object of such arrays,
// under names control makes up. A name may hold anything, dots included, so
// the depth says where we are and the path only what a rule's fields are.

static void pf_emit(ts_netmap_parser *p, ts_pf_kind kind) {
    ts_pf_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.kind = kind;
    p->filter_cb(p->cb_ctx, &ev);
}

// FNV-1a, 64 bits.
static void pf_name(ts_pf_event *ev, const char *name) {
    uint64_t h = 0xcbf29ce484222325ull;
    for (; *name; name++) h = (h ^ (uint8_t)*name) * 0x100000001b3ull;
    ev->name[0] = (uint32_t)h;
    ev->name[1] = (uint32_t)(h >> 32);
}

static void pf_begin(ts_netmap_parser *p, const char *path, const char *name, int bad_name) {
    ts_pf_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.kind = TS_PF_BEGIN;
    ev.bad_name = bad_name;
    pf_name(&ev, name);
    p->pf_depth = p->js.depth;
    p->pf_path = strlen(path);
    p->filter_cb(p->cb_ctx, &ev);
}

// Returns 1 if the container belongs to the filter.
static int pf_enter(ts_netmap_parser *p, const char *path, int is_array) {
    int depth = p->js.depth;
    if (!p->filter_cb) return 0;
    if (p->pf_depth) {
        if (depth == p->pf_depth + 1 && !is_array) {
            pf_emit(p, TS_PF_RULE);
        } else if (depth == p->pf_depth + 3 && !is_array &&
                   strcmp(path + p->pf_path, "[].DstPorts[]") == 0) {
            memset(&p->pf_dst, 0, sizeof(p->pf_dst));
            p->pf_dst.kind = TS_PF_DST;
            p->pf_dst_ok = 0;
        }
        return 1;
    }
    if (p->pf_named) {
        // "*" means something only as null.
        if (depth == 3 && is_array && strcmp(path, "PacketFilters.*") != 0)
            pf_begin(p, path, path + 14, p->js.key_truncated);
        return 1;
    }
    if (depth != 2) return 0;
    if (is_array && strcmp(path, "PacketFilter") == 0) {
        pf_begin(p, path, "base", 0);
        return 1;
    }
    if (!is_array && strcmp(path, "PacketFilters") == 0) {
        p->pf_named = 1;
        pf_emit(p, TS_PF_UPDATE);
        return 1;
    }
    return 0;
}

static int pf_leave(ts_netmap_parser *p, const char *path, int is_array) {
    int depth = p->js.depth + 1;       // the container's own, as on entering
    if (p->pf_depth) {
        if (depth == p->pf_depth) {
            p->pf_depth = 0;
            pf_emit(p, TS_PF_END);
        } else if (depth == p->pf_depth + 1 && !is_array) {
            pf_emit(p, TS_PF_RULE_END);
        } else if (depth == p->pf_depth + 3 && !is_array && p->pf_dst_ok &&
                   strcmp(path + p->pf_path, "[].DstPorts[]") == 0) {
            p->filter_cb(p->cb_ctx, &p->pf_dst);
        }
        return 1;
    }
    if (p->pf_named) {
        if (depth == 2) p->pf_named = 0;
        return 1;
    }
    return 0;
}

static int pf_port(const char *v, size_t len, json_type type, uint16_t *out) {
    long port = parse_long(v, len);
    if (type != JSON_NUMBER || port < 0 || port > 65535) return -1;
    *out = (uint16_t)port;
    return 0;
}

static int pf_value(ts_netmap_parser *p, const char *path, const char *v, size_t len,
                    json_type type, int truncated) {
    const char *f;
    ts_pf_event ev;

    if (!p->pf_depth) {
        if (!p->pf_named) return 0;
        if (type != JSON_NULL || p->js.depth != 2 || p->js.key_truncated) return 1;
        memset(&ev, 0, sizeof(ev));
        ev.kind = strcmp(path, "PacketFilters.*") == 0 ? TS_PF_CLEAR : TS_PF_REMOVE;
        pf_name(&ev, path + 14);
        p->filter_cb(p->cb_ctx, &ev);
        return 1;
    }
    if (p->js.depth <= p->pf_depth) return 1;
    f = path + p->pf_path + 3;                      // past "[]."
    memset(&ev, 0, sizeof(ev));
    if (strcmp(f, "SrcIPs[]") == 0) {
        ev.kind = TS_PF_SRC;
        if (type == JSON_STRING && !truncated &&
            ts_filter_parse_range(v, len, &ev.lo, &ev.hi) == 0)
            p->filter_cb(p->cb_ctx, &ev);
        else if (len >= 4 && memcmp(v, "cap:", 4) == 0)
            p->pf_skipped++;        // would need every peer's capabilities
    } else if (strcmp(f, "IPProto[]") == 0) {
        ev.kind = TS_PF_PROTO;
        ev.proto = type == JSON_NUMBER ? (int)parse_long(v, len) : -1;
        p->filter_cb(p->cb_ctx, &ev);
    } else if (strcmp(f, "SrcBits[]") == 0) {
        pf_emit(p, TS_PF_BAD);      // older than any version we claim to be
    } else if (strcmp(f, "DstPorts[].IP") == 0) {
        p->pf_dst_ok = type == JSON_STRING && !truncated &&
                       ts_filter_parse_range(v, len, &p->pf_dst.lo, &p->pf_dst.hi) == 0;
    } else if (strcmp(f, "DstPorts[].Bits") == 0) {
        if (type != JSON_NULL) pf_emit(p, TS_PF_BAD);
    } else if (strcmp(f, "DstPorts[].Ports.First") == 0) {
        if (pf_port(v, len, type, &p->pf_dst.port_lo) != 0) pf_emit(p, TS_PF_BAD);
    } else if (strcmp(f, "DstPorts[].Ports.Last") == 0) {
        if (pf_port(v, len, type, &p->pf_dst.port_hi) != 0) pf_emit(p, TS_PF_BAD);
    }
    return 1;
}

static void peer_add_route(ts_peer *pe, const char *v, size_t len) {
    uint32_t lo, hi, size;
    uint8_t bits = 32;
    // Only the CIDR form: "*" and "a-b" belong to filter rules.
    if (!memchr(v, '/', len) || ts_filter_parse_range(v, len, &lo, &hi) != 0) return;
    if (pe->nroutes == TS_MAX_PEER_ROUTES) { pe->dropped_routes++; return; }
    for (size = hi - lo; size; size >>= 1) bits--;
    pe->routes[pe->nroutes].net = lo;
    pe->routes[pe->nroutes++].bits = bits;
}

static void on_enter(void *ctx, const char *path, int is_array) {
    ts_netmap_parser *p = (ts_netmap_parser *)ctx;
    const char *rest;
    int from_changed, slot;
    if (pf_enter(p, path, is_array)) return;
    if (!is_array && is_peer_object(path, &from_changed)) {
        memset(&p->peer, 0, sizeof(p->peer));
        p->peer.from_changed = from_changed;
        p->in_peer = 1;
        p->in_patch = strcmp(path, "PeersChangedPatch[]") == 0;
        return;
    }
    if (is_array && p->in_peer) {
        const char *field = peer_field(path);
        if (field && strcmp(field, "Endpoints") == 0) p->peer.has_endpoints = 1;
        return;
    }
    if (is_array && strcmp(path, "Peers") == 0) { p->info.full_peers = 1; return; }
    if (!is_array && strcmp(path, "Node") == 0) { p->info.has_self = 1; return; }
    if (!is_array && strcmp(path, "DERPMap") == 0) { p->info.has_derp_map = 1; return; }
    if (!is_array && (slot = derp_region_slot(p, path, &rest)) >= 0 &&
        strcmp(rest, ".Nodes[]") == 0) {
        memset(&p->derp_node, 0, sizeof(p->derp_node));
        p->derp_node.region_id = p->info.derp[slot].region_id;
        p->derp_node.stun_port = 3478;
        p->derp_node.derp_port = 443;
        p->in_derp_node = 1;
        p->derp_node_stun_only = 0;
    }
}

static void on_leave(void *ctx, const char *path, int is_array) {
    ts_netmap_parser *p = (ts_netmap_parser *)ctx;
    const char *rest;
    int from_changed, slot;
    if (pf_leave(p, path, is_array)) return;
    if (!is_array && is_peer_object(path, &from_changed) && p->in_peer) {
        p->in_peer = 0;
        if (p->in_patch) {
            p->info.patch_count++;
            if (p->patch_cb && p->peer.id) p->patch_cb(p->cb_ctx, &p->peer);
            return;
        }
        p->info.peer_count++;
        if (p->peer_cb) p->peer_cb(p->cb_ctx, &p->peer);
        return;
    }
    // The first node that is a relay describes the region; a STUN-only one
    // would be a host that accepts no DERP connection.
    if (!is_array && p->in_derp_node && (slot = derp_region_slot(p, path, &rest)) >= 0 &&
        strcmp(rest, ".Nodes[]") == 0) {
        ts_derp_region *r = &p->info.derp[slot];
        p->in_derp_node = 0;
        if (!r->host[0] && p->derp_node.host[0] && !p->derp_node_stun_only) {
            memcpy(r->host, p->derp_node.host, sizeof(r->host));
            memcpy(r->ipv4, p->derp_node.ipv4, 4);
            r->stun_port = p->derp_node.stun_port;
            r->derp_port = p->derp_node.derp_port;
        }
    }
}

static uint64_t parse_u64(const char *v, size_t len) {
    char tmp[24];
    if (len >= sizeof(tmp)) return 0;
    memcpy(tmp, v, len);
    tmp[len] = '\0';
    return strtoull(tmp, NULL, 10);
}

static void on_value(void *ctx, const char *path, const char *v, size_t len,
                     json_type type, int truncated) {
    ts_netmap_parser *p = (ts_netmap_parser *)ctx;
    ts_peer *pe = &p->peer;
    const char *field;
    if (pf_value(p, path, v, len, type, truncated)) return;

    // Peers that went away, so the caller can tear their tunnels down.
    if (strcmp(path, "PeersRemoved[]") == 0 && type == JSON_NUMBER) {
        if (p->removed_cb) p->removed_cb(p->cb_ctx, parse_u64(v, len));
        return;
    }
    // {"<node id>": true}, for a peer that came or went and nothing more.
    if (strncmp(path, "OnlineChange.", 13) == 0) {
        if (type != JSON_TRUE && type != JSON_FALSE) return;
        memset(pe, 0, sizeof(*pe));
        pe->id = parse_u64(path + 13, strlen(path + 13));
        pe->has_online = 1;
        pe->online = type == JSON_TRUE;
        p->info.patch_count++;
        if (p->patch_cb && pe->id) p->patch_cb(p->cb_ctx, pe);
        return;
    }
    if (strcmp(path, "Node.ID") == 0 && type == JSON_NUMBER) {
        p->info.self_id = parse_u64(v, len);
        return;
    }

    // --- our own node ---
    if (strcmp(path, "Node.Addresses[]") == 0 && type == JSON_STRING) {
        if (p->info.self_naddrs < TS_MAX_ADDRS)
            set_str(p->info.self_addrs[p->info.self_naddrs++], TS_ADDR_STR, v, len);
        return;
    }
    if (type == JSON_STRING &&
        (strcmp(path, "Node.ComputedName") == 0 ||
         (strcmp(path, "Node.Name") == 0 && p->info.self_name[0] == '\0'))) {
        set_str(p->info.self_name, TS_NAME_STR, v, len);
        return;
    }
    // Whether the control plane took the disco key we sent decides whether
    // any peer will even look at our DISCO packets.
    if (strcmp(path, "Node.KeyExpiry") == 0 && type == JSON_STRING) {
        p->info.self_key_expiry = ts_netmap_parse_time(v, len);
        return;
    }
    if (strcmp(path, "Node.Expired") == 0) {
        p->info.self_expired = type == JSON_TRUE;
        return;
    }
    if (strcmp(path, "ControlTime") == 0 && type == JSON_STRING) {
        p->info.control_time = ts_netmap_parse_time(v, len);
        return;
    }
    if (strcmp(path, "Node.DiscoKey") == 0 && type == JSON_STRING) {
        p->info.self_has_disco = 1;
        return;
    }
    // "100.x.y.z/32" and "fd7a:.../128" are our own addresses; a shorter
    // prefix is a network, which means an approved subnet route.
    if (strcmp(path, "Node.AllowedIPs[]") == 0 && type == JSON_STRING) {
        int host_addr = (len > 3 && memcmp(v + len - 3, "/32", 3) == 0) ||
                        (len > 4 && memcmp(v + len - 4, "/128", 4) == 0);
        p->info.self_has_allowed_ips = 1;
        if (!host_addr && p->info.self_nroutes < TS_MAX_SELF_ROUTES)
            set_str(p->info.self_routes[p->info.self_nroutes++], TS_ADDR_STR, v, len);
        return;
    }
    if (strcmp(path, "Node.Endpoints[]") == 0 && type == JSON_STRING) {
        if (p->info.self_nendpoints < TS_MAX_ENDPOINTS)
            set_str(p->info.self_endpoints[p->info.self_nendpoints++],
                    TS_ADDR_STR, v, len);
        return;
    }
    if (strncmp(path, "DERPMap.Regions.", 16) == 0) {
        const char *rest;
        int slot = derp_region_slot(p, path, &rest);
        ts_derp_region *n = &p->derp_node;
        if (slot < 0) return;
        if (strcmp(rest, ".RegionCode") == 0 && type == JSON_STRING)
            set_str(p->info.derp[slot].code, sizeof(p->info.derp[slot].code), v, len);
        else if (strcmp(rest, ".Avoid") == 0)
            p->info.derp[slot].avoid = type == JSON_TRUE;
        else if (!p->in_derp_node || strncmp(rest, ".Nodes[].", 9) != 0)
            return;
        else if (strcmp(rest + 9, "HostName") == 0 && type == JSON_STRING)
            set_str(n->host, TS_DERP_HOST_STR, v, len);
        else if (strcmp(rest + 9, "IPv4") == 0 && type == JSON_STRING) {
            if (parse_v4(v, len, n->ipv4) != 0) memset(n->ipv4, 0, 4);
        } else if (strcmp(rest + 9, "STUNPort") == 0 && type == JSON_NUMBER) {
            long port = parse_long(v, len);
            // 0 means the default; a negative port means no STUN here.
            n->stun_port = port < 0 ? 0 : port == 0 || port > 65535 ? 3478 : (uint16_t)port;
        } else if (strcmp(rest + 9, "DERPPort") == 0 && type == JSON_NUMBER) {
            long port = parse_long(v, len);
            n->derp_port = port <= 0 || port > 65535 ? 443 : (uint16_t)port;
        } else if (strcmp(rest + 9, "STUNOnly") == 0) {
            p->derp_node_stun_only = type == JSON_TRUE;
        }
        return;
    }
    if (strcmp(path, "Domain") == 0 && type == JSON_STRING) {
        set_str(p->info.domain, TS_NAME_STR, v, len);
        return;
    }

    // --- peers ---
    if (!p->in_peer) return;
    field = peer_field(path);
    if (!field) return;

    if (strcmp(field, p->in_patch ? "NodeID" : "ID") == 0 && type == JSON_NUMBER)
        pe->id = parse_u64(v, len);
    else if (strcmp(field, "Key") == 0 && type == JSON_STRING)
        pe->has_node_key = parse_prefixed_key(v, len, "nodekey:", pe->node_key) == 0;
    else if (strcmp(field, "DiscoKey") == 0 && type == JSON_STRING)
        pe->has_disco_key = parse_prefixed_key(v, len, "discokey:", pe->disco_key) == 0;
    else if (strcmp(field, "Addresses[]") == 0 && type == JSON_STRING) {
        if (pe->naddrs < TS_MAX_ADDRS)
            set_str(pe->addrs[pe->naddrs++], TS_ADDR_STR, v, len);
    } else if (strcmp(field, "AllowedIPs[]") == 0 && type == JSON_STRING) {
        peer_add_route(pe, v, len);
    } else if (strcmp(field, "Endpoints[]") == 0 && type == JSON_STRING) {
        peer_add_endpoint(p, pe, v, len);
    } else if (strcmp(field, p->in_patch ? "DERPRegion" : "HomeDERP") == 0 && type == JSON_NUMBER) {
        char tmp[12];
        set_str(tmp, sizeof(tmp), v, len);
        pe->home_derp = (uint16_t)atoi(tmp);
    } else if (strcmp(field, "DERP") == 0 && type == JSON_STRING) {
        // The server still sends the region in the older form: a fake address
        // "127.3.3.40:N" whose port is the DERP region number. Reading only
        // HomeDERP leaves every peer looking like it has no relay at all.
        const char *colon = memchr(v, ':', len);
        if (colon && !pe->home_derp) {
            char tmp[8];
            size_t n = len - (size_t)(colon + 1 - v);
            if (n < sizeof(tmp)) {
                memcpy(tmp, colon + 1, n);
                tmp[n] = '\0';
                pe->home_derp = (uint16_t)atoi(tmp);
            }
        }
    } else if (strcmp(field, "KeyExpiry") == 0 && type == JSON_STRING) {
        pe->has_key_expiry = 1;
        pe->key_expiry = ts_netmap_parse_time(v, len);
    } else if (strcmp(field, "Expired") == 0) {
        pe->expired = type == JSON_TRUE;
    } else if (strcmp(field, "IsJailed") == 0 || strcmp(field, "UnsignedPeerAPIOnly") == 0) {
        if (type == JSON_TRUE) pe->jailed = 1;
    } else if (strcmp(field, "Online") == 0) {
        // null in a patch: not part of the change.
        pe->has_online = type == JSON_TRUE || type == JSON_FALSE;
        pe->online = (type == JSON_TRUE);
    } else if (strcmp(field, "Hostinfo.OS") == 0 && type == JSON_STRING) {
        set_str(pe->os, TS_OS_STR, v, len);
    } else if (type == JSON_STRING &&
               (strcmp(field, "ComputedName") == 0 ||
                (strcmp(field, "Name") == 0 && pe->name[0] == '\0'))) {
        set_str(pe->name, TS_NAME_STR, v, len);
    }
}

void ts_netmap_parser_init(ts_netmap_parser *p, ts_peer_cb cb, void *ctx) {
    memset(p, 0, sizeof(*p));
    p->peer_cb = cb;
    p->cb_ctx = ctx;
}

void ts_netmap_parser_on_message(ts_netmap_parser *p, ts_netmap_msg_cb cb) {
    p->msg_cb = cb;
}

void ts_netmap_parser_on_raw(ts_netmap_parser *p, ts_netmap_raw_cb cb) {
    p->raw_cb = cb;
}

void ts_netmap_parser_on_patch(ts_netmap_parser *p, ts_peer_patch_cb cb) {
    p->patch_cb = cb;
}

void ts_netmap_parser_on_filter(ts_netmap_parser *p, ts_netmap_filter_cb cb) {
    p->filter_cb = cb;
}

void ts_netmap_parser_on_removed(ts_netmap_parser *p, ts_peer_removed_cb cb) {
    p->removed_cb = cb;
}

// Each message gets a fresh JSON parser; the framer decides where one ends.
static void start_message(ts_netmap_parser *p) {
    json_stream_cbs cbs;
    // Per-message, not cumulative: each netmap restates our own record.
    p->info.self_nendpoints = 0;
    p->info.self_naddrs = 0;
    p->info.self_nroutes = 0;
    p->info.self_has_allowed_ips = 0;
    p->info.self_has_disco = 0;
    p->info.self_key_expiry = 0;
    p->info.self_expired = 0;
    p->info.control_time = 0;
    p->info.has_self = 0;
    p->info.has_derp_map = 0;
    p->info.full_peers = 0;
    p->info.nderp = 0;
    p->in_derp_node = 0;
    p->pf_named = 0;
    p->pf_depth = 0;
    p->pf_skipped = 0;
    cbs.on_value = on_value;
    cbs.on_enter = on_enter;
    cbs.on_leave = on_leave;
    cbs.ctx = p;
    json_stream_init(&p->js, &cbs);
    p->in_peer = 0;
}

int ts_netmap_feed(ts_netmap_parser *p, const uint8_t *data, size_t len) {
    size_t i = 0;

    if (p->error) return -1;
    if (p->stop) return 1;

    while (i < len) {
        if (!p->in_message) {
            // Accumulate the 4-byte little-endian length.
            while (i < len && p->size_len < 4) p->size_buf[p->size_len++] = data[i++];
            if (p->size_len < 4) return 0;
            p->msg_remaining = (uint32_t)p->size_buf[0] |
                               ((uint32_t)p->size_buf[1] << 8) |
                               ((uint32_t)p->size_buf[2] << 16) |
                               ((uint32_t)p->size_buf[3] << 24);
            p->size_len = 0;
            p->in_message = 1;
            p->info.message_count++;
            start_message(p);
            if (p->msg_remaining == 0) {      // keep-alive style empty message
                p->in_message = 0;
                if (p->msg_cb && p->msg_cb(p->cb_ctx, &p->info)) { p->stop = 1; return 1; }
                continue;
            }
        }

        {
            size_t take = len - i;
            if (take > p->msg_remaining) take = p->msg_remaining;
            if (p->raw_cb) p->raw_cb(p->cb_ctx, p->info.message_count, data + i, take);
            if (json_stream_feed(&p->js, data + i, take) != 0) {
                p->error = -1;
                return -1;
            }
            i += take;
            p->msg_remaining -= (uint32_t)take;
            if (p->msg_remaining == 0) {
                p->in_message = 0;
                if (json_stream_finish(&p->js) != 0) { p->error = -1; return -1; }
                if (p->msg_cb && p->msg_cb(p->cb_ctx, &p->info)) { p->stop = 1; return 1; }
            }
        }
    }
    return 0;
}
