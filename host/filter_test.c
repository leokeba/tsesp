// The packet filter, from control's JSON to a verdict on a packet: rules go
// through the real netmap parser, whole and a byte at a time, and packets are
// built by hand. What must hold above all is that anything missing, broken or
// too big blocks traffic instead of allowing it.
#include <stdio.h>
#include <string.h>
#include "ts_netmap.h"
#include "ts_filter.h"

static int fails = 0;

static void ok(int cond, const char *what) {
    printf("  %s %s\n", cond ? "ok  " : "FAIL", what);
    if (!cond) fails++;
}

#define MAX_E 24
#define MAX_F 3
// Guard entries after the table: nothing may write there.
static ts_filter_entry entries[MAX_E + 1];
static ts_filter_flow flows[MAX_F + 1];
static ts_filter F;
static ts_netmap_parser P;
static int bytewise;
static uint32_t now;

static void on_filter(void *ctx, const ts_pf_event *ev) { (void)ctx; ts_filter_event(&F, ev); }
static int on_message(void *ctx, const ts_netmap_info *info) {
    (void)ctx;
    if (info->has_self) ts_filter_session_ready(&F);
    return 0;
}

static void session(void) {
    ts_netmap_parser_init(&P, NULL, NULL);
    ts_netmap_parser_on_message(&P, on_message);
    ts_netmap_parser_on_filter(&P, on_filter);
    ts_filter_new_session(&F);
}

// We are 100.64.0.1 and offer 192.168.77.0/24.
static void reset(void) {
    static const ts_filter_range local[2] = {
        {0x64400001u, 0x64400001u}, {0xc0a84d00u, 0xc0a84dffu}};
    memset(entries, 0xa5, sizeof(entries));
    memset(flows, 0xa5, sizeof(flows));
    ts_filter_init(&F, entries, MAX_E, flows, MAX_F);
    ts_filter_set_local(&F, local, 2);
    session();
}

static int feed_part(const char *json, size_t n, size_t total) {
    uint8_t h[4] = {(uint8_t)total, (uint8_t)(total >> 8), (uint8_t)(total >> 16), 0};
    size_t i;
    if (ts_netmap_feed(&P, h, 4) != 0) return -1;
    if (!bytewise) return ts_netmap_feed(&P, (const uint8_t *)json, n);
    for (i = 0; i < n; i++)
        if (ts_netmap_feed(&P, (const uint8_t *)json + i, 1) != 0) return -1;
    return 0;
}
static void feed(const char *json) {
    if (feed_part(json, strlen(json), strlen(json)) != 0) ok(0, "the parser took the message");
}

static uint8_t pkt[128];
static size_t pkt_len;

static void ip4(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
#define ME   0x64400001u
#define BOB  0x64400002u
#define CAT  0x64400003u
#define LANH 0xc0a84d09u

static void build(int proto, uint32_t src, int sport, uint32_t dst, int dport, int flags) {
    memset(pkt, 0, sizeof(pkt));
    pkt_len = 60;
    pkt[0] = 0x45; pkt[3] = 60; pkt[8] = 64; pkt[9] = (uint8_t)proto;
    ip4(pkt + 12, src); ip4(pkt + 16, dst);
    if (proto == 1) { pkt[20] = (uint8_t)flags; return; }
    pkt[20] = (uint8_t)(sport >> 8); pkt[21] = (uint8_t)sport;
    pkt[22] = (uint8_t)(dport >> 8); pkt[23] = (uint8_t)dport;
    if (proto == 6) { pkt[32] = 0x50; pkt[33] = (uint8_t)flags; }
}
// The packet as built, from the peer whose address it should carry.
static int in_from(uint32_t peer) {
    uint8_t v4[4];
    ip4(v4, peer);
    return ts_filter_in(&F, pkt, pkt_len, v4, 0, now);
}
static int syn(uint32_t src, uint32_t dst, int port) {
    build(6, src, 50000, dst, port, 0x02);
    return in_from(src);
}
static int udp(uint32_t src, int sport, uint32_t dst, int dport) {
    build(17, src, sport, dst, dport, 0);
    return in_from(src);
}
static int icmp(uint32_t src, int type) { build(1, src, 0, ME, 0, type); return in_from(src); }
static int other(uint32_t src, int proto) { build(proto, src, 0, ME, 0, 0); return in_from(src); }
static void out_udp(uint32_t src, int sport, uint32_t dst, int dport) {
    build(17, src, sport, dst, dport, 0);
    ts_filter_out(&F, pkt, pkt_len, 0, now);
}

#define ALL "{\"SrcIPs\":[\"*\"],\"DstPorts\":[{\"IP\":\"*\",\"Ports\":{\"First\":0,\"Last\":65535}}]}"
#define RULE(src, dst, a, b) "{\"SrcIPs\":[" src "],\"DstPorts\":[{\"IP\":\"" dst \
    "\",\"Ports\":{\"First\":" #a ",\"Last\":" #b "}}]"
#define NODE "\"Node\":{\"ID\":1}"

static int ranges(const char *s, uint32_t lo, uint32_t hi) {
    uint32_t a = 1, b = 0;
    return ts_filter_parse_range(s, strlen(s), &a, &b) == 0 && a == lo && b == hi;
}
static int refused(const char *s) {
    uint32_t a, b;
    return ts_filter_parse_range(s, strlen(s), &a, &b) != 0;
}

static void run(void) {
    int i;

    printf("%s\n", bytewise ? "a byte at a time" : "whole messages");

    reset();
    ok(!syn(BOB, ME, 80) && !icmp(BOB, 8), "before any rule arrives, nothing gets in");
    feed("{" NODE "}");
    ok(!syn(BOB, ME, 80), "nor when control sends no filter");
    feed("{\"PacketFilter\":[" ALL "]}");
    ok(syn(BOB, ME, 80) && udp(BOB, 1, ME, 2) && icmp(BOB, 8), "allow-all allows");
    ok(!other(BOB, 47) && !other(BOB, 132), "but its default protocols are TCP, UDP and ICMP only");
    ok(syn(BOB, LANH, 80), "a subnet we offer is reachable");
    ok(!syn(BOB, CAT, 80), "an address that is not ours is not");
    feed("{\"PeersChanged\":[]}");
    feed("{\"PacketFilter\":null}");
    ok(syn(BOB, ME, 80), "a message without a filter leaves it as it was");
    feed("{\"PacketFilter\":[]}");
    ok(!syn(BOB, ME, 80), "an empty one blocks everything");

    reset();
    feed("{" NODE ",\"PacketFilter\":[" RULE("\"100.64.0.2\",\"fd7a::2\"", "100.64.0.1", 80, 81) "},"
         RULE("\"100.64.0.3-100.64.0.4\"", "100.64.0.1/32", 53, 53) ",\"IPProto\":[17]},"
         RULE("\"100.64.0.5\"", "100.64.0.1", 0, 65535) ",\"IPProto\":[47]}]}");
    ok(syn(BOB, ME, 80) && syn(BOB, ME, 81) && !syn(BOB, ME, 79) && !syn(BOB, ME, 82), "port range");
    ok(udp(BOB, 9, ME, 80), "no protocol named: UDP as well as TCP");
    ok(!syn(BOB, LANH, 80), "only the destination named");
    ok(!syn(CAT, ME, 80), "only the source named");
    ok(udp(CAT, 9, ME, 53) && udp(CAT + 1, 9, ME, 53) && !udp(CAT + 2, 9, ME, 53), "source range");
    ok(!syn(CAT, ME, 53), "only the protocol named, although it is read after the ports");
    ok(icmp(CAT, 8), "a peer with any port open may ping");
    ok(!icmp(CAT + 9, 8), "one with none may not");
    ok(other(CAT + 2, 47) && !other(BOB, 47), "a protocol without ports, when named");

    printf("  - forged and malformed packets\n");
    build(6, BOB, 50000, ME, 80, 0x02);
    ok(!in_from(CAT) && in_from(BOB), "a source that is not the sending peer's is dropped");
    build(6, BOB, 50000, ME, 80, 0x10);
    ok(!in_from(CAT), "even without SYN");
    build(6, 0, 50000, ME, 80, 0x02);
    ok(!in_from(0), "a peer without an address sends nothing");
    build(6, BOB, 50000, ME, 80, 0x02);
    pkt_len = 39; pkt[3] = 39;
    ok(!in_from(BOB), "a TCP header cut short is dropped");
    pkt_len = 60; pkt[3] = 61;
    ok(!in_from(BOB), "a length past the end is dropped");
    pkt[3] = 60; pkt[0] = 0x44;
    ok(!in_from(BOB), "a header length under 20 is dropped");
    pkt[0] = 0x65;
    ok(!in_from(BOB), "IPv6 is dropped");
    build(6, BOB, 50000, ME, 22, 0x02);
    pkt[7] = 2;
    ok(!in_from(BOB), "a fragment that could rewrite the ports is dropped");
    pkt[7] = 100;
    ok(in_from(BOB), "a later one passes");
    for (i = 0; i <= 60; i++) {
        uint8_t v4[4] = {100, 64, 0, 2};
        build(17, BOB, 1, ME, 22, 0);
        pkt[3] = (uint8_t)i;
        if (ts_filter_in(&F, pkt, (size_t)i, v4, 0, now)) break;
    }
    ok(i == 61, "no length of a refused packet gets it through");

    printf("  - replies\n");
    build(6, CAT + 9, 443, ME, 50000, 0x12);
    ok(in_from(CAT + 9), "SYN-ACK is let in: it cannot open anything");
    ok(icmp(CAT + 9, 0) && icmp(CAT + 9, 3) && icmp(CAT + 9, 11), "echo replies and errors too");
    ok(!udp(CAT + 9, 53, ME, 5000), "UDP out of nowhere is not");
    out_udp(ME, 5000, CAT + 9, 53);
    ok(udp(CAT + 9, 53, ME, 5000), "UDP from where we sent some is");
    ok(!udp(CAT + 9, 54, ME, 5000) && !udp(CAT + 9, 53, ME, 5001) &&
       !udp(CAT + 10, 53, ME, 5000) && !udp(CAT + 9, 53, LANH, 5000), "that exact flow and no other");
    now += 10; out_udp(ME, 5001, CAT + 9, 53);
    now += 10; out_udp(ME, 5002, CAT + 9, 53);
    now += 10; udp(CAT + 9, 53, ME, 5000);
    now += 10; out_udp(ME, 5003, CAT + 9, 53);
    ok(udp(CAT + 9, 53, ME, 5000) && !udp(CAT + 9, 53, ME, 5001) && udp(CAT + 9, 53, ME, 5003),
       "a full table forgets the flow idle longest");
    for (i = 0; i < 10; i++) out_udp(ME, 80, BOB, 6000 + i);
    ok(udp(CAT + 9, 53, ME, 5000), "answers the rules already cover take no room");
    build(99, BOB, 0, ME, 0, 0);
    ok(in_from(BOB) == TS_FILTER_TSMP, "TSMP is told apart");
    {
        uint8_t v4[4] = {100, 64, 0, 2};
        build(6, BOB, 50000, ME, 80, 0x02);
        ok(!ts_filter_in(&F, pkt, pkt_len, v4, 1, now), "a jailed peer cannot start a connection");
        build(6, BOB, 80, ME, 50000, 0x12);
        ok(ts_filter_in(&F, pkt, pkt_len, v4, 1, now) != 0, "but can answer ours");
        build(17, ME, 80, BOB, 7000, 0);
        ts_filter_out(&F, pkt, pkt_len, 1, now);
        build(17, BOB, 7000, ME, 80, 0);
        ok(ts_filter_in(&F, pkt, pkt_len, v4, 1, now) != 0, "over UDP too");
    }

    printf("  - named chunks\n");
    reset();
    feed("{" NODE ",\"PacketFilters\":{\"a.b[]\":[" RULE("\"100.64.0.2\"", "*", 1, 1) "}],"
         "\"b\":[" RULE("\"100.64.0.2\"", "*", 2, 2) "}]}}");
    ok(syn(BOB, ME, 1) && syn(BOB, ME, 2), "every chunk counts, whatever its name");
    feed("{\"PacketFilters\":{\"b\":[" RULE("\"100.64.0.2\"", "*", 3, 3) "}]}}");
    ok(syn(BOB, ME, 1) && !syn(BOB, ME, 2) && syn(BOB, ME, 3), "one is replaced, the other kept");
    feed("{\"PacketFilters\":{\"a.b[]\":null,\"nosuch\":null}}");
    ok(!syn(BOB, ME, 1) && syn(BOB, ME, 3), "null deletes one");
    feed("{\"PacketFilter\":[" RULE("\"100.64.0.2\"", "*", 4, 4) "}]}");
    ok(syn(BOB, ME, 3) && syn(BOB, ME, 4), "PacketFilter is a chunk of its own");
    feed("{\"PacketFilters\":{\"base\":[" RULE("\"100.64.0.2\"", "*", 5, 5) "}]}}");
    ok(!syn(BOB, ME, 4) && syn(BOB, ME, 5), "named base");
    feed("{\"PacketFilters\":{\"!\":[" RULE("\"100.64.0.2\"", "*", 6, 6) "}],\"*\":null,\"z\":["
         RULE("\"100.64.0.2\"", "*", 7, 7) "}]}}");
    ok(!syn(BOB, ME, 3) && !syn(BOB, ME, 5) && syn(BOB, ME, 6) && syn(BOB, ME, 7),
       "\"*\" clears the old ones and none of its own message's");
    feed("{\"PacketFilters\":{\"*\":[" ALL "]}}");
    ok(!syn(BOB, ME, 9), "\"*\" with rules means nothing");
    feed("{\"PacketFilters\":{\"0123456789012345678901234567890123456789012345678901234567890\":["
         ALL "]}}");
    ok(!syn(BOB, ME, 9) && F.full, "a name too long to tell apart closes the filter");
    feed("{\"PacketFilters\":{\"*\":null}}");
    ok(!F.full, "until everything is cleared");

    printf("  - sessions\n");
    feed("{\"PacketFilter\":[" ALL "]}");
    session();
    ok(syn(BOB, ME, 80), "the rules outlive the connection");
    feed("{\"PacketFilters\":{\"x\":[" RULE("\"100.64.0.2\"", "*", 1, 1) "}]}}");
    ok(!syn(BOB, ME, 80) && syn(BOB, ME, 1), "and end where the next session's begin");
    session();
    feed("{" NODE "}");
    ok(!syn(BOB, ME, 1), "or with its first netmap, if that has none");
    {
        // Lost in the middle: the rule names GRE, but only after its ports.
        const char *part = "{\"PacketFilter\":[{\"SrcIPs\":[\"*\"],\"DstPorts\":[{\"IP\":\"*\","
                           "\"Ports\":{\"First\":0,\"Last\":65535}}],\"IPProto\":[47";
        feed_part(part, strlen(part), strlen(part) + 100);
        ok(!syn(BOB, ME, 80), "half a rule allows nothing");
        session();
        ok(!syn(BOB, ME, 80), "nor once its connection is gone");
    }

    printf("  - rules we cannot use\n");
    reset();
    feed("{" NODE ",\"PacketFilter\":["
         RULE("\"cap:is-admin\"", "*", 0, 65535) "},"
         RULE("\"100.64.0.2/24\"", "*", 0, 65535) "},"
         RULE("\"100.64.0.2\"", "*", 0, 65535) ",\"IPProto\":[-1,300]},"
         RULE("\"100.64.0.2\"", "*", 0, 65535) ",\"IPProto\":[6,1,2,3,4,5,7,8,9,10,11,12,13]},"
         RULE("\"100.64.0.2\"", "*", 0, 65536) "},"
         "{\"SrcIPs\":[\"100.64.0.2\"],\"SrcBits\":[0],\"DstPorts\":[{\"IP\":\"*\",\"Ports\":{\"First\":0,\"Last\":65535}}]},"
         "{\"SrcIPs\":[\"100.64.0.2\"],\"DstPorts\":[{\"IP\":\"0.0.0.0\",\"Bits\":0,\"Ports\":{\"First\":0,\"Last\":65535}}]},"
         "{\"SrcIPs\":[\"100.64.0.2\"],\"CapGrant\":[{\"Dsts\":[\"100.64.0.1/32\"],\"CapMap\":{\"x\":[{\"SrcIPs\":[\"*\"]}]}}]},"
         RULE("\"100.64.0.2\"", "100.64.0.1", 7, 7) "}]}");
    ok(!syn(BOB, ME, 80) && !udp(BOB, 1, ME, 80) && !syn(CAT, ME, 80),
       "capabilities, bad prefixes, reserved protocols, old fields: none of them allow");
    ok(syn(BOB, ME, 7), "and the good rule after them still works");
    ok(F.unsupported == 4 && P.pf_skipped == 1, "what was left out is counted");

    printf("  - a full table\n");
    {
        static char js[4096];
        size_t at;
        reset();
        at = (size_t)snprintf(js, sizeof(js), "{" NODE ",\"PacketFilters\":{\"keep\":["
                              RULE("\"100.64.0.2\"", "*", 1, 1) "}],\"big\":[{\"SrcIPs\":[");
        for (i = 0; i < 40; i++)
            at += (size_t)snprintf(js + at, sizeof(js) - at, "%s\"100.64.1.%d\"", i ? "," : "", i);
        snprintf(js + at, sizeof(js) - at, "],\"DstPorts\":[{\"IP\":\"100.64.0.9\",\"Ports\":"
                 "{\"First\":2,\"Last\":2}}]}]}}");
        feed(js);
        ok(!F.full && syn(BOB, ME, 1), "a long rule about another node costs nothing");
        snprintf(js + at, sizeof(js) - at, "],\"DstPorts\":[{\"IP\":\"100.64.0.1\",\"Ports\":"
                 "{\"First\":2,\"Last\":2}}]}]}}");
        feed(js);
        ok(F.full && !syn(BOB, ME, 1), "one about us that does not fit closes the filter");
        build(6, BOB, 80, ME, 50000, 0x10);
        ok(in_from(BOB) != 0, "to new connections, not to those already open");
        feed("{\"PacketFilters\":{\"big\":null}}");
        ok(!F.full && syn(BOB, ME, 1), "and it opens again when the rule goes");
        reset();
        at = (size_t)snprintf(js, sizeof(js), "{" NODE ",\"PacketFilters\":{");
        for (i = 0; i < 30; i++)
            at += (size_t)snprintf(js + at, sizeof(js) - at, "%s\"c%d\":[]", i ? "," : "", i);
        snprintf(js + at, sizeof(js) - at, "}}");
        feed(js);
        ok(F.full && F.n == MAX_E, "so do more chunks than entries");
    }
    {
        const uint8_t *g = (const uint8_t *)&entries[MAX_E], *h = (const uint8_t *)&flows[MAX_F];
        int clean = 1;
        for (i = 0; i < (int)sizeof(entries[0]); i++) if (g[i] != 0xa5) clean = 0;
        for (i = 0; i < (int)sizeof(flows[0]); i++) if (h[i] != 0xa5) clean = 0;
        ok(clean, "nothing was written past either table");
    }
}

int main(void) {
    printf("ranges\n");
    ok(ranges("*", 0, 0xffffffffu) && ranges("0.0.0.0/0", 0, 0xffffffffu), "everything");
    ok(ranges("10.0.0.1", 0x0a000001, 0x0a000001) && ranges("10.0.0.1/32", 0x0a000001, 0x0a000001),
       "one address");
    ok(ranges("10.0.0.0/8", 0x0a000000, 0x0affffff) && ranges("128.0.0.0/1", 0x80000000u, 0xffffffffu),
       "networks");
    ok(ranges("10.0.0.5-10.0.1.7", 0x0a000005, 0x0a000107), "a range");
    ok(refused("") && refused("10.0.0") && refused("10.0.0.256") && refused("10.0.0.1 ") &&
       refused("10.0.0.1/") && refused("10.0.0.0/33") && refused("10.0.0.1/8") &&
       refused("10.0.0.2-10.0.0.1") && refused("10.0.0.1-") && refused("10.0.0.1-x") &&
       refused("fd7a::1") && refused("cap:x") && refused("**") && refused("-1.0.0.0"), "nonsense is refused");

    for (bytewise = 0; bytewise < 2; bytewise++) run();
    printf("\n%s\n", fails ? "FILTER TESTS FAILED" : "all filter tests passed");
    return fails ? 1 : 0;
}
