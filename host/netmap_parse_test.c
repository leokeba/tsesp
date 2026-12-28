// What the engine reads off a netmap besides the peers themselves: how to
// reach each relay without DNS, when our own key expires, and which parts a
// message actually carried - a streaming session leaves out whatever did not
// change, and "left out" must not be read as "empty".
//
// Every document is fed whole and then a byte at a time; the results must
// not depend on where the network split it.
#include <stdio.h>
#include <string.h>
#include "ts_netmap.h"

static int fails = 0;

static void ok(int cond, const char *what) {
    printf("  %s %s\n", cond ? "ok  " : "FAIL", what);
    if (!cond) fails++;
}

static ts_peer last_peer;
static int npeers;

static void on_peer(void *ctx, const ts_peer *pe) {
    (void)ctx;
    last_peer = *pe;
    npeers++;
}

static ts_peer patches[8];
static int npatches;

static void on_patch(void *ctx, const ts_peer *pe) {
    (void)ctx;
    if (npatches < 8) patches[npatches] = *pe;
    npatches++;
}

static void feed(ts_netmap_parser *p, const char *json, int bytewise) {
    uint8_t hdr[4];
    size_t n = strlen(json), i;
    hdr[0] = (uint8_t)n; hdr[1] = (uint8_t)(n >> 8);
    hdr[2] = (uint8_t)(n >> 16); hdr[3] = (uint8_t)(n >> 24);
    if (ts_netmap_feed(p, hdr, 4) != 0) { printf("  FAIL header refused\n"); fails++; }
    if (!bytewise) {
        if (ts_netmap_feed(p, (const uint8_t *)json, n) != 0) {
            printf("  FAIL parser rejected the message\n"); fails++;
        }
        return;
    }
    for (i = 0; i < n; i++)
        if (ts_netmap_feed(p, (const uint8_t *)json + i, 1) != 0) {
            printf("  FAIL parser rejected byte %zu\n", i); fails++;
            return;
        }
}

static const ts_derp_region *region(const ts_netmap_info *info, int id) {
    int i;
    for (i = 0; i < info->nderp; i++)
        if (info->derp[i].region_id == id) return &info->derp[i];
    return NULL;
}

static const char kFull[] =
    "{\"Node\":{\"ID\":7,\"Addresses\":[\"100.64.0.7/32\"],"
    "\"KeyExpiry\":\"2027-03-01T12:00:00Z\"},"
    "\"DERPMap\":{\"Regions\":{"
      "\"1\":{\"RegionID\":1,\"RegionCode\":\"nyc\",\"Nodes\":["
        "{\"Name\":\"1s\",\"RegionID\":1,\"HostName\":\"stun1.example\",\"STUNOnly\":true,"
         "\"IPv4\":\"192.0.2.1\"},"
        "{\"Name\":\"1a\",\"RegionID\":1,\"HostName\":\"derp1.example\","
         "\"IPv4\":\"192.0.2.10\",\"STUNPort\":-1,\"DERPPort\":0},"
        "{\"Name\":\"1b\",\"RegionID\":1,\"HostName\":\"derp1b.example\",\"IPv4\":\"192.0.2.11\"}]},"
      "\"4\":{\"RegionID\":4,\"RegionCode\":\"fra\",\"Avoid\":true,\"Nodes\":["
        "{\"Name\":\"4a\",\"RegionID\":4,\"HostName\":\"derp4.example\","
         "\"IPv4\":\"none\",\"STUNPort\":3479,\"DERPPort\":8443}]},"
      "\"900\":{\"RegionID\":900,\"RegionCode\":\"own\",\"Nodes\":["
        "{\"STUNOnly\":true,\"HostName\":\"stun900.example\"}]}"
    "}},"
    "\"Peers\":[{\"ID\":2,\"Key\":\"nodekey:"
      "0000000000000000000000000000000000000000000000000000000000000002\","
      "\"Expired\":true}]}";

static const char kDelta[] =
    "{\"PeersChanged\":[{\"ID\":3,\"Hostinfo\":{\"OS\":\"esp32\",\"Hostname\":\"x\"},"
    "\"Endpoints\":[\"198.51.100.3:41641\"]}]}";

int main(void) {
    static ts_netmap_parser p;
    int pass;

    for (pass = 0; pass < 2; pass++) {
        const ts_derp_region *r;
        printf("%s\n", pass ? "a byte at a time" : "whole messages");

        ts_netmap_parser_init(&p, on_peer, NULL);
        npeers = 0;
        feed(&p, kFull, pass);
        ok(p.info.has_self && p.info.has_derp_map && p.info.full_peers,
           "a full map says it carried our record, the DERP map and every peer");
        ok(p.info.self_key_expiry == 1803902400, "our key expiry, in Unix seconds");
        ok(!p.info.self_expired && p.info.control_time == 0,
           "not expired, and no control time, when the message says neither");
        ok(npeers == 1 && last_peer.id == 2 && last_peer.expired, "an expired peer is marked");

        r = region(&p.info, 1);
        ok(r && strcmp(r->host, "derp1.example") == 0,
           "a STUN-only node is passed over for the relay that follows it");
        ok(r && memcmp(r->ipv4, "\xc0\x00\x02\x0a", 4) == 0, "with that node's address");
        ok(r && r->stun_port == 0 && r->derp_port == 443,
           "STUNPort -1 is no STUN, DERPPort 0 is 443");
        ok(r && !r->avoid && strcmp(r->code, "nyc") == 0, "region code, not avoided");

        r = region(&p.info, 4);
        ok(r && r->avoid, "Avoid is kept");
        ok(r && memcmp(r->ipv4, "\0\0\0\0", 4) == 0, "IPv4 \"none\" leaves no address");
        ok(r && r->stun_port == 3479 && r->derp_port == 8443, "explicit ports are kept");

        r = region(&p.info, 900);
        ok(r && !r->host[0], "a region with only STUN nodes has no relay host");

        feed(&p, kDelta, pass);
        ok(!p.info.has_self && !p.info.has_derp_map && !p.info.full_peers,
           "a delta says it carried none of them");
        ok(p.info.nderp == 0 && p.info.self_key_expiry == 0,
           "and their fields are empty rather than stale");
        ok(npeers == 2 && last_peer.id == 3 && last_peer.from_changed && !last_peer.expired,
           "the changed peer still arrives");
        ok(strcmp(last_peer.os, "esp32") == 0, "with the system it runs");

        feed(&p, "{\"Node\":{\"ID\":7,\"KeyExpiry\":\"0001-01-01T00:00:00Z\"}}", pass);
        ok(p.info.has_self && p.info.self_key_expiry == 0, "a key that never expires is 0");

        feed(&p, "{\"ControlTime\":\"2027-03-01T12:00:00.123456Z\","
                 "\"Node\":{\"ID\":7,\"Expired\":true}}", pass);
        ok(p.info.self_expired && p.info.control_time == 1803902400,
           "our own key marked expired, and control's clock");
        {
            char m[1024];
            size_t at;
            int k;
            feed(&p, "{\"PeersChanged\":[{\"ID\":4,\"AllowedIPs\":[\"100.64.0.4/32\","
                     "\"fd7a::4/128\",\"10.9.0.0/16\",\"0.0.0.0/0\",\"10.9.0.1/16\","
                     "\"10.0.0.1-10.0.0.9\",\"*\",\"10.0.0.0/33\"]}]}", pass);
            ok(last_peer.nroutes == 3 && last_peer.dropped_routes == 0 &&
               last_peer.routes[0].net == 0x64400004u && last_peer.routes[0].bits == 32 &&
               last_peer.routes[1].net == 0x0a090000u && last_peer.routes[1].bits == 16 &&
               last_peer.routes[2].net == 0 && last_peer.routes[2].bits == 0,
               "a peer's AllowedIPs: IPv4 prefixes only, and no malformed one");
            at = (size_t)snprintf(m, sizeof(m), "{\"PeersChanged\":[{\"ID\":4,\"AllowedIPs\":[");
            for (k = 0; k < TS_MAX_PEER_ROUTES + 2; k++)
                at += (size_t)snprintf(m + at, sizeof(m) - at, "%s\"10.%d.0.0/16\"", k ? "," : "", k);
            snprintf(m + at, sizeof(m) - at, "]},{\"ID\":5}]}");
            npeers = 0;
            feed(&p, m, pass);
            ok(npeers == 2 && last_peer.nroutes == 0 && last_peer.dropped_routes == 0,
               "too many are cut short, and the next peer starts from none");
        }
        feed(&p, "{\"KeepAlive\":true}", pass);
        ok(!p.info.self_expired && p.info.control_time == 0, "neither carries over to the next message");
    }

    for (pass = 0; pass < 2; pass++) {
        static ts_netmap_parser q;
        printf("changes to known peers, %s\n", pass ? "a byte at a time" : "whole");
        ts_netmap_parser_init(&q, on_peer, NULL);
        ts_netmap_parser_on_patch(&q, on_patch);
        npeers = npatches = 0;
        feed(&q, "{\"PeersChangedPatch\":["
             "{\"NodeID\":3,\"DERPRegion\":9,\"Endpoints\":[\"198.51.100.3:41641\"],"
              "\"CapMap\":{\"x\":[{\"Endpoints\":[\"1.1.1.1:1\"],\"NodeID\":8}]}},"
             "{\"NodeID\":4,\"Key\":\"nodekey:"
              "0000000000000000000000000000000000000000000000000000000000000007\","
              "\"DiscoKey\":\"discokey:"
              "0000000000000000000000000000000000000000000000000000000000000008\","
              "\"KeyExpiry\":\"2027-03-01T12:00:00Z\",\"Online\":false},"
             "{\"NodeID\":5,\"Endpoints\":[],\"Online\":null,\"Key\":null},"
             "{\"DERPRegion\":2}],"
             "\"OnlineChange\":{\"6\":true,\"7\":false,\"x\":true}}", pass);
        ok(npatches == 5 && npeers == 0, "one call each, none of them as a new peer, "
           "none without an id");
        ok(patches[0].id == 3 && patches[0].home_derp == 9 && patches[0].nendpoints == 1 &&
           strcmp(patches[0].endpoints[0], "198.51.100.3:41641") == 0 &&
           !patches[0].has_node_key && !patches[0].has_disco_key && !patches[0].has_online &&
           !patches[0].has_key_expiry, "relay and endpoints, and nothing it did not say");
        ok(patches[1].id == 4 && patches[1].has_node_key && patches[1].node_key[31] == 7 &&
           patches[1].has_disco_key && patches[1].disco_key[31] == 8 &&
           patches[1].has_key_expiry && patches[1].key_expiry == 1803902400 &&
           patches[1].has_online && !patches[1].online && !patches[1].has_endpoints,
           "keys, expiry and offline");
        ok(patches[2].id == 5 && patches[2].has_endpoints && !patches[2].nendpoints &&
           !patches[2].has_online && !patches[2].has_node_key,
           "an empty endpoint list is a change, null is not");
        ok(patches[3].id == 6 && patches[3].online && patches[4].id == 7 &&
           patches[4].has_online && !patches[4].online, "OnlineChange");
    }

    printf("the local network belongs to each parser\n");
    {
        static ts_netmap_parser a, b;
        static const char peer7[] =
            "{\"Peers\":[{\"ID\":9,\"Endpoints\":["
            "\"203.0.113.1:1\",\"203.0.113.2:1\",\"203.0.113.3:1\",\"203.0.113.4:1\","
            "\"203.0.113.5:1\",\"203.0.113.6:1\",\"192.168.7.20:41641\"]}]}";
        static const uint8_t lan[4] = {192, 168, 7, 5};
        int i, has_lan;

        ts_netmap_parser_init(&a, on_peer, NULL);
        ts_netmap_parser_init(&b, on_peer, NULL);
        ts_netmap_set_local_v4(&a, lan, 24);

        feed(&a, peer7, 0);
        for (has_lan = 0, i = 0; i < last_peer.nendpoints; i++)
            if (strcmp(last_peer.endpoints[i], "192.168.7.20:41641") == 0) has_lan = 1;
        ok(has_lan, "on our LAN, a peer's LAN address beats a public one");

        feed(&b, peer7, 0);
        for (has_lan = 0, i = 0; i < last_peer.nendpoints; i++)
            if (strcmp(last_peer.endpoints[i], "192.168.7.20:41641") == 0) has_lan = 1;
        ok(!has_lan, "a parser told nothing does not inherit another's LAN");
    }

    printf("times\n");
    ok(ts_netmap_parse_time("2027-01-01T00:30:05+02:00", 25) == 1798756205, "offset");
    ok(ts_netmap_parse_time("2000-02-29T00:00:00.123456789Z", 30) == 951782400,
       "fractions, and a leap day");
    ok(ts_netmap_parse_time("1969-12-31T23:59:59Z", 20) == 0, "before 1970 is 0");
    ok(ts_netmap_parse_time("2027-13-01T00:00:00Z", 20) == 0, "month 13 is 0");
    ok(ts_netmap_parse_time("2027-03-01 12:00:00Z", 20) == 0, "no T is 0");
    ok(ts_netmap_parse_time("2027-03-01T12:00:00", 19) == 0, "no zone is 0");
    ok(ts_netmap_parse_time("2027-03-01T12:00:00Zjunk", 24) == 0, "trailing junk is 0");

    printf("\n%s\n", fails ? "NETMAP PARSE TESTS FAILED" : "all netmap parse tests passed");
    return fails ? 1 : 0;
}
