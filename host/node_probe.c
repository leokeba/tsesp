// Runs the node engine against the real control plane, relays and peers,
// with non-blocking POSIX sockets for the streams and UDP and OpenSSL for the
// relays' TLS. It answers pings to its tailnet address and, with -p, pings a
// peer by name, so the whole data path can be exercised from a laptop.
//
//   build/node_probe [-t seconds] [-n hostname] [-s state.bin] [-u udp_port]
//                    [-p peer] [-T tag:a,tag:b] [-e] [-l] [-U] [-v]
//
// -e registers as ephemeral, -l logs out at the end (erasing the state file),
// -U prints the interactive login URL (otherwise only that one is pending),
// -v every datagram sent and received.
// An auth key comes from the TS_AUTH_KEY macro, for builds that include a
// header holding one (cc -include keys.h ...), or from $TSESP_AUTHKEY. It is
// never printed; without one the probe stops at interactive login.
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#define _DARWIN_C_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include "ts_node.h"

#define MAX_STREAMS 5

typedef enum { S_FREE = 0, S_TCP, S_TLS, S_UP, S_DEAD } sstate;

typedef struct {
    sstate state;
    int fd;
    ts_node_stream_kind kind;
    SSL *ssl;
} stream;

static struct {
    ts_node *node;
    stream s[MAX_STREAMS];
    SSL_CTX *tls;
    int udp;
    const char *state_path;
    int show_url;
    int verbose;
    ts_node_ip addr;
    int has_addr;
    unsigned pings_answered, echo_sent, echo_replies;
    int last_peers_known;
} P;

static volatile sig_atomic_t g_stop;
static void on_sigint(int sig) { (void)sig; g_stop = 1; }

static uint32_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint32_t)((uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u);
}

static void ip_from_v4(ts_node_ip *ip, const uint8_t v4[4]) {
    memset(ip, 0, sizeof(*ip));
    ip->b[10] = 0xff; ip->b[11] = 0xff;
    memcpy(ip->b + 12, v4, 4);
}

static int ip_is_v4(const ts_node_ip *ip) {
    static const uint8_t pre[12] = {0,0,0,0,0,0,0,0,0,0,0xff,0xff};
    return memcmp(ip->b, pre, 12) == 0;
}

static const char *ip_str(const ts_node_ip *ip, char *buf, size_t cap) {
    if (ip_is_v4(ip)) inet_ntop(AF_INET, ip->b + 12, buf, (socklen_t)cap);
    else inet_ntop(AF_INET6, ip->b, buf, (socklen_t)cap);
    return buf;
}

static const char *state_name(ts_node_state s) {
    static const char *names[] = {"STOPPED", "NO_LINK", "CONNECTING", "REGISTERING",
                                  "NEEDS_LOGIN", "RUNNING", "BACKOFF", "KEY_EXPIRED",
                                  "LOGGED_OUT", "FAILED"};
    return (unsigned)s < sizeof(names) / sizeof(names[0]) ? names[s] : "?";
}

static double elapsed(uint32_t t0) { return (double)(now_ms() - t0) / 1000.0; }
static uint32_t g_t0;

// ------------------------------------------------------------------ streams

static int set_nonblocking(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    return fl < 0 ? -1 : fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

static void stream_free(stream *s) {
    if (s->ssl) SSL_free(s->ssl);
    if (s->fd >= 0) close(s->fd);
    memset(s, 0, sizeof(*s));
    s->fd = -1;
}

static int cb_stream_open(void *ctx, ts_node_stream_kind kind, const char *host, uint16_t port) {
    struct addrinfo hints, *res = NULL;
    char portstr[8];
    stream *s = NULL;
    int h, fd;
    (void)ctx;
    for (h = 0; h < MAX_STREAMS; h++)
        if (P.s[h].state == S_FREE) { s = &P.s[h]; break; }
    if (!s) return -1;

    // Name resolution blocks; acceptable for a probe, and the firmware does
    // it in its own task.
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    snprintf(portstr, sizeof(portstr), "%u", (unsigned)port);
    if (getaddrinfo(host, portstr, &hints, &res) != 0 || !res) {
        fprintf(stderr, "[%7.2f] stream: cannot resolve %s\n", elapsed(g_t0), host);
        return -1;
    }
    fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0 || set_nonblocking(fd) < 0) {
        if (fd >= 0) close(fd);
        freeaddrinfo(res);
        return -1;
    }
    if (connect(fd, res->ai_addr, res->ai_addrlen) < 0 && errno != EINPROGRESS) {
        close(fd);
        freeaddrinfo(res);
        return -1;
    }
    freeaddrinfo(res);

    memset(s, 0, sizeof(*s));
    s->fd = fd;
    s->kind = kind;
    s->state = S_TCP;
    if (kind == TS_NODE_STREAM_RELAY) {
        s->ssl = SSL_new(P.tls);
        if (!s->ssl) { stream_free(s); return -1; }
        SSL_set_fd(s->ssl, fd);
        SSL_set_tlsext_host_name(s->ssl, host);
        SSL_set1_host(s->ssl, host);
    }
    printf("[%7.2f] stream %d: %s %s:%u\n", elapsed(g_t0), h,
           kind == TS_NODE_STREAM_RELAY ? "relay" : "control", host, (unsigned)port);
    return h;
}

// Moves a stream through TCP connect and the TLS handshake. Returns 1 when it
// is up, 0 while it is still on its way, -1 if it failed.
static int stream_advance(int h) {
    stream *s = &P.s[h];
    if (s->state == S_TCP) {
        struct pollfd pfd = { s->fd, POLLOUT, 0 };
        int err = 0;
        socklen_t el = sizeof(err);
        if (poll(&pfd, 1, 0) <= 0) return 0;
        if (getsockopt(s->fd, SOL_SOCKET, SO_ERROR, &err, &el) < 0 || err) {
            fprintf(stderr, "[%7.2f] stream %d: connect failed: %s\n", elapsed(g_t0), h,
                    strerror(err ? err : errno));
            s->state = S_DEAD;
            return -1;
        }
        s->state = s->ssl ? S_TLS : S_UP;
    }
    if (s->state == S_TLS) {
        int r = SSL_connect(s->ssl);
        if (r == 1) {
            s->state = S_UP;
        } else {
            int e = SSL_get_error(s->ssl, r);
            if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) return 0;
            fprintf(stderr, "[%7.2f] stream %d: TLS handshake failed\n", elapsed(g_t0), h);
            ERR_print_errors_fp(stderr);
            s->state = S_DEAD;
            return -1;
        }
    }
    return s->state == S_UP ? 1 : -1;
}

static int cb_stream_read(void *ctx, int h, uint8_t *buf, size_t len) {
    stream *s;
    int a;
    (void)ctx;
    if (h < 0 || h >= MAX_STREAMS || P.s[h].state == S_FREE) return TS_IO_ERROR;
    s = &P.s[h];
    a = stream_advance(h);
    if (a < 0) return TS_IO_ERROR;
    if (a == 0) return TS_IO_WOULDBLOCK;
    if (s->ssl) {
        int r = SSL_read(s->ssl, buf, (int)len);
        if (r > 0) return r;
        switch (SSL_get_error(s->ssl, r)) {
        case SSL_ERROR_WANT_READ:
        case SSL_ERROR_WANT_WRITE: return TS_IO_WOULDBLOCK;
        case SSL_ERROR_ZERO_RETURN: return 0;
        default: s->state = S_DEAD; return TS_IO_ERROR;
        }
    } else {
        ssize_t r = read(s->fd, buf, len);
        if (r > 0) return (int)r;
        if (r == 0) return 0;
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return TS_IO_WOULDBLOCK;
        s->state = S_DEAD;
        return TS_IO_ERROR;
    }
}

static int cb_stream_write(void *ctx, int h, const uint8_t *buf, size_t len) {
    stream *s;
    int a;
    (void)ctx;
    if (h < 0 || h >= MAX_STREAMS || P.s[h].state == S_FREE) return TS_IO_ERROR;
    s = &P.s[h];
    a = stream_advance(h);
    if (a < 0) return TS_IO_ERROR;
    if (a == 0) return TS_IO_WOULDBLOCK;
    if (s->ssl) {
        int r = SSL_write(s->ssl, buf, (int)len);
        if (r > 0) return r;
        switch (SSL_get_error(s->ssl, r)) {
        case SSL_ERROR_WANT_READ:
        case SSL_ERROR_WANT_WRITE: return TS_IO_WOULDBLOCK;
        default: s->state = S_DEAD; return TS_IO_ERROR;
        }
    } else {
        ssize_t r = send(s->fd, buf, len, 0);
        if (r >= 0) return (int)r;
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return TS_IO_WOULDBLOCK;
        s->state = S_DEAD;
        return TS_IO_ERROR;
    }
}

static void cb_stream_close(void *ctx, int h) {
    (void)ctx;
    if (h < 0 || h >= MAX_STREAMS || P.s[h].state == S_FREE) return;
    printf("[%7.2f] stream %d: closed\n", elapsed(g_t0), h);
    stream_free(&P.s[h]);
}

// --------------------------------------------------------------------- UDP

static int cb_udp_send(void *ctx, const ts_node_ip *ip, uint16_t port,
                       const uint8_t *buf, size_t len) {
    struct sockaddr_in sa;
    (void)ctx;
    if (!ip_is_v4(ip)) return -1;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    memcpy(&sa.sin_addr, ip->b + 12, 4);
    if (P.verbose) {
        char a[48];
        printf("[%7.2f] udp > %s:%u %zu bytes, type %u\n", elapsed(g_t0),
               ip_str(ip, a, sizeof(a)), (unsigned)port, len, len ? buf[0] : 0);
    }
    return sendto(P.udp, buf, len, 0, (struct sockaddr *)&sa, sizeof(sa)) == (ssize_t)len ? 0 : -1;
}

// -------------------------------------------------------------------- ICMP

static uint16_t csum(const uint8_t *p, size_t n) {
    uint32_t s = 0;
    size_t i;
    for (i = 0; i + 1 < n; i += 2) s += (uint32_t)(p[i] << 8 | p[i + 1]);
    if (n & 1) s += (uint32_t)p[n - 1] << 8;
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    return (uint16_t)~s;
}

static void ip_header_csum(uint8_t *pkt, size_t ihl) {
    uint16_t c;
    pkt[10] = pkt[11] = 0;
    c = csum(pkt, ihl);
    pkt[10] = (uint8_t)(c >> 8);
    pkt[11] = (uint8_t)c;
}

static void icmp_csum(uint8_t *icmp, size_t n) {
    uint16_t c;
    icmp[2] = icmp[3] = 0;
    c = csum(icmp, n);
    icmp[2] = (uint8_t)(c >> 8);
    icmp[3] = (uint8_t)c;
}

static void cb_tun_output(void *ctx, const uint8_t *pkt, size_t len) {
    uint8_t reply[TS_NODE_MTU];
    size_t ihl;
    char a[48];
    (void)ctx;
    if (len < 28 || (pkt[0] >> 4) != 4 || len > sizeof(reply)) return;
    ihl = (size_t)(pkt[0] & 15) * 4;
    if (ihl < 20 || len < ihl + 8 || pkt[9] != 1) {
        printf("[%7.2f] tun: %zu-byte packet, protocol %u (ignored)\n", elapsed(g_t0), len, pkt[9]);
        return;
    }
    snprintf(a, sizeof(a), "%u.%u.%u.%u", pkt[12], pkt[13], pkt[14], pkt[15]);
    if (pkt[ihl] == 0) {          // an answer to one of ours
        P.echo_replies++;
        printf("[%7.2f] echo reply from %s seq %u\n", elapsed(g_t0), a,
               (unsigned)(pkt[ihl + 6] << 8 | pkt[ihl + 7]));
        return;
    }
    if (pkt[ihl] != 8) return;    // only echo requests from here on
    memcpy(reply, pkt, len);
    memcpy(reply + 12, pkt + 16, 4);
    memcpy(reply + 16, pkt + 12, 4);
    reply[8] = 64;
    ip_header_csum(reply, ihl);
    reply[ihl] = 0;
    icmp_csum(reply + ihl, len - ihl);
    P.pings_answered++;
    printf("[%7.2f] ping from %s seq %u: answered (%d)\n", elapsed(g_t0), a,
           (unsigned)(pkt[ihl + 6] << 8 | pkt[ihl + 7]),
           (int)ts_node_tun_input(P.node, now_ms(), reply, len));
}

static ts_node_tx send_echo(const ts_node_ip *dst, uint16_t seq) {
    uint8_t pkt[84];
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = 0x45;
    pkt[2] = 0; pkt[3] = sizeof(pkt);
    pkt[4] = (uint8_t)(seq >> 8); pkt[5] = (uint8_t)seq;
    pkt[8] = 64;
    pkt[9] = 1;
    memcpy(pkt + 12, P.addr.b + 12, 4);
    memcpy(pkt + 16, dst->b + 12, 4);
    ip_header_csum(pkt, 20);
    pkt[20] = 8;
    pkt[24] = 0x7e; pkt[25] = 0x5a;            // identifier
    pkt[26] = (uint8_t)(seq >> 8); pkt[27] = (uint8_t)seq;
    memcpy(pkt + 28, "tsesp node_probe", 16);
    icmp_csum(pkt + 20, sizeof(pkt) - 20);
    P.echo_sent++;
    return ts_node_tun_input(P.node, now_ms(), pkt, sizeof(pkt));
}

// ------------------------------------------------------------ the rest

static void cb_on_event(void *ctx, const ts_node_event *ev) {
    char a[48];
    (void)ctx;
    switch (ev->kind) {
    case TS_NODE_EV_STATE:
        printf("[%7.2f] state %s\n", elapsed(g_t0), state_name(ev->state));
        if (ev->state == TS_NODE_NEEDS_LOGIN) {
            const char *url = ts_node_login_url(P.node);
            if (P.show_url && url[0]) printf("          login at %s\n", url);
        }
        break;
    case TS_NODE_EV_ADDRESS:
        P.has_addr = ev->has_addr;
        if (ev->has_addr) P.addr = ev->addr;
        printf("[%7.2f] address %s/%u\n", elapsed(g_t0),
               ev->has_addr ? ip_str(&ev->addr, a, sizeof(a)) : "(none)", ev->prefix_len);
        break;
    case TS_NODE_EV_LOGIN_URL: {
        const char *url = ts_node_login_url(P.node);
        if (P.show_url) printf("[%7.2f] login at %s\n", elapsed(g_t0), url);
        else printf("[%7.2f] login URL pending (%zu chars; -U shows it)\n", elapsed(g_t0), strlen(url));
        break;
    }
    case TS_NODE_EV_ROUTES: {
        // Never raised while max_routes is 0, which this probe leaves it at.
        ts_node_status st;
        ts_node_get_status(P.node, &st);
        printf("[%7.2f] subnets: %u in use, %u left out\n", elapsed(g_t0),
               st.routes, st.routes_dropped);
        break;
    }
    case TS_NODE_EV_PEERS: {
        ts_node_status st;
        ts_node_get_status(P.node, &st);
        if (st.peers_known != P.last_peers_known) {
            printf("[%7.2f] peers: %u known, %u online, %u dropped\n", elapsed(g_t0),
                   st.peers_known, st.peers_online, st.peers_dropped);
            P.last_peers_known = st.peers_known;
        }
        break;
    }
    case TS_NODE_EV_RELAY:
        printf("[%7.2f] relay %s %u\n", elapsed(g_t0), ev->region ? "up, region" : "lost", ev->region);
        break;
    case TS_NODE_EV_KEY_EXPIRY:
        printf("[%7.2f] key expiry %lld\n", elapsed(g_t0), (long long)ev->key_expiry);
        break;
    case TS_NODE_EV_LOGGED_OUT:
        printf("[%7.2f] logged out\n", elapsed(g_t0));
        break;
    }
    fflush(stdout);
}

static int cb_state_load(void *ctx, uint8_t *buf, size_t cap) {
    FILE *f = fopen(P.state_path, "rb");
    size_t n;
    (void)ctx;
    if (!f) return errno == ENOENT ? 0 : -1;
    n = fread(buf, 1, cap, f);
    if (!feof(f)) { fclose(f); return -1; }
    fclose(f);
    return (int)n;
}

static int cb_state_save(void *ctx, const uint8_t *buf, size_t len) {
    FILE *f;
    (void)ctx;
    if (len == 0) return unlink(P.state_path) == 0 || errno == ENOENT ? 0 : -1;
    f = fopen(P.state_path, "wb");
    if (!f) return -1;
    if (fwrite(buf, 1, len, f) != len) { fclose(f); return -1; }
    return fclose(f) == 0 ? 0 : -1;
}

static void cb_random(void *ctx, uint8_t *buf, size_t n) {
    FILE *f = fopen("/dev/urandom", "rb");
    (void)ctx;
    if (!f || fread(buf, 1, n, f) != n) { perror("urandom"); exit(2); }
    fclose(f);
}

static int64_t cb_unix_time(void *ctx) { (void)ctx; return (int64_t)time(NULL); }

static void cb_log(void *ctx, ts_node_log_level level, const char *msg) {
    static const char lv[] = "EWID";
    (void)ctx;
    // The engine never logs secrets; this is the probe checking that.
    if (strstr(msg, "tskey-") || strstr(msg, "/a/")) msg = "[message withheld: looked like a secret]";
    printf("[%7.2f] %c %s\n", elapsed(g_t0), lv[level & 3], msg);
}

// The address this host would use to reach the internet, as the LAN side.
static int local_v4(uint8_t out[4]) {
    struct sockaddr_in sa;
    socklen_t sl = sizeof(sa);
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(53);
    inet_pton(AF_INET, "192.0.2.1", &sa.sin_addr);
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0 ||
        getsockname(fd, (struct sockaddr *)&sa, &sl) < 0) {
        close(fd);
        return -1;
    }
    close(fd);
    memcpy(out, &sa.sin_addr, 4);
    return 0;
}

static void print_status(void) {
    ts_node_status st;
    ts_node_peer_info pi;
    char a[48], b[48];
    int i;
    ts_node_get_status(P.node, &st);
    printf("\nstate %s, last error %d%s%s\n", state_name(st.state), (int)st.last_error,
           st.last_error_msg[0] ? ": " : "", st.last_error_msg);
    if (st.has_addr) printf("address %s, name %s\n", ip_str(&st.addr, a, sizeof(a)), st.name);
    printf("relay region %u (%s), public %s:%u\n", st.relay_region, st.relay_code,
           st.has_public ? ip_str(&st.public_ip, b, sizeof(b)) : "-", st.public_port);
    printf("key expiry %lld\n", (long long)st.key_expiry);
    printf("peers %u known, %u online, %u dropped; sessions %u (%u direct, %u relayed)\n",
           st.peers_known, st.peers_online, st.peers_dropped, st.sessions,
           st.peers_direct, st.peers_relayed);
    printf("packets tx %u rx %u; staged dropped %u; no route %u; handshakes %u; "
           "control sessions %u; relay reconnects %u\n",
           st.tx_packets, st.rx_packets, st.staged_dropped, st.no_route, st.handshakes,
           st.control_sessions, st.relay_reconnects);
    for (i = 0; ts_node_peer_at(P.node, i, &pi) == 0; i++) {
        if (!pi.has_session) continue;
        printf("  %-20s %-15s %s", pi.name, ip_str(&pi.addr, a, sizeof(a)),
               pi.path == TS_NODE_PATH_DIRECT ? "direct" :
               pi.path == TS_NODE_PATH_RELAY ? "relay" : "no path");
        if (pi.path == TS_NODE_PATH_DIRECT)
            printf(" %s:%u %u ms", ip_str(&pi.direct_ip, b, sizeof(b)), pi.direct_port, pi.latency_ms);
        printf(" tx %u rx %u\n", pi.tx_packets, pi.rx_packets);
    }
    printf("pings answered %u; echo sent %u, replies %u\n",
           P.pings_answered, P.echo_sent, P.echo_replies);
}

int main(int argc, char **argv) {
    ts_node_config cfg;
    ts_node_link link;
    struct sockaddr_in sa;
    const char *peer = NULL, *hostname = "tsesp-probe", *key = NULL;
    int seconds = 60, logout = 0, opt, i;
    uint16_t udp_port = 41642;
    uint32_t end, next_echo = 0, last_status;
    uint16_t seq = 0;
    uint8_t v4[4];
    size_t memsz;
    void *mem;

    memset(&cfg, 0, sizeof(cfg));
    P.state_path = "node_probe.bin";
    while ((opt = getopt(argc, argv, "t:n:s:u:p:T:elUv")) != -1) {
        switch (opt) {
        case 't': seconds = atoi(optarg); break;
        case 'n': hostname = optarg; break;
        case 's': P.state_path = optarg; break;
        case 'u': udp_port = (uint16_t)atoi(optarg); break;
        case 'p': peer = optarg; break;
        case 'T': cfg.tags = optarg; break;
        case 'e': cfg.ephemeral = 1; break;
        case 'l': logout = 1; break;
        case 'U': P.show_url = 1; break;
        case 'v': P.verbose = 1; break;
        default:
            fprintf(stderr, "usage: %s [-t s] [-n host] [-s state] [-u port] [-p peer] [-T tag:a,tag:b] [-e] [-l] [-U] [-v]\n",
                    argv[0]);
            return 2;
        }
    }
#ifdef TS_AUTH_KEY
    key = TS_AUTH_KEY;
#endif
    if (getenv("TSESP_AUTHKEY") && getenv("TSESP_AUTHKEY")[0]) key = getenv("TSESP_AUTHKEY");

    signal(SIGINT, on_sigint);
    signal(SIGPIPE, SIG_IGN);
    for (i = 0; i < MAX_STREAMS; i++) P.s[i].fd = -1;

    P.tls = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_min_proto_version(P.tls, TLS1_2_VERSION);
    SSL_CTX_set_default_verify_paths(P.tls);
    SSL_CTX_set_verify(P.tls, SSL_VERIFY_PEER, NULL);

    P.udp = socket(AF_INET, SOCK_DGRAM, 0);
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(udp_port);
    if (P.udp < 0 || bind(P.udp, (struct sockaddr *)&sa, sizeof(sa)) < 0 ||
        set_nonblocking(P.udp) < 0) {
        perror("udp");
        return 1;
    }

    cfg.hostname = hostname;
    cfg.auth_key = key;
    cfg.udp_port = udp_port;
    cfg.cb.stream_open = cb_stream_open;
    cfg.cb.stream_read = cb_stream_read;
    cfg.cb.stream_write = cb_stream_write;
    cfg.cb.stream_close = cb_stream_close;
    cfg.cb.udp_send = cb_udp_send;
    cfg.cb.tun_output = cb_tun_output;
    cfg.cb.on_event = cb_on_event;
    cfg.cb.state_load = cb_state_load;
    cfg.cb.state_save = cb_state_save;
    cfg.cb.random = cb_random;
    cfg.cb.unix_time = cb_unix_time;
    cfg.cb.log = cb_log;

    memsz = ts_node_mem_size(&cfg.limits);
    mem = malloc(memsz);
    P.node = mem ? ts_node_init(mem, memsz, &cfg) : NULL;
    if (!P.node) { fprintf(stderr, "ts_node_init failed\n"); return 1; }
    printf("engine memory %zu bytes; hostname %s; auth key %s; ephemeral %s; udp %u; state %s\n",
           memsz, hostname, key ? "given" : "none (interactive)", cfg.ephemeral ? "yes" : "no",
           udp_port, P.state_path);

    g_t0 = now_ms();
    if (local_v4(v4) < 0) { fprintf(stderr, "no IPv4 route\n"); return 1; }
    memset(&link, 0, sizeof(link));
    ip_from_v4(&link.addr, v4);
    link.prefix_len = 24;
    if (ts_node_start(P.node, now_ms()) < 0) { fprintf(stderr, "ts_node_start failed\n"); return 1; }
    ts_node_set_link(P.node, now_ms(), &link);

    end = g_t0 + (uint32_t)seconds * 1000u;
    last_status = g_t0;
    for (;;) {
        uint32_t now = now_ms(), next;
        int32_t wait;
        struct pollfd pfd[1 + MAX_STREAMS];
        int nfd = 0, pending = 0;

        if (g_stop || (int32_t)(now - end) >= 0) {
            if (!logout) break;
            logout = 0;
            g_stop = 0;
            end = now + 15000;
            printf("[%7.2f] logging out\n", elapsed(g_t0));
            if (ts_node_logout(P.node, now) < 0) break;
        }
        if (peer && P.has_addr && (int32_t)(now - next_echo) >= 0) {
            ts_node_ip dst;
            next_echo = now + 1000;
            if (ts_node_resolve(P.node, peer, &dst) == 0) {
                ts_node_tx r = send_echo(&dst, ++seq);
                if (r != TS_NODE_TX_SENT && r != TS_NODE_TX_STAGED)
                    printf("[%7.2f] echo seq %u to %s: tx result %d\n", elapsed(g_t0), seq, peer, (int)r);
            } else {
                printf("[%7.2f] %s does not resolve\n", elapsed(g_t0), peer);
            }
        }
        if ((int32_t)(now - last_status) >= 30000) {
            last_status = now;
            print_status();
        }

        next = ts_node_tick(P.node, now);
        {
            ts_node_status st;
            ts_node_get_status(P.node, &st);
            if (st.state == TS_NODE_LOGGED_OUT) break;
        }

        pfd[nfd].fd = P.udp;
        pfd[nfd].events = POLLIN;
        nfd++;
        for (i = 0; i < MAX_STREAMS; i++) {
            stream *s = &P.s[i];
            if (s->state == S_FREE || s->state == S_DEAD) continue;
            if (s->ssl && SSL_pending(s->ssl) > 0) pending = 1;
            pfd[nfd].fd = s->fd;
            pfd[nfd].events = (short)(POLLIN | (s->state == S_TCP ? POLLOUT : 0));
            nfd++;
        }
        wait = (int32_t)(next - now_ms());
        if (wait < 0 || pending) wait = 0;
        if (wait > 250) wait = 250;
        poll(pfd, (nfds_t)nfd, wait);

        if (pfd[0].revents & POLLIN) {
            uint8_t buf[1500];
            for (i = 0; i < 16; i++) {
                struct sockaddr_in from;
                socklen_t fl = sizeof(from);
                ssize_t r = recvfrom(P.udp, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fl);
                ts_node_ip src;
                if (r < 0) break;
                ip_from_v4(&src, (const uint8_t *)&from.sin_addr);
                if (P.verbose)
                    printf("[%7.2f] udp < %s:%u %zd bytes, type %u\n", elapsed(g_t0),
                           inet_ntoa(from.sin_addr), ntohs(from.sin_port), r, buf[0]);
                ts_node_udp_input(P.node, now_ms(), &src, ntohs(from.sin_port), buf, (size_t)r);
            }
        }
    }

    print_status();
    ts_node_stop(P.node);
    for (i = 0; i < MAX_STREAMS; i++)
        if (P.s[i].state != S_FREE) {
            printf("stream %d left open after stop\n", i);
            stream_free(&P.s[i]);
        }
    free(mem);
    close(P.udp);
    SSL_CTX_free(P.tls);
    return 0;
}
