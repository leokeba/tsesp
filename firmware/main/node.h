// The tailnet side of the device: one task that drives the node engine
// (include/ts_node.h) and gives it what it asks for - sockets, TLS, flash,
// the tunnel interface. Everything Tailscale-specific happens inside the
// engine; this file is only the ESP-IDF half of its callbacks.
#ifndef NODE_H
#define NODE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "ts_node.h"

// The UDP port WireGuard, DISCO and STUN share, as Tailscale uses it.
#define NODE_UDP_PORT 41641

// Starts the engine task. Call once Wi-Fi is up; the clock may still be
// unset, in which case the engine waits for it before any handshake.
void node_start(void);

// Snapshots for the status page. Safe from any task: they take the lock the
// engine task holds while it runs.
void node_get_status(ts_node_status *st);
// Peers by index, 0 .. peers_known - 1. Returns -1 past the end.
int  node_get_peer(int i, ts_node_peer_info *pi);

// Our address as the internet sees it, "1.2.3.4:41641". False until STUN or
// a peer has told us.
bool node_public_addr(char *out, size_t cap);

// Formats a tailnet or LAN address without the v4-mapped prefix.
void node_ip_text(const ts_node_ip *ip, char *out, size_t cap);

#endif
