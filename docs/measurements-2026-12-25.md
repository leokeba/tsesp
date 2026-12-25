# Measurements, 2026-12-25

The node engine (`include/ts_node.h`) on two boards, under TesserKIT, which
supplies the sockets, the TLS and the engine's task. Everything here was
measured on the day unless it says otherwise. What was not measured is listed
at the end.

- **S3**: XIAO ESP32-S3, 8 MB flash, 8 MB PSRAM. The engine's block is in PSRAM.
- **Classic**: ESP32-2432S028 ("cheap yellow display"), ESP32-D0WD-V3, 4 MB
  flash, no PSRAM. The display was not used.
- ESP-IDF v6.1-dev-5572, `-Os` with this library's crypto sources at `-O2`.
- Wi-Fi on 2.4 GHz channel 11, RSSI about -35 dBm (S3) and -43 dBm (classic).
  The other end is a Mac on the same network, running Tailscale; the path is
  direct unless noted.
- "Raw" is one TCP connection from a task that sends zeros. "File" is an HTTP
  download from the device's flash. KB are 1024 bytes.

## Can a classic ESP32 without PSRAM run it?

Yes. TesserKIT's `minimal` example plus the Tailscale service: Wi-Fi with its
setup portal, HTTP and web interface, updates, backups, timers, accounts. No
Bluetooth, MQTT or other TLS client. The image is 1,192,368 bytes. tsesp needed
no change (b439a7a). It joined about 8-9 s after boot, with its relay's TLS
connection up.

### Speed

| Build | raw tunnel KB/s | raw LAN KB/s | queue drops |
|---|---|---|---|
| 160 MHz, small tables, queue of 4 packets | 49, 47 | 638, 667 | 31 |
| 160 MHz, default tables, queue of 8 | 219, 222 | 570 | 0 |
| the same build with stack logging | 236, 202 | 595 | 0 |
| 240 MHz, default tables, queue of 8 | 234, 176 | 696 | 0 |
| 160 MHz, relay only (no UDP socket) | 65, 87 | 632 | 0 |

"Small tables" is 8 peers, 3 sessions, 1 relay, 2 staged packets; the default is
32, 8, 1 and 4. The first row changes both the tables and the queue; its drops
point to the queue. 240 MHz showed no clear gain from these two samples.

### Memory (internal RAM, bytes)

| | small tables, queue 4 | default tables, queue 8 |
|---|---|---|
| engine block | 41,024 | 53,960 |
| free at boot, engine built | 127,200 | 114,636 |
| free once connected, idle | 119,608 | 108,008 |
| free after traffic | 114,024 | 96,948 |
| lowest, through join and traffic | 89,240 | 75,220 (160 MHz), 71,648 (240 MHz) |
| largest free block after traffic | 110,592 | 57,344 |

- Relay only: 84,624 free after the load, 69,204 at the lowest.
- Lowest of all, in the five-minute run below: 66,888.
- With Tailscale turned off at runtime 180,692 bytes were free, against about
  97,000 with it on and a session up: about 84 KB in all, for the engine, its
  task, the packet queue and the relay's TLS.
- The engine task's 6,144-byte stack: at most 3,460 used on a direct path, 3,144
  over the relay.

### Five minutes under load (160 MHz, default tables)

Raw downloads back to back, an API request a second and two pings a second, all
through the tunnel, with Tailscale turned off and on again half way.

- 63.8 million bytes, 214 KB/s on average, the pause included; no failed download.
- 251 of 251 API requests answered. No restart. 1 packet dropped by the queue.
- Connected again 1.1 s after being turned back on.
- Ping: 279 of 279 before the pause (26 ms average, 145 ms at most), 271 of 279
  after it (81 ms average, 5.2 s at most). The cause of that stall is unknown.

### Ping and Wi-Fi power saving

40 pings each; average / maximum in ms, none lost.

| | LAN | tunnel |
|---|---|---|
| power saving on (`min`, that example's default) | 114 / 363 | 109 / 251 |
| power saving off | 9.7 / 60 | 16.7 / 48 |
| power saving on, relay only | 102 / 262 | 123 / 302 |

`tailscale ping` got no answer over the relay, although ordinary pings did.

## S3: what limits the tunnel

Medians of three rounds, KB/s, one figure per run. tsesp e2f393d unless noted.

| Build | raw tunnel | raw LAN | file tunnel | file LAN |
|---|---|---|---|---|
| 160 MHz, Bluetooth on | 213, 309, 166 | 394, 627, 357 | 127, 161, 166 | 427, 317, 379 |
| 160 MHz, Bluetooth stopped at runtime | 647 | 1628 | 468 | 959 |
| 160 MHz, built without Bluetooth | 633, 606, 631, 692 | 1518, 1630, 1548, 1725 | 435, 441, 434, 498 | 885, 1074, 1068, 968 |
| the same, cipher in internal RAM | 485, 752 | 1035, 1754 | 382, 486 | 643, 1059 |
| 240 MHz, without Bluetooth | 873, 850, 844 | 1825, 1712, 1866 | 580, 553, 511 | 1219, 1162, 1270 |
| the same, cipher in internal RAM | 915, 945 | 1790, 1778 | 626, 589 | 1242, 1311 |
| 240 MHz, without Bluetooth, tsesp b439a7a | 959 | 1919 | 589 | 1357 |

- The 485 KB/s run had a slow LAN as well, so it says little about the cipher.
- Bluetooth running beside Wi-Fi costs more than anything else here: half to
  three quarters of the tunnel's speed.
- Chip temperature after the load: 51.5-52.5 C at 160 MHz, 53.5-54.5 C at 240.
- At the default 20 dBm this board lost 92-100% of its pings; limited to 11 dBm
  it lost none. All the rows above are at 11 dBm. Probably its power supply; not
  confirmed.

### Time per packet

Raw tunnel download at 240 MHz without Bluetooth, microseconds, range over the
2-second windows.

| | e2f393d | b439a7a |
|---|---|---|
| packet in from the IP stack to datagram out | 792-812 | 755-779 |
| - sealing it | 460-469 | 407-418 |
| -- of which Poly1305 | 197-201 | 200-208 |
| - `sendto` | 283-301 | 294-311 |
| handling one incoming datagram | 339-347 | 303-354 |
| reading the socket, per packet sent | 58-65 | 56-64 |
| `ts_node_tick`, per packet sent | 120-129 | 92-107 |

There was about one incoming datagram for every two packets sent. The engine's
task was busy about 80-85% of the time, so the processor is the limit.

## Crypto on its own

A program that does nothing else, code in flash, 1280-byte packets. "Before" is
the cipher at e2f393d and the X25519 ladder of `host/x25519_ref.c`; "after" is
b439a7a. The outputs matched on every chip and clock.

| | classic 160 MHz | classic 240 MHz | S3 240 MHz |
|---|---|---|---|
| seal, before | 559 us | 373 us | 369 us |
| seal, after | 475 us | 316 us | 313 us |
| seal, after, buffers not 4-byte aligned | 546 us | 364 us | 355 us |
| Poly1305 share (unchanged) | 206 us | 137 us | 144 us |
| X25519, before | 176.3 ms | 117.5 ms | not measured |
| X25519, after | 21.6 ms | 14.4 ms | not measured |

Reading Poly1305's input by words gained nothing on the S3 (142 us), so it was
not kept.

## Not measured

- Current draw, at either clock.
- The classic ESP32 running tsesp from before the two changes in b439a7a, so
  their effect on its tunnel is unknown.
- Tailscale on the classic beside MQTT, Bluetooth, Ethernet, a display or HTTPS
  downloads, or with several devices connected at once.
- More than about seven minutes of uptime, a Wi-Fi loss, or a tailnet larger than
  25 peers. WireGuard changes its keys every two minutes, so the five-minute run
  should include some, but none was looked at on its own.
- This repository's own firmware (`firmware/`), on either board.
