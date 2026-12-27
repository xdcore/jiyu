# Jiyu

A VPN client in Rust: its UI ([Slint](https://slint.dev)), its VPN service and its engine, with every protocol.

The [Android ARM64 app](android/README.md) has its own Slint UI and an Android
VpnService using the shared Rust engine. Build it with `./android/build.sh`.

Linux and Android take the same profiles (subscription links, share links, sing-box, Xray,
Clash, WireGuard and OpenVPN configs); the General, DNS, Routing (LAN and Iran direct, with
Chocolate4U's rule-sets downloaded by the app), UDP noise and MHR settings. A profile's configs are listed
one by one, as in v2rayNG: one is picked, edited on its own page (a field for each of its protocol's options, the
transport's, TLS's and AmneziaWG's), and only it runs when connected.
Subscriptions show their traffic and days left, and download with their own user agent (Linux) through
Direct, Proxy, Fragment, WARP, Tor, DNSTT or MHR. Argo's and Psiphon's server lists and Proton's API take the same routes: Tor's
goes by the settings of its page, DNSTT's by the tunnel picked on its own, and Proxy through Jiyu's own connection, only while that is on.

## The engine

In `service/src/wg/` and the crate `net/`, which Android shares:

- WireGuard, WARP (WireGuard, or MASQUE over HTTP/2 and HTTP/3), Proton (UDP, TCP, Stealth). Fewer ACKs, on in Settings > Proton,
  makes downloads by TCP and Stealth faster on a line with little upload. With Global MTU on Auto each connect finds the longest packet
  the network carries, from 1420 down
- VLESS after Xray: the Vision flow, REALITY (with ML-DSA-65), its own encryption (ML-KEM-768), XHTTP in every
  mode over HTTP/1.1, 2 and 3
- VMess, Trojan and VLESS over TCP, WebSocket (early data as Xray's or sing-box's), HTTPUpgrade, gRPC and XHTTP, in
  TLS (with ECH), REALITY or neither; Argo; MHR
- SOCKS (4, 4a, and 5 with UDP) and HTTP proxies (CONNECT, in TLS or not)
- DNS over UDP, TCP, TLS, QUIC, HTTPS and HTTP/3
- Shadowsocks (AEAD and 2022, with simple-obfs, v2ray-plugin or shadow-tls), ShadowTLS 1 to 3, AnyTLS, SSH, Naive
- Mux under VLESS, VMess, Trojan and Shadowsocks: Xray's (Mux.Cool, its UDP as XUDP) and sing-box's (h2mux, smux, yamux)
- Tor, by its own relays or by bridges: WebTunnel, obfs4, Snowflake, meek and Conjure
- Hysteria 1 and 2 (salamander, gecko, port hopping), TUIC, mKCP, VMess with alterId
- AmneziaWG 1 to 3 (without its I1 to I5 where a filter drops what they look like), WireGuard with several peers,
  `warp://` and `masque://` links, OpenVPN
- one config through another (`detour`), as many as there are
- Argo with ECH, Settings > Fragment: the filter sees `cloudflare-ech.com`; alone, or with the ClientHello cut or a spoof before it
- Argo past an SNI spoof, Settings > Spoof: SEQ, TTL, timestamp, old ACK or no ACK flag on Linux, TTL on Android

### URL test

The gauge beside the profile on Home tests the selected profile, a built-in one or the config picked, and shows its
delay; the config list tests each config, or all of them. A test opens what a connect would, with the chain, for
itself alone and with no TUN (`net/src/url_test.rs`), and asks for the test address of Settings > General. While
connected it is the connection itself that is tested.

### Chain on Linux and Android

Open the side menu, select **Unblocker** to reach the profile through another hop,
or **Extra security** to use the added hop as the exit. Choose **Off** to connect
with the selected profile alone. To use **Config**, select a server under **Mine**
before switching to a built-in profile. The gear opens the selected hop's settings.
Reconnect after changing the route. The Proton server test checks the server directly.

The shared Rust chain engine (`net/src/chain.rs`) takes VPN traffic through the
two legs in order. WARP, Proton, Argo, Tor and Config can be used in either position.
Fragment is available as an unblocker. MHR is a web relay and can only be the
last leg. Psiphon and Tor take nothing that needs UDP through them: for WARP use
MASQUE HTTP/2 or Auto, for Proton TCP or Stealth. WARP so behind Tor carries UDP over it. If Psiphon or Tor
is the exit, choose TCP, TLS or HTTPS for DNS. Unsupported chains return an error.
Imported multi-hop strings are separate from this menu.

Run `cargo test -p jiyu-net chain::` for the two-hop loopback tests and
`service/tests/chain.sh` for an isolated Linux TUN test.

### Inbound modes

On Linux, Proxy runs a local HTTP and SOCKS listener without a TUN.
System Proxy configures the user's desktop to use it. VPN can keep the local
listener open, and Router also takes traffic forwarded by the Linux gateway.
Router uses the host firewall and restores forwarding settings it enabled
when the engine stops. Fake DNS assigns synthetic addresses and restores the
destination before relaying. MHR keeps its own DNS mapping.

### Profile import

Linux and Android normalize share links, base64 lists, sing-box and Xray
JSON, Clash YAML, and WireGuard and OpenVPN files with the shared importer
in `net/src/import`. Linux also follows subscription lists and Outline
dynamic keys over the selected download route. SlipNet's SSH, VLESS, SOCKS5,
NaiveProxy and Tor links are read here, and Tor's bridge lines as they are given; its DNS
tunnels' links, and those of WhiteDNS and MasterDnsVPN, in **Settings > DNSTT > Protocol**, which takes its Tor's too.
OpenConnect, Snell and Mieru are not supported, nor is Xray's finalmask: they are left
out of a list, the rest of which is imported.

### Tor

**Built in > Tor** connects through the Tor network. Its circuits, guards and directory are the Tor Project's own
[Arti](https://gitlab.torproject.org/tpo/core/arti); every way to it is Jiyu's. **Settings > Tor > Bridge**: Auto tries
Tor's relays and bridges of every kind side by side, a new one every 0.4 s, and keeps the fastest kind that gets
through; or pick one kind, or give bridges of your own. New bridges come from Tor's own service by themselves when they are
needed, through a CDN where that is blocked. The first connect takes longest: it gets the list of all relays. Tor
carries TCP only, a site sees the address of one of its exits, and there are no .onion sites. **Exit country** picks where that
exit is, out of those that have some; Arti's own tables for that were 9 MB, ours is 270 KB (`vendor/tor-geoip`). SlipNet's
links of its Tor are read in **Settings > DNSTT > Protocol**, and under **Mine**, and run on this one.

### DNS tunnels

**Built in > DNSTT** connects through DNS resolvers: DNSTT, NoizDNS, VayDNS,
MasterDNS, Slipstream and Soar, spread over 1, 8, 12 or 16 of them. Paste a link in
**Settings > DNSTT > Protocol**, or pick the protocol and write its domain and key.
**Resolver Bank** finds resolvers: among Iran's ranges, in a file, or in a list you
write. MasterDNS's answers are not encrypted, and Slipstream's server is not
verified: only HTTPS or SSH inside them is private.

### Routing and OpenVPN

Linux and Android evaluate routing rules in Rust. Linux resolves process names
and executable paths from local sockets. Android uses the VPN connection owner's
package names. Both share the port, source address, network and protocol matcher.
Linux and Android run TLS-based OpenVPN client profiles over UDP or TCP with
OpenVPN 3 Core inside the Rust engine. Jiyu handles routing, DNS and the packet
stack. Client certificates and keys are inline. Static-key mode and OpenVPN
server profiles are unsupported.

Psiphon (`net/src/psiphon.rs`) tries many servers and ways at once, 10 a second, and keeps the first that connects:
SSH, OSSH, TLS-OSSH, Shadowsocks, QUIC and meek straight to a server, and meek through Akamai, Fastly or Cloudflare where the servers' own
addresses are blocked, through a volunteer's device (Conduit) or by an address where nothing is (Conjure). What its servers
say of the network (tactics) decides which of them come first. For the CDN the edges come from DNS, by the names the servers' entries say, and the TLS says the name
of another site there that the filter lets through; Settings > Psiphon takes an SNI and addresses of your own instead, and scans
a CDN's official ranges for addresses that work under that SNI. UDP goes
over a channel that its servers have for it (`net/src/psiphon/udp.rs`; seven of eight tried carried it), but for QUIC, which is
refused so that apps take TCP at once.

How it stays light: WireGuard's packets go in batches (the TUN's and UDP's segmentation offloads); one
thread does the work and another comes only once it is full; the apps' TCP reaches a proxy over the
loopback, past the TUN; a connection holds a buffer only while there is something in it (`net/src/pool.rs`),
and what ended ones leave goes back to the system.

### The TCP stack

On Android the apps' TCP ends in Jiyu, as everywhere does the TCP inside a tunnel of IP packets (a chain through WARP, a page
through WireGuard). That is `net/src/stack.rs` on [smoltcp](https://github.com/smoltcp-rs/smoltcp), much of which is our own now
(`vendor/smoltcp`, "Jiyu:"): only what a packet or a timer is for is looked at, however many connections there are; a buffer
is memory only while bytes are in it; packets of 16 KB on the TUN; and a sender that finds a line's speed (as BBR does) and
what was lost from what came (RACK), so that loss alone does not slow it.

The apps' side, on one of the i7-13650HX's fast cores, against 9.9.38's and gVisor's as sing-box has it (2026-12-23):

| | now | 9.9.38 | gVisor |
|---|---|---|---|
| down, MB/s | 4056 | 844 | 1271 |
| processor for 100 MB down, ms | 25 | 118 | 78 |
| up, MB/s | 5128 | 1174 | |
| down beside 500 quiet connections, MB/s | 4013 | 94 | |
| memory of a quiet connection, KB | 1.9 | 128 | 17 to 23 |
| a byte there and back beside 8 downloads, µs | 263 | 964 | 932 |

Up through a tunnel on a line of 100 Mbit/s and 100 ms, in MB/s: 3.8 where nothing is lost (Linux's own TCP 3.5), 3.25 with
0.5 % lost (0.25 to 0.6), 2.1 with 2 % (0.11), 0.8 to 1.1 with 5 % (0.05). `service/tests/stack.sh` measures all of this.

### Against the Go core it replaced

0.9.7.1 and its Go core (WireGuard: 0.9.7's) on one machine (i7-13650HX): client and server in network namespaces,
pinned to its fast cores, the middle of five runs. The ceiling of a machine, not of an internet line.

| | Rust MB/s | Go MB/s | Rust CPU ms per 100 MB | Go CPU ms per 100 MB |
|---|---|---|---|---|
| WireGuard, down | 731 | 497 | 126 | 774 |
| WireGuard, up | 1034 | 951 | 177 | 390 |
| VMess TCP, down | 1863 | 1449 | 40 | 70 |
| VMess TCP, up | 1876 | 1575 | 36 | 56 |
| VMess WebSocket, down | 1338 | 1455 | 59 | 72 |
| VMess WebSocket, up | 1207 | 1342 | 53 | 72 |
| VMess gRPC, down | 1068 | 785 | 94 | 227 |
| VMess gRPC, up | 829 | 785 | 118 | 185 |
| VMess TCP, 8 downloads (one run) | 3893 | 3355 | 56 | 132 |
| Trojan TLS, down | 1700 | 1015 | 46 | 104 |
| Trojan TLS, up | 2406 | 1477 | 37 | 68 |
| Trojan WebSocket, down | 961 | 515 | 78 | 186 |
| Trojan WebSocket, up | 1959 | 1373 | 40 | 74 |
| Trojan gRPC, down | 1523 | 921 | 58 | 216 |
| Trojan gRPC, up | 1373 | 855 | 70 | 208 |
| Trojan TLS, 8 downloads (one run) | 3330 | 2687 | 80 | 178 |
| VLESS Vision in REALITY, down | 1517 | 1535 | 44 | 102 |
| VLESS Vision in REALITY, up | 1526 | 261 | 24 | 460 |
| VLESS Vision in REALITY, 8 downloads (one run) | 2102 | 1388 | 79 | 225 |
| VLESS XHTTP stream-up with its encryption, down | 697 | 791 | 86 | 130 |
| VLESS XHTTP stream-up with its encryption, up | 1230 | 480 | 42 | 235 |
| the same, 8 downloads | 3198 | 2677 | 72 | 170 |
| VLESS XHTTP packet-up over HTTP/2, down | 660 | 561 | 99 | 114 |
| the same, 8 downloads (one run) | 1807 | 2257 | 98 | 182 |
| VLESS WebSocket, down | 900 | 534 | 78 | 180 |
| VLESS WebSocket, up | 994 | 1337 | 42 | 58 |
| the same, 8 downloads | 2819 | 2318 | 75 | 228 |

Trojan: 0.9.8 against the Go core before it lost Trojan, both with Xray as the server. VLESS: 0.9.9 against 0.9.8's Go
core, the same way; XHTTP and WebSocket the middle of three runs of each in turn. packet-up sends 31 MB/s up with
either: Xray's own pace, a POST of 1 MB every 30 ms. VMess in TLS seals its data twice since 0.9.9 (Go's numbers are from
before): Xray's servers refuse it otherwise since 26.11.

Psiphon, its Go client against ours (9.9.38), both with Psiphon's own server: a download without a delay in MB/s, then with
one of 100 ms, where the round trips count:

| | Rust | Go | Rust, 100 ms | Go, 100 ms |
|---|---|---|---|---|
| OSSH (ours in ChaCha20, which hides the lengths) | 399 | 463 | 3.5 to 4.9 | 0.7 |
| SSH | 922 | 364 | | |
| TLS-OSSH | 739 | 341 | | |
| Shadowsocks-OSSH | 562 | 234 | | |
| QUIC-OSSH | 287 | 173 | | |
| meek over HTTP | 80 | 3.6 | 4.3 | 0.4 |
| meek over HTTPS | 63 | 3.3 | | |

Connecting takes 0.6 s against 1 s there, a request over meek 230 ms against 440 to 546. Through the CDN on a filtered line
(FRONTED-MEEK-CDN-OSSH, 2026-12-23): connected in 1.1 to 1.8 s against 15 to 24.5 s, 0.68 MB/s down against 0.07.

Tor beside its official client, on one line (2026-12-23): from nothing 21.7 s against 37.9 s, again 2.0 s against 3.8 s, the
same speeds. Memory there (2026-12-24), of its own: 15 MB, the exits' countries included; the official one 14 to 20 by its
build, and 49 with its tables of countries. With a round trip of 100 ms, on a Tor network of the
tests' own: 3 to 4.3 MB/s with either, a TLS page in 440 ms against 618. Its processor takes about as much as the official one's
at the speeds Tor has (104 ms against 90 for a MB, on slow cores), 1.6 to 1.9 times as much at 25 MB/s.

Memory while connected over WireGuard: 13 MB against 183 MB. With VMess over WebSocket and 200 connections
open and quiet, then closed, twice: 38 then 20 MB, 21 then 17 MB (0.9.7.1: 84, 84, 151, 151). To measure:
`service/tests/vmess.sh` (`PROXY=trojan` or `vless`, `MEMORY=1`) and `service/tests/wg.sh`, with
`SERVICE_BIN=target/release/jiyu-service`. The Go core of these numbers is gone; the protocols that came after it
(Hysteria, TUIC, Shadowsocks and the others) were not timed.

## Build and run

Needs Rust (stable), `protoc` with its own `.proto` files and fontconfig's headers (Ubuntu's `protobuf-compiler`,
`libprotobuf-dev` and `libfontconfig-dev`), and three public files that are not in git:

- `net/src/psiphon/server_list`, Psiphon's servers: `curl -fL -o net/src/psiphon/server_list https://s3.amazonaws.com//psiphon/web/mjr4-p23r-puwl/server_list_compressed`
- `net/src/psiphon/tactics`, what they say of a network: `psiphon/tactics.json` in the data folder of a Jiyu that has connected, as zlib
- `net/src/tor/built_in`, the bridges Tor Browser has, one on a line: `https://bridges.torproject.org/moat/circumvention/builtin`

Which country a Tor exit is in, `vendor/tor-geoip/src/countries`, is from the [IPFire Location database](https://location.ipfire.org/),
under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/).

On Linux it connects through its own VPN service, JiyuAdminBG on port
18030, beside Hiddify's. `packaging/build-deb.sh` builds the `.deb`, whose install sets the service up (apt asks for the
password); without it, Jiyu asks for the password at the first connect.

```bash
cargo build --release
./target/release/jiyu
```

GitHub builds the `.deb` and the APK too: **Actions > Build > Run workflow**, or a tag such as `v1.0.0`. Both are then under
the run's Artifacts for 14 days (`.github/workflows/build.yml`).

## Authors

XD and Claude.
