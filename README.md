# Jiyu

A VPN client in Rust: its UI ([Slint](https://slint.dev)), its VPN service, and an engine that is taking
over from a Go core (hiddify-core, a sing-box fork) protocol by protocol. What the engine does not run
yet goes to the Go core over its gRPC API (`proto/`). 1.0.0 will be the version that needs no Go.

For now: Linux; profiles of every kind the core reads (subscription links, share links, sing-box,
Clash, WireGuard and OpenVPN configs); the General, DNS, Routing (LAN and Iran direct, with
Chocolate4U's rule-sets downloaded by the app), UDP noise and MHR settings. A profile's configs are listed
one by one, as in v2rayNG: one is picked, edited on its own page, and only it runs when connected.
Subscriptions show their traffic and days left, and download with their own user agent through
Direct, Fragment, WARP or MHR (the route needs a core with FetchUrl's route field).

## The engine

In `service/src/wg/` and the crate `net/`. On Linux, in VPN mode, these run with no Go:

- WireGuard, WARP (WireGuard, or MASQUE over HTTP/2 and HTTP/3), Proton (UDP, TCP, Stealth)
- VMess and Trojan over TCP, WebSocket, HTTPUpgrade and gRPC, in TLS (with ECH) or not; Argo; MHR
- DNS over UDP, TCP, TLS, QUIC, HTTPS and HTTP/3

Still Go's: VLESS, Hysteria, Psiphon, OpenVPN, AmneziaWG, REALITY, chains, the proxy modes, rules by process
or port, and reading links and subscriptions, but for their Trojans: those are read here (`src/trojan.rs`), as
the Go core does not know Trojan at all. A Trojan with what is not here yet (a chain, a proxy mode, multiplex,
REALITY, XHTTP, a pinned certificate) is refused with its reason.

How it stays light: WireGuard's packets go in batches (the TUN's and UDP's segmentation offloads); one
thread does the work and another comes only once it is full; the apps' TCP reaches a proxy over the
loopback, past the TUN; a connection holds a buffer only while there is something in it (`net/src/pool.rs`),
and what ended ones leave goes back to the system.

### Against the Go core

0.9.7.1 and its Go core (WireGuard: 0.9.7's) on one machine (i7-13650HX): client and server in network namespaces,
pinned to its fast cores, the middle of five runs. The ceiling of a machine, not of an internet line.

| | Rust MB/s | Go MB/s | Rust CPU ms per 100 MB | Go CPU ms per 100 MB |
|---|---|---|---|---|
| WireGuard, down | 731 | 497 | 126 | 774 |
| WireGuard, up | 1034 | 951 | 177 | 390 |
| VMess TCP, down | 1863 | 1449 | 40 | 70 |
| VMess TCP, up | 1876 | 1575 | 36 | 56 |
| VMess WebSocket, down | 2104 | 1455 | 41 | 72 |
| VMess WebSocket, up | 1268 | 1342 | 41 | 72 |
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

Trojan: 0.9.8 against the Go core before it lost Trojan, both with Xray as the server.

Memory while connected over WireGuard: 13 MB against 183 MB. With VMess over WebSocket and 200 connections
open and quiet, then closed, twice: 38 then 20 MB, 21 then 17 MB (0.9.7.1: 84, 84, 151, 151). Not compared
yet: upstream sing-box itself, and the Go core's memory with the other protocols. To measure:
`service/tests/vmess.sh` (`PROXY=trojan`, `MEMORY=1`) and `service/tests/wg.sh`, with `go` for the Go core
(not Trojan), and `SERVICE_BIN=target/release/jiyu-service`.

## Build and run

Needs Rust (stable) and `protoc`. On Linux it runs its own core, installed at `/opt/jiyu/JiyuCli` (or
the path in `JIYU_CORE`), and connects through its own VPN service, JiyuAdminBG on port 18030, beside
Hiddify's. `packaging/build-deb.sh` builds that core (`make linux-amd64 SERVICE_TITLE=Jiyu SERVICE_PORT=18030`, which names it `JiyuCli` with `lib/jiyu-core.so`
in hiddify-core) and the `.deb`, whose install sets the service up (apt asks for the password); without it,
Jiyu asks for the password at the first connect.

```bash
cargo build --release
./target/release/jiyu
```
