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
- VLESS after Xray: the Vision flow, REALITY (with ML-DSA-65), its own encryption (ML-KEM-768), XHTTP in every
  mode over HTTP/1.1, 2 and 3
- VMess, Trojan and VLESS over TCP, WebSocket (early data as Xray's or sing-box's), HTTPUpgrade, gRPC and XHTTP, in
  TLS (with ECH), REALITY or neither; Argo; MHR
- DNS over UDP, TCP, TLS, QUIC, HTTPS and HTTP/3

Still Go's: Hysteria, Psiphon, OpenVPN, AmneziaWG, chains, the proxy modes, rules by process or port, and
reading links and subscriptions, but for their Trojans and VLESSes: those are read here (`src/own.rs`), as the Go
core does not know either. One with what is not here yet (a chain, a proxy mode, finalmask, mKCP) is refused with
its reason.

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

Memory while connected over WireGuard: 13 MB against 183 MB. With VMess over WebSocket and 200 connections
open and quiet, then closed, twice: 38 then 20 MB, 21 then 17 MB (0.9.7.1: 84, 84, 151, 151). Not compared
yet: upstream sing-box itself, and the Go core's memory with the other protocols. To measure:
`service/tests/vmess.sh` (`PROXY=trojan` or `vless`, `MEMORY=1`) and `service/tests/wg.sh`, with `go` for the Go core
(for Trojan and VLESS an older version's, in `CORE` and `SERVICE_BIN`), and `SERVICE_BIN=target/release/jiyu-service`.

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
