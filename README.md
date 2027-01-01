# Jiyu

A VPN client in Rust: its UI ([Slint](https://slint.dev)), its VPN service and its engine, with every protocol.

The [Android ARM64 app](android/README.md) has its own Slint UI and an Android
VpnService using the shared Rust engine. Build it with `./android/build.sh`.

Windows (10 from version 2004, and 11, x64) has the Linux app itself, with its service and engine. `packaging/build-windows.sh` builds its installer on Linux.
Windows asks for an administrator once, at the install: the VPN service starts with the computer from then on, and the app needs none.

Linux and Android take the same profiles (subscription links, share links, sing-box, Xray,
Clash, WireGuard and OpenVPN configs); the General, DNS, Routing (LAN and Iran direct, with
Chocolate4U's rule-sets downloaded by the app), UDP noise and MHR settings. A profile's configs are listed
one by one, as in v2rayNG: one is picked, edited on its own page (a field for each of its protocol's options, the
transport's, TLS's and AmneziaWG's), and only it runs when connected.
Subscriptions show their traffic and days left, and download as the app the user picks (Jiyu, v2rayNG, v2rayN, Hiddify, sing-box, or any
user agent), as panels answer each another way, through
Direct, Proxy, Fragment, WARP, Tor, DNSTT or MHR. Argo's and Psiphon's server lists and Proton's API take the same routes: Tor's
goes by the settings of its page, DNSTT's by the tunnel picked on its own, and Proxy through Jiyu's own connection, a built-in profile's too,
only while that is on.

The window and the logo take the system's theme and colour, or those picked in Settings > General: black and white, or one of nine.

Settings > DNS has a Hosts table: a name (or `*.name`, for all under it) and the address to use for it, before any DNS server is asked.
Settings > Net tools asks a DNS server of your choice for a domain, opens a TCP connection, shows what a site answers over HTTP, or pings,
directly or through the connection that runs. Its CDN scanner tries some 3,300 well known sites behind Cloudflare, Fastly and Akamai and lists
on which addresses, and which of six ports, your network lets you reach them. The switch BBR in Settings > Inbound (on) keeps TCP from slowing down when packets are lost;
that is of what your device sends, as the speed of a download is the server's to choose. It is not shown where the system has no BBR. Fewer
ACKs beside it (on) lets a download use much less of your upload, in every protocol, which makes it faster on lines such as ADSL. With Ctrl+C and Ctrl+V a config is copied and added.

On Linux a program, such as an AI agent, can test any protocol (MHR only with a server of yours) by itself: `jiyu open` gives it a tunnel of its own as a proxy on
127.0.0.1, beside your connection, and writes what happens in it as JSON. It needs the password you set in Settings > Inbound, good for an
hour, and sees no key and no account. `jiyu --help` says how.

## Benchmarks

Jiyu 1.0.0 beside the latest release of each core, 40 protocols, 563 runs, 2026-12-27. In how many protocols Jiyu is the better one:

| Jiyu is better than | Mode | Download | Upload | CPU, down | CPU, up | Peak memory | Ping added |
|---|---|---:|---:|---:|---:|---:|---:|
| Xray | VPN | 10 of 23 | 19 of 23 (1 even) | 23 of 23 | 23 of 23 | 23 of 23 | 1 of 23 |
| Xray | Proxy | 1 of 23 | 5 of 23 | 23 of 23 | 23 of 23 | 23 of 23 | 1 of 23 |
| sing-box | VPN | 13 of 25 (1 even) | 12 of 25 (1 even) | 21 of 25 | 21 of 25 | 25 of 25 | 1 of 25 |
| sing-box | Proxy | 6 of 25 (1 even) | 8 of 25 (1 even) | 22 of 25 | 22 of 25 | 25 of 25 | 1 of 25 |
| Proton | VPN | 2 of 3 | 3 of 3 | 3 of 3 | 3 of 3 | 2 of 3 | 0 of 3 |
| wireguard-go | VPN | 0 of 1 | 1 of 1 | 1 of 1 | 1 of 1 | 1 of 1 | 0 of 1 |
| Psiphon | Proxy | 6 of 7 | 6 of 7 | 7 of 7 | 7 of 7 | 0 of 7 | 2 of 7 |

Jiyu's strong side is what it costs: processor time and memory. Its weak sides are plain too: in proxy mode its download is mostly slower, it adds about 0.45 ms to a ping, and ShadowTLS is slow. These are the ceilings of a machine, not of an internet line.

### Against Xray 26.12.22

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/bench/xray-dark.svg">
  <img alt="Processor time for 1 GB, Jiyu and Xray" src="assets/bench/xray-light.svg" width="860">
</picture>

**VPN (TUN) mode, 23 protocols**

Each cell: **Jiyu / Xray**, the better one in bold.

| Protocol | Download<br>Gbit/s | Upload<br>Gbit/s | CPU, down<br>s per GB | CPU, up<br>s per GB | Peak memory<br>MB | Memory, 200 conns<br>MB | Ping added<br>ms | New connection<br>at 50 ms RTT, ms |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| SOCKS5 | 61.7 / **62.4** | **78.7** / 62.9 | **0.34** / 0.58 | **0.29** / 0.43 | **17** / 50 | **19** / 46 | 0.44 / **0.04** | 254 / 254 |
| HTTP | 57.1 / **63.3** | **79.8** / 62.7 | **0.36** / 0.58 | **0.28** / 0.43 | **16** / 51 | **19** / 49 | 0.44 / **0.04** | 153 / 153 |
| Shadowsocks AES-128-GCM | 38.4 / **39.8** | **40.4** / 30.2 | **0.47** / 0.88 | **0.42** / 0.92 | **18** / 58 | **28** / 59 | 0.45 / **0.04** | 104 / **103** |
| Shadowsocks ChaCha20 | 23.1 / **27.7** | 22.8 / 22.8 | **0.84** / 1.26 | **0.88** / 1.20 | **18** / 59 | **28** / 61 | 0.45 / **0.04** | 103 / 103 |
| Shadowsocks 2022 (AES-128) | 42.4 / **45.9** | **37.5** / 30.5 | **0.42** / 0.70 | **0.50** / 0.82 | **17** / 59 | **28** / 66 | 0.45 / **0.04** | 103 / 103 |
| VMess TCP | 31.3 / **40.7** | **45.4** / 40.6 | **0.65** / 0.81 | **0.47** / 0.84 | **18** / 57 | **20** / 58 | 0.45 / **0.04** | 103 / 103 |
| VMess WS TLS | 18.8 / **20.4** | **26.8** / 20.0 | **0.95** / 1.82 | **0.64** / 1.58 | **21** / 62 | **25** / 78 | 0.46 / **0.07** | **207** / 208 |
| VMess gRPC TLS | **13.8** / 11.3 | **20.3** / 12.0 | **1.01** / 2.94 | **0.83** / 1.71 | **46** / 63 | **46** / 70 | 0.48 / **0.06** | 54 / **53** |
| VMess TCP + Mux.Cool | 14.7 / **41.3** | 19.8 / **41.7** | **0.44** / 0.80 | **0.40** / 0.84 | **24** / 58 | **23** / 58 | 0.45 / **0.04** | **53** / 103 |
| VMess mKCP | **0.9** / 0.7 | **1.2** / 0.2 | **3.36** / 15.78 | **3.56** / 25.80 | **43** / 133 | **48** / 151 | **50.15** / 102.11 | 153 / **102** |
| Trojan TLS | **35.9** / 31.4 | **42.3** / 37.7 | **0.52** / 1.25 | **0.50** / 1.03 | **19** / 62 | **23** / 71 | 0.45 / **0.09** | **157** / 158 |
| Trojan WS TLS | **26.8** / 21.3 | **36.3** / 24.8 | **0.66** / 1.88 | **0.56** / 1.44 | **20** / 66 | **25** / 74 | 0.46 / **0.09** | **208** / 209 |
| Trojan gRPC TLS | **15.4** / 14.2 | **21.7** / 13.8 | **0.66** / 1.82 | **0.71** / 1.36 | **43** / 197 | **39** / 71 | 0.48 / **0.06** | 53 / 53 |
| VLESS TLS | **33.3** / 32.0 | **33.5** / 31.4 | **0.52** / 1.22 | **0.48** / 0.89 | **20** / 60 | **24** / 70 | 0.45 / **0.06** | **156** / 157 |
| VLESS Vision REALITY | 40.2 / **41.1** | 34.4 / **42.4** | **0.39** / 0.82 | **0.32** / 0.64 | **18** / 55 | **23** / 61 | 0.44 / **0.08** | **213** / 215 |
| VLESS WS TLS | **25.3** / 21.3 | **25.3** / 15.7 | **0.63** / 1.90 | **0.53** / 0.99 | **20** / 64 | **25** / 75 | 0.46 / **0.08** | 209 / 209 |
| VLESS HTTPUpgrade TLS | **34.8** / 31.6 | **33.4** / 31.5 | **0.51** / 1.21 | **0.49** / 0.89 | **20** / 60 | **24** / 73 | 0.46 / **0.05** | **258** / 259 |
| VLESS gRPC TLS | **15.8** / 14.2 | **20.3** / 13.7 | **0.66** / 1.86 | **0.83** / 1.20 | **44** / 136 | **44** / 67 | 0.48 / **0.06** | 53 / 53 |
| VLESS XHTTP stream-up | 13.9 / **17.4** | **24.0** / 16.7 | **0.75** / 1.84 | **0.77** / 1.97 | **24** / 62 | **25** / 68 | 0.46 / **0.05** | 53 / 53 |
| VLESS XHTTP packet-up | 13.4 / **17.5** | 1.0 / **1.1** | **0.77** / 1.80 | **2.50** / 6.46 | **37** / 80 | **34** / 76 | 31.43 / **30.65** | 53 / 53 |
| VLESS Encryption (ML-KEM-768) | **36.0** / 30.6 | **31.1** / 30.1 | **0.47** / 1.27 | **0.52** / 0.82 | **18** / 56 | **21** / 55 | 0.45 / **0.09** | 104 / 104 |
| Hysteria 2 | 4.4 / **5.3** | **6.5** / 5.8 | **1.67** / 4.21 | **1.38** / 2.81 | **49** / 59 | **46** / 56 | 0.46 / **0.07** | **52** / 53 |
| WireGuard (UDP) | 4.0 / **5.7** | **8.6** / 2.6 | **1.56** / 4.56 | **1.68** / 9.32 | **16** / 152 | **15** / 152 | 0.44 / **0.05** | **102** / 103 |

<details><summary><b>Proxy (SOCKS) mode, 23 protocols</b></summary>

Each cell: **Jiyu / Xray**, the better one in bold.

| Protocol | Download<br>Gbit/s | Upload<br>Gbit/s | CPU, down<br>s per GB | CPU, up<br>s per GB | Peak memory<br>MB | Memory, 200 conns<br>MB | Ping added<br>ms | New connection<br>at 50 ms RTT, ms |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| SOCKS5 | 23.0 / **67.9** | 31.3 / **88.6** | **0.35** / 0.50 | **0.26** / 0.36 | **16** / 42 | **22** / 46 | 0.43 / **0.04** | 255 / 255 |
| HTTP | 22.8 / **67.9** | 31.5 / **88.4** | **0.35** / 0.51 | **0.25** / 0.35 | **16** / 42 | **22** / 48 | 0.43 / **0.04** | 153 / 153 |
| Shadowsocks AES-128-GCM | 18.1 / **43.5** | 19.3 / **31.5** | **0.44** / 0.75 | **0.42** / 0.67 | **17** / 43 | **32** / 48 | 0.43 / **0.04** | **103** / 104 |
| Shadowsocks ChaCha20 | 10.3 / **28.7** | 10.2 / **22.6** | **0.78** / 1.13 | **0.78** / 1.02 | **17** / 43 | **32** / 48 | 0.43 / **0.04** | **103** / 104 |
| Shadowsocks 2022 (AES-128) | 18.1 / **48.6** | 19.2 / **34.0** | **0.44** / 0.59 | **0.42** / 0.61 | **18** / 46 | **32** / 56 | 0.43 / **0.04** | **103** / 104 |
| VMess TCP | 19.6 / **42.3** | 20.3 / **42.6** | **0.41** / 0.64 | **0.39** / 0.75 | **18** / 43 | **23** / 51 | 0.43 / **0.04** | 103 / 103 |
| VMess WS TLS | 12.2 / **21.4** | 14.3 / **19.6** | **0.65** / 1.51 | **0.56** / 1.43 | **20** / 53 | **28** / 76 | 0.44 / **0.04** | **207** / 209 |
| VMess gRPC TLS | 10.1 / **11.6** | 10.4 / **11.8** | **0.80** / 2.75 | **0.77** / 1.54 | **45** / 53 | **43** / 56 | 0.47 / **0.06** | **53** / 54 |
| VMess TCP + Mux.Cool | 14.9 / **44.0** | 17.1 / **42.8** | **0.54** / 0.63 | **0.47** / 0.74 | **25** / 43 | **25** / 50 | 0.45 / **0.04** | **53** / 104 |
| VMess mKCP | **0.9** / 0.7 | **1.0** / 0.2 | **3.31** / 17.08 | **3.94** / 23.61 | **41** / 135 | **49** / 154 | **50.07** / 102.07 | 153 / **102** |
| Trojan TLS | 16.4 / **34.5** | 20.1 / **37.9** | **0.49** / 0.96 | **0.40** / 0.86 | **20** / 50 | **27** / 69 | 0.44 / **0.08** | **157** / 159 |
| Trojan WS TLS | 14.9 / **24.0** | 17.2 / **24.4** | **0.54** / 1.38 | **0.46** / 1.29 | **20** / 51 | **28** / 72 | 0.45 / **0.08** | **208** / 210 |
| Trojan gRPC TLS | 11.7 / **14.6** | 12.4 / **15.3** | **0.68** / 1.61 | **0.64** / 1.14 | **45** / 407 | **42** / 62 | 0.47 / **0.06** | 53 / 53 |
| VLESS TLS | 17.0 / **33.7** | 19.5 / **32.9** | **0.47** / 0.99 | **0.41** / 0.68 | **19** / 50 | **26** / 71 | 0.43 / **0.07** | **157** / 159 |
| VLESS Vision REALITY | 21.2 / **41.7** | 15.7 / **39.5** | **0.38** / 0.51 | **0.51** / 0.68 | **18** / 43 | **27** / 61 | 0.44 / **0.07** | **213** / 215 |
| VLESS WS TLS | 15.2 / **24.1** | **17.2** / 15.7 | **0.53** / 1.38 | **0.46** / 0.82 | **20** / 51 | **28** / 75 | 0.45 / **0.07** | **208** / 209 |
| VLESS HTTPUpgrade TLS | 16.5 / **33.8** | 19.2 / **32.3** | **0.48** / 0.98 | **0.42** / 0.71 | **19** / 51 | **27** / 72 | 0.43 / **0.07** | **258** / 260 |
| VLESS gRPC TLS | 12.1 / **14.6** | 12.5 / **14.8** | **0.66** / 1.69 | **0.64** / 1.06 | **45** / 334 | **42** / 60 | 0.47 / **0.06** | 53 / 53 |
| VLESS XHTTP stream-up | 11.5 / **17.8** | **13.8** / 13.7 | **0.69** / 1.66 | **0.58** / 1.92 | **42** / 50 | **33** / 61 | 0.46 / **0.05** | **53** / 54 |
| VLESS XHTTP packet-up | 11.6 / **17.3** | 1.0 / **1.1** | **0.69** / 1.53 | **2.54** / 6.04 | **43** / 71 | **39** / 74 | 31.44 / **30.73** | 54 / 54 |
| VLESS Encryption (ML-KEM-768) | 18.7 / **33.8** | 18.6 / **32.1** | **0.43** / 0.97 | **0.43** / 0.65 | **19** / 42 | **24** / 55 | 0.44 / **0.07** | **104** / 105 |
| Hysteria 2 | 4.9 / **5.4** | **5.9** / 5.7 | **1.04** / 3.85 | **1.36** / 2.86 | **40** / 46 | **39** / 50 | 0.46 / **0.07** | **52** / 53 |
| WireGuard (UDP) | 4.0 / **5.7** | **2.9** / 2.5 | **1.96** / 4.50 | **2.71** / 9.42 | **59** / 151 | **29** / 151 | 0.45 / **0.05** | **103** / 104 |

</details>

### Against sing-box 1.14.11

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/bench/sing-box-dark.svg">
  <img alt="Processor time for 1 GB, Jiyu and sing-box" src="assets/bench/sing-box-light.svg" width="860">
</picture>

**VPN (TUN) mode, 25 protocols**

Each cell: **Jiyu / sing-box**, the better one in bold.

| Protocol | Download<br>Gbit/s | Upload<br>Gbit/s | CPU, down<br>s per GB | CPU, up<br>s per GB | Peak memory<br>MB | Memory, 200 conns<br>MB | Ping added<br>ms | New connection<br>at 50 ms RTT, ms |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| SOCKS5 | 61.7 / **75.0** | 78.7 / **104.7** | 0.34 / **0.08** | 0.29 / **0.21** | **17** / 55 | **19** / 58 | 0.44 / **0.05** | **254** / 255 |
| HTTP | 57.1 / **73.9** | 79.8 / **103.4** | 0.36 / **0.08** | 0.28 / **0.21** | **16** / 56 | **19** / 59 | 0.44 / **0.05** | 153 / 153 |
| Shadowsocks AES-128-GCM | **38.4** / 33.8 | **40.4** / 38.2 | **0.47** / 0.96 | **0.42** / 0.70 | **18** / 58 | **28** / 60 | 0.45 / **0.09** | 104 / **103** |
| Shadowsocks ChaCha20 | 23.1 / **23.2** | 22.8 / **25.9** | **0.84** / 1.39 | **0.88** / 1.07 | **18** / 58 | **28** / 59 | 0.45 / **0.10** | **103** / 104 |
| Shadowsocks 2022 (AES-128) | 42.4 / **45.7** | 37.5 / **42.8** | **0.42** / 0.63 | **0.50** / 0.67 | **17** / 59 | **28** / 66 | 0.45 / **0.09** | 103 / 103 |
| VMess TCP | **31.3** / 27.2 | **45.4** / 39.5 | **0.65** / 1.21 | **0.47** / 0.82 | **18** / 59 | **20** / 66 | 0.45 / **0.10** | **103** / 104 |
| VMess WS TLS | 18.8 / **19.8** | **26.8** / 25.0 | **0.95** / 1.61 | **0.64** / 1.19 | **21** / 63 | **25** / 82 | 0.46 / **0.10** | **207** / 208 |
| VMess gRPC TLS | **13.8** / 3.9 | **20.3** / 9.3 | **1.01** / 4.90 | **0.83** / 1.73 | **46** / 117 | **46** / 77 | 0.48 / **0.13** | 54 / **53** |
| Trojan TLS | **35.9** / 27.9 | 42.3 / **43.0** | **0.52** / 1.17 | **0.50** / 0.77 | **19** / 65 | **23** / 76 | 0.45 / **0.10** | **157** / 158 |
| Trojan WS TLS | **26.8** / 18.8 | 36.3 / **36.8** | **0.66** / 1.74 | **0.56** / 0.89 | **20** / 62 | **25** / 78 | 0.46 / **0.10** | **208** / 210 |
| Trojan gRPC TLS | **15.4** / 3.9 | **21.7** / 8.4 | **0.66** / 6.27 | **0.71** / 1.93 | **43** / 118 | **39** / 99 | 0.48 / **0.06** | 53 / 53 |
| VLESS TLS | **33.3** / 26.6 | 33.5 / **34.9** | **0.52** / 1.24 | **0.48** / 0.63 | **20** / 65 | **24** / 75 | 0.45 / **0.09** | **156** / 159 |
| VLESS Vision REALITY | **40.2** / 40.0 | **34.4** / 27.1 | **0.39** / 0.70 | **0.32** / 0.84 | **18** / 60 | **23** / 77 | 0.44 / **0.09** | **213** / 215 |
| VLESS WS TLS | **25.3** / 17.0 | 25.3 / **30.7** | **0.63** / 1.91 | **0.53** / 0.76 | **20** / 62 | **25** / 77 | 0.46 / **0.09** | 209 / 209 |
| VLESS HTTPUpgrade TLS | **34.8** / 25.2 | 33.4 / **33.7** | **0.51** / 1.31 | **0.49** / 0.66 | **20** / 66 | **24** / 77 | 0.46 / **0.09** | 258 / **210** |
| VLESS gRPC TLS | **15.8** / 3.9 | **20.3** / 8.7 | **0.66** / 6.43 | **0.83** / 1.88 | **44** / 118 | **44** / 89 | 0.48 / **0.13** | 53 / 53 |
| Hysteria 1 (set to 2 Gbit/s) | 2.0 / 2.0 | **2.0** / 1.9 | **2.05** / 6.44 | **1.85** / 4.21 | **40** / 62 | **40** / 64 | 0.46 / **0.14** | **52** / 53 |
| Hysteria 2 | 4.4 / **6.6** | 6.5 / **6.7** | **1.67** / 3.75 | **1.38** / 2.27 | **49** / 64 | **46** / 67 | 0.46 / **0.14** | **52** / 53 |
| TUIC | **7.6** / 6.8 | 6.7 / 6.7 | **0.98** / 3.72 | **1.35** / 2.29 | **24** / 63 | **23** / 65 | 0.45 / **0.14** | 53 / 53 |
| AnyTLS | 35.6 / **39.1** | **41.1** / 38.0 | **0.53** / 0.84 | **0.49** / 0.87 | **20** / 63 | **24** / 80 | 0.45 / **0.11** | 156 / **52** |
| ShadowTLS v3 | 3.4 / **16.4** | 6.8 / **19.8** | 2.59 / **1.99** | 2.56 / **1.43** | **20** / 62 | **41** / 69 | 0.89 / **0.09** | **158** / 159 |
| Naive | 10.7 / **12.1** | **15.7** / 11.0 | **0.58** / 1.05 | **0.53** / 1.08 | **20** / 67 | **23** / 72 | **0.45** / 1.71 | **52** / 54 |
| SSH | **14.1** / 12.9 | **15.7** / 13.0 | **0.44** / 1.74 | **0.49** / 0.93 | **22** / 63 | **21** / 69 | 0.44 / **0.11** | **102** / 103 |
| WireGuard (UDP) | 4.0 / **4.2** | **8.6** / 7.4 | **1.56** / 6.79 | **1.68** / 2.94 | **16** / 252 | **15** / 252 | 0.44 / **0.05** | **102** / 103 |
| OpenVPN (UDP) | 2.1 / **2.3** | 1.1 / **1.5** | 5.96 / **5.76** | 7.53 / **6.92** | **52** / 70 | **26** / 70 | 0.88 / **0.04** | 103 / **102** |

<details><summary><b>Proxy (SOCKS) mode, 25 protocols</b></summary>

Each cell: **Jiyu / sing-box**, the better one in bold.

| Protocol | Download<br>Gbit/s | Upload<br>Gbit/s | CPU, down<br>s per GB | CPU, up<br>s per GB | Peak memory<br>MB | Memory, 200 conns<br>MB | Ping added<br>ms | New connection<br>at 50 ms RTT, ms |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| SOCKS5 | 23.0 / **94.5** | 31.3 / **80.4** | 0.35 / **0.14** | 0.26 / **0.05** | **16** / 52 | **22** / 56 | 0.43 / **0.04** | 255 / 255 |
| HTTP | 22.8 / **82.2** | 31.5 / **80.6** | 0.35 / **0.07** | 0.25 / **0.05** | **16** / 52 | **22** / 56 | 0.43 / **0.04** | 153 / 153 |
| Shadowsocks AES-128-GCM | 18.1 / **38.9** | 19.3 / **39.7** | **0.44** / 0.84 | **0.42** / 0.60 | **17** / 56 | **32** / 59 | 0.43 / **0.04** | **103** / 104 |
| Shadowsocks ChaCha20 | 10.3 / **26.2** | 10.2 / **26.7** | **0.78** / 1.21 | **0.78** / 0.94 | **17** / 56 | **32** / 58 | 0.43 / **0.04** | **103** / 104 |
| Shadowsocks 2022 (AES-128) | 18.1 / **51.7** | 19.2 / **44.2** | **0.44** / 0.51 | **0.42** / 0.58 | **18** / 56 | **32** / 63 | 0.43 / **0.04** | **103** / 104 |
| VMess TCP | 19.6 / **31.8** | 20.3 / **41.5** | **0.41** / 1.03 | **0.39** / 0.73 | **18** / 57 | **23** / 65 | 0.43 / **0.04** | **103** / 104 |
| VMess WS TLS | 12.2 / **21.1** | 14.3 / **25.9** | **0.65** / 1.46 | **0.56** / 1.06 | **20** / 61 | **28** / 78 | 0.44 / **0.06** | **207** / 209 |
| VMess gRPC TLS | **10.1** / 4.5 | **10.4** / 10.0 | **0.80** / 4.22 | **0.77** / 1.61 | **45** / 112 | **43** / 76 | 0.47 / **0.05** | **53** / 54 |
| Trojan TLS | 16.4 / **34.3** | 20.1 / **44.9** | **0.49** / 0.97 | **0.40** / 0.70 | **20** / 64 | **27** / 75 | 0.44 / **0.09** | **157** / 158 |
| Trojan WS TLS | 14.9 / **23.8** | 17.2 / **40.4** | **0.54** / 1.39 | **0.46** / 0.79 | **20** / 59 | **28** / 77 | 0.45 / **0.09** | **208** / 209 |
| Trojan gRPC TLS | **11.7** / 4.7 | **12.4** / 9.6 | **0.68** / 5.03 | **0.64** / 1.69 | **45** / 115 | **42** / 74 | 0.47 / **0.05** | 53 / 53 |
| VLESS TLS | 17.0 / **33.9** | 19.5 / **35.9** | **0.47** / 0.99 | **0.41** / 0.58 | **19** / 63 | **26** / 74 | 0.43 / **0.06** | **157** / 159 |
| VLESS Vision REALITY | 21.2 / **41.8** | 15.7 / **39.6** | **0.38** / 0.66 | **0.51** / 0.65 | **18** / 58 | **27** / 77 | 0.44 / **0.07** | **213** / 215 |
| VLESS WS TLS | 15.2 / **24.3** | 17.2 / **32.1** | **0.53** / 1.36 | **0.46** / 0.69 | **20** / 60 | **28** / 77 | 0.45 / **0.04** | **208** / 209 |
| VLESS HTTPUpgrade TLS | 16.5 / **33.1** | 19.2 / **35.2** | **0.48** / 1.00 | **0.42** / 0.59 | **19** / 64 | **27** / 77 | 0.43 / **0.04** | 258 / **209** |
| VLESS gRPC TLS | **12.1** / 4.8 | **12.5** / 9.7 | **0.66** / 4.94 | **0.64** / 1.66 | **45** / 114 | **42** / 100 | 0.47 / **0.05** | 53 / 53 |
| Hysteria 1 (set to 2 Gbit/s) | 2.0 / 2.0 | 1.9 / 1.9 | **1.95** / 5.91 | **1.96** / 4.13 | **40** / 60 | **39** / 63 | 0.46 / **0.07** | **52** / 53 |
| Hysteria 2 | 4.9 / **5.2** | **5.9** / 4.1 | **1.04** / 3.42 | **1.36** / 2.63 | **40** / 61 | **39** / 65 | 0.46 / **0.07** | **52** / 53 |
| TUIC | **7.0** / 6.1 | **6.4** / 5.8 | **0.90** / 3.17 | **1.25** / 2.24 | **23** / 61 | **26** / 64 | 0.46 / **0.07** | **52** / 53 |
| AnyTLS | 16.8 / **42.1** | 16.4 / **41.8** | **0.47** / 0.76 | **0.49** / 0.76 | **20** / 60 | **27** / 76 | 0.44 / **0.04** | 155 / **52** |
| ShadowTLS v3 | 3.1 / **18.1** | 3.2 / **20.2** | 2.58 / **1.81** | 2.50 / **1.35** | **20** / 59 | **45** / 67 | 0.88 / **0.06** | **158** / 159 |
| Naive | 12.0 / **12.7** | **14.9** / 11.5 | **0.56** / 0.97 | **0.54** / 0.98 | **32** / 64 | **29** / 71 | **0.44** / 1.67 | **52** / 54 |
| SSH | **14.9** / 13.5 | **16.6** / 14.2 | **0.45** / 1.59 | **0.48** / 0.81 | **24** / 61 | **24** / 68 | 0.44 / **0.04** | **102** / 103 |
| WireGuard (UDP) | **4.0** / 3.9 | **2.9** / 1.7 | **1.96** / 7.34 | **2.71** / 17.94 | **59** / 230 | **29** / 230 | 0.45 / **0.10** | **103** / 104 |
| OpenVPN (UDP) | 2.3 / **2.4** | 0.9 / **1.5** | **5.15** / 5.82 | **7.51** / 11.16 | **52** / 86 | **30** / 84 | 0.88 / **0.06** | 103 / 103 |

</details>

### Against Proton's Go engine

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/bench/proton-go-dark.svg">
  <img alt="Processor time for 1 GB, Jiyu and Proton" src="assets/bench/proton-go-light.svg" width="860">
</picture>

Proton's own WireGuard engine, the one of its Android app ([ProtonVPN/wireguard-go](https://github.com/ProtonVPN/wireguard-go), `8338baf`), built for Linux. WireGuard's TCP and Stealth are Proton's.

**VPN (TUN) mode, 3 protocols**

Each cell: **Jiyu / Proton**, the better one in bold.

| Protocol | Download<br>Gbit/s | Upload<br>Gbit/s | CPU, down<br>s per GB | CPU, up<br>s per GB | Peak memory<br>MB | Memory, 200 conns<br>MB | Ping added<br>ms | New connection<br>at 50 ms RTT, ms |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| WireGuard (UDP) | 4.0 / **4.7** | **8.6** / 2.9 | **1.56** / 6.37 | **1.68** / 7.85 | 16 / **14** | 15 / **14** | 0.44 / **0.06** | **102** / 103 |
| Proton WireGuard TCP | **2.8** / 2.0 | **3.9** / 2.2 | **2.08** / 11.32 | **1.93** / 9.42 | **19** / 112 | **18** / 112 | 0.45 / **0.11** | 103 / 103 |
| Proton Stealth (TLS) | **2.8** / 2.4 | **3.4** / 2.1 | **2.64** / 10.32 | **2.59** / 8.21 | **22** / 120 | **21** / 120 | 0.46 / **0.11** | 103 / 103 |

### Against wireguard-go

WireGuard's official Go implementation, `b3bc704`.

**VPN (TUN) mode, 1 protocol**

Each cell: **Jiyu / wireguard-go**, the better one in bold.

| Protocol | Download<br>Gbit/s | Upload<br>Gbit/s | CPU, down<br>s per GB | CPU, up<br>s per GB | Peak memory<br>MB | Memory, 200 conns<br>MB | Ping added<br>ms | New connection<br>at 50 ms RTT, ms |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| WireGuard (UDP) | 4.0 / **4.2** | **8.6** / 6.2 | **1.56** / 7.36 | **1.68** / 3.23 | **16** / 646 | **15** / 646 | 0.44 / **0.09** | **102** / 103 |

### Against Psiphon tunnel core 2.0.44

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/bench/psiphon-dark.svg">
  <img alt="Processor time for 1 GB, Jiyu and Psiphon" src="assets/bench/psiphon-light.svg" width="860">
</picture>

Psiphon's client has no TUN on Linux, so this is proxy mode. Its default options, and tactics off.

**Proxy (SOCKS) mode, 7 protocols**

Each cell: **Jiyu / Psiphon**, the better one in bold.

| Protocol | Download<br>Gbit/s | Upload<br>Gbit/s | CPU, down<br>s per GB | CPU, up<br>s per GB | Peak memory<br>MB | Memory, 200 conns<br>MB | Ping added<br>ms | New connection<br>at 50 ms RTT, ms |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| Psiphon SSH | **7.2** / 3.9 | **12.5** / 6.2 | **0.70** / 4.40 | **0.55** / 1.88 | 25 / **22** | **26** / 31 | 0.44 / **0.05** | 103 / 103 |
| Psiphon OSSH | 3.3 / **4.1** | 3.9 / **6.5** | **1.56** / 4.33 | **1.32** / 1.77 | 25 / **23** | **26** / 32 | 0.45 / **0.05** | 103 / 103 |
| Psiphon TLS-OSSH | **6.1** / 3.4 | **10.1** / 5.3 | **0.88** / 4.89 | **0.69** / 2.12 | 25 / **24** | **26** / 33 | 0.44 / **0.05** | **103** / 104 |
| Psiphon Shadowsocks-OSSH | **4.9** / 2.5 | **7.1** / 2.9 | **1.23** / 5.78 | **1.03** / 3.41 | 25 / **24** | **26** / 33 | 0.45 / **0.05** | 103 / 103 |
| Psiphon MEEK | **3.9** / 0.1 | **0.51** / 0.02 | **1.00** / 36.67 | **3.52** / 43.68 | 25 / **24** | **27** / 33 | **15.28** / 22.25 | **132** / 246 |
| Psiphon MEEK-HTTPS | **3.6** / 0.1 | **0.12** / 0.02 | **1.16** / 36.21 | **5.62** / 49.99 | 26 / **25** | **28** / 35 | **15.07** / 22.29 | **133** / 247 |
| Psiphon QUIC | **2.3** / 1.7 | **3.8** / 1.6 | **2.57** / 10.57 | **2.04** / 10.85 | 26 / **24** | **27** / 34 | 0.46 / **0.07** | 104 / 104 |

### How it was measured

- One laptop: i7-13650HX, Linux 7.0, Ubuntu 26.04. Client and server in network namespaces of their own, joined by a veth pair. The client on three fast cores, the servers on three others, the load on the slow ones. With no proxy the same way carries 115 Gbit/s.
- The median of three rounds, the cores taking turns; Hysteria 2 has up to seven. Four connections at once, 2 s each way after 0.5 s.
- Processor time is the client process's own, user and kernel; what the kernel does for it elsewhere is not in it. Memory is its resident set: the peak through the speed tests, and with 200 connections open.
- Ping added: 64 bytes there and back inside an open connection, on a line without delay. New connection: from the dial to the first byte back, on a line of 50 ms.
- Every client had the same server: Xray 26.12.22 for VMess, Trojan and VLESS, sing-box 1.14.11 for most others, the kernel's WireGuard, OpenVPN 2.7, Go's SSH, Psiphon's own server. Chrome's TLS fingerprint wherever the protocol has one. Vision carries a site in TLS 1.3, as it is made for.
- Hysteria 2 in Jiyu's VPN mode was not steady: 7.0, 0.5, 8.5, 0.6, 1.8, 8.3 Gbit/s in its rounds. The table has their median.
- XHTTP packet-up's upload is Xray's own pace, a POST each 30 ms, with either client. Hysteria 1 sends at the speed it is told, here 2 Gbit/s.
- AmneziaWG, which none of these cores has, in Jiyu's VPN mode: 3.9 Gbit/s down, 3.0 up, 60 MB at its peak.
- Not measured: energy, Tor, MHR, the DNS tunnels, WARP over MASQUE, Argo.

## The engine

In `service/src/wg/` and the crate `net/`, which Android shares:

- WireGuard, WARP (WireGuard, or MASQUE over HTTP/2 and HTTP/3), Proton (UDP, TCP, Stealth). With Global MTU on Auto each connect finds the longest packet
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
- Every TLS over TCP past an SNI spoof, Settings > Spoof, on by default (a web request for `chatgpt.com`): your configs, Argo,
  Psiphon, Proton's Stealth, MASQUE over HTTP/2 and MHR. SEQ, TTL, timestamp, old ACK, no ACK flag, Ghost, MD5 signature or bad checksum on Linux, TTL on Android
- The ClientHello in tiny records, cut in its server name, or with that cut's halves in the wrong order (Disorder), Settings > Fragment

### Auto

**Built in > Auto**, which a new install starts on, is for those who do not test every way by hand: one tap. It tries WARP,
Argo, Psiphon, Tor, the DNS tunnel and up to ten of your own configs, keeps those that open YouTube's and Telegram's servers,
loads 1 MB through each, one at a time, and connects with the best. The next time what was good goes first. A way that dies is
replaced under the VPN that runs. Off and on again within three minutes of a connect: it takes another.
**Settings > General > Connect when Jiyu starts** (on Android, when the phone starts) needs no tap at all.

### URL test

The gauge beside the profile on Home tests the selected profile, a built-in one or the config picked, and shows its
delay; the config list tests each config, or all of them. A test opens what a connect would, with the chain, for
itself alone and with no TUN (`net/src/url_test.rs`), and asks for the test address of Settings > General. While
connected it is the connection itself that is tested.

### Chain on Linux and Android

In Settings > Chain, select **Unblocker** to reach the profile through another hop,
or **Extra security** to use the added hop as the exit. Choose **Off** to connect
with the selected profile alone. To use **Config**, select a server under **Mine**
before switching to a built-in profile. Its Settings button opens the selected hop's page.
**Fragment inside the chain** (on by default) sends the second hop's ClientHello through the
first in two TLS records: a proxy that goes by the name in a hello, as Argo's servers do, else
takes it to another site. Argo's servers close ports 22 and 80, so Psiphon's SSH and
Unfronted Meek (HTTP) do not go through them.
Reconnect after changing the route. The Proton server test checks the server directly.

The shared Rust chain engine (`net/src/chain.rs`) takes VPN traffic through the
two legs in order. WARP, Proton, Argo, Tor and Config can be used in either position.
Fragment is available as an unblocker. MHR is either too with a server of yours
behind its script (`jiyu-mhr`, in `jiyu_serverside/`): then it carries every app, UDP too, and needs
no certificate. Without one it is a web relay and can only be the last leg. Psiphon and Tor take nothing that needs UDP through them: for WARP use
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
**Settings > DNSTT > Protocol**, or pick the protocol and write its domain and key; each keeps as
many configs as you like, one of them picked. MasterDNS's page has CottenDNS too.
**Resolver Bank** finds resolvers: among Iran's ranges, among 60,000 known ones there,
in a file, or in a list you write, and says which records pass through each (TXT, A, CNAME, AAAA). MasterDNS's answers are not encrypted (CottenDNS's are), and Slipstream's server is not
verified: only HTTPS or SSH inside them is private.

### Routing and OpenVPN

The rule-set files are downloaded anew each day, through the VPN (**Settings > Routing**, on by default).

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
a CDN's official ranges for addresses that work under that SNI, and **CDN** keeps Psiphon to one CDN alone. UDP goes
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
`packaging/build-arch.sh` then makes Arch Linux's package out of that `.deb`: `sudo pacman -U dist/jiyu-<version>-1-x86_64.pkg.tar.zst`.

```bash
cargo build --release
./target/release/jiyu
```

GitHub builds the `.deb` and the APK too: **Actions > Build > Run workflow**, or a tag such as `v1.0.0`. Both are then under
the run's Artifacts for 14 days (`.github/workflows/build.yml`).

## Authors

XD and Claude.

The fonts in `assets/fonts` are Noto Sans, DejaVu Sans and Twemoji (Twitter and other contributors, by Mozilla,
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), its flag of Iran changed): see `LICENSES.txt` there.
