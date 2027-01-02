# Project map

Jiyu, a VPN client in Rust for **Linux x64**, **Windows x64** and **Android arm64**. It began as a personal build of
[Hiddify](https://github.com/hiddify/hiddify-app) 5.9.15, of which nothing is left here, nor in the history: its Flutter
app, its Go core and Psiphon went in December 2026. Talk to the owner in Persian.

## Where everything is

- Here: the UI, the VPN service and the engine (Rust, Slint, a little Java), these rules and `README.md`; see "Jiyu" below.
- `build/`, not in git: backups, notes and the tests' servers.

## Jiyu

UI in English only. Its look is the system's, dark or light and in its colour, and black (AMOLED) and white without one (`src/look.rs`). `cargo build` with `~/.cargo/bin` on the PATH. Crates:

- `src/`, `ui/app.slint`: the Linux app. Android compiles the same `AppWindow`.
  At a login it comes up before the panel does: the tray waits for the panel's watcher (`panel` in `main.rs`; Slint gives up on it
  otherwise, and then closing the window ends the app), and of many started at once one stays (`alone`, by a lock).
- `service/`: Linux's VPN service JiyuAdminBG (`/opt/jiyu/jiyu-service`, port 18030, `/var/lib/jiyu-admin-bgservice`, beside
  Hiddify's): secret, kill switch, idle stop, TCP terminate (`wg/terminate.rs`, sock_diag), and the engine in `service/src/wg/`.
- `net/` (jiyu-net): the network code the app, the service and Android share.
- `android/`: the arm64 app (`android/README.md`): Java `JiyuVpn` (VpnService) and `MainActivity`, the rest Rust over `net/`.
- `proto/`: the app's and the service's gRPC, our own now: change it freely, on both sides.
- `jiyu_serverside/`: servers for a Linux of the owner's, each a program of its own (`README.md` there): `jiyu-stealth`, `jiyu-vmess-ws`,
  `jiyu-vmess-grpc`, `jiyu-mhr`. No part of the app or its packages; `build.sh` there makes static files. On one TLS port `jiyu-stealth` serves all three (`Ways`),
  by the first four bytes once TLS is off: a new protocol there needs some that no other begins with. All else there is a web server's (`net/src/site.rs`, a folder):
  a stranger must never be able to tell a path of the users' from one that is not there, so any answer of a new way goes through `serve::http` or `serve::refuse`.

### What runs what

Every imported config runs on `Chain::single` (`net/src/chain.rs`) on both systems, so both take the same protocols; only
plain WireGuard and VMess, Trojan and VLESS have faster ways of their own on Linux (`service/src/wg/plan.rs`, whose tests say
what goes where). What a config may have is `chain::supported`; `proxy.rs` reads each outbound, and an option it does not know
is an error that names it.

- Auto (`net/src/auto.rs`), what a new install starts on: for those who try nothing by hand. A chain like any other on both systems, so it
  races inside the engine, and what wins stays open: WARP (its two ways one after the other, as they share an account), Argo's two
  protocols with the spoof (one as the user has it, one by ttl) and without, then at the addresses of DNS, Psiphon, ten of the user's own
  configs, and after 15 s Tor and the DNS tunnel. A way counts once a site of Google's and Telegram's open through it; its cost is four
  delays and the time of 1 MB, one way at a time. `Chain::now` is what carries a new connection: `keep` puts another way there when the one
  dies, looked at every 20 s while it is used. `auto.json` has what was good, which goes first and is taken at once while it is as good;
  a way left within 3 minutes goes last the next time. It cuts nothing and never asks another DNS than the user's, so where that one is
  blocked Argo is out. Test: `auto.sh`; on the internet `auto::tests::live`.
- A new protocol is a `relay::Protocol` (its name, its longest datagram, `open`), read in `proxy::protocol`, with a test in
  `net/src/against.rs` against a server that is not ours.
- Removed for good, left out of an import and refused by name (`proxy::removed`, `proxy::refused`): DNSTT, MasterDNS, Soar,
  OpenConnect, Snell, Mieru, GooseRelay, Sudoku, Bond, Call, TrustTunnel, XDrive, xray, finalmask.
  The built-in DNSTT is another thing: the DNS tunnels the owner picks are there, in Rust (their plan: `git show 2e9401e:plan.md`).
- Psiphon, the profile and the chain hop, is a `relay::Protocol` too (`psiphon::Tunnel`), which dials by itself; a
  connect waits up to 55 s for its first tunnel. The settings are `unblocker.psiphon` on both systems. Its UDP: `psiphon/udp.rs`.
- What an exit does not take (`Protocol::takes`, by port) is refused with an ICMP error, so that apps go back to TCP at once.
- Pings (`net/src/ping.rs`): through an exit of IP packets (WARP, Proton, WireGuard, OpenVPN), past the tunnel where a rule says so, and
  refused at once by a proxy, which has no ICMP; never a made-up answer. IPv4 alone.
- Tor the same way (`tor::Tunnel`, settings `unblocker.tor`): the profile, a hop before or after another, and a config of the type
  `tor` (`bridge`, one of `tor::CHOICES`, `lines`, and `exit`, a country's code of `tor::EXITS`). Its first connect may take 110 s
  (`tor::FIRST`), as the directory comes with it.

### Windows

The Linux app, its service and its engine, built for Windows: what they ask of the system has a second file beside the first, by the same names,
picked by `cfg` (`#[cfg_attr(windows, path = …)]`). A change to one side's file wants the other's looked at. Nothing of it is in Linux's build.

- `net/src/windows.rs` (it is `jiyu_net::fd` there: a socket is an `AsRawFd` on both), `net/src/spoof_windows.rs`; `service/src/windows/` (WFP, the
  service manager, the installer's work), `service/src/wg/windows/`; `src/windows.rs` (registry, dialogs, certificates, the pipe of a second start),
  `src/captcha_windows.rs` (WebView2, its COM by hand).
- JiyuAdminBG starts with Windows, as the system, and stays: the app needs no administrator. Its folder is `ProgramData\Jiyu` (`service.log` is there);
  the secret in it is for who is logged in. The app's folder is `AppData\Roaming\jiyu`: never delete either by a script.
- The TUN is Wintun's, a packet at a time; the engine's own stack ends the apps' TCP (no namespaces, no redirect: the ways Linux falls back to).
  `tun::close` takes it away at the end, whoever still holds it: with it go its addresses, routes and DNS server.
- A socket goes past the TUN by its interface (`IP_UNICAST_IF`), found for each address as if the TUN were not there (`windows::interface`).
  There are no routes for the rules' addresses, so any rule sends every connection through the engine (`plan`: `advanced`), as on Android.
- WFP (`firewall.rs`): the kill switch's filters stay when the service dies, till the computer starts again; those that hold back lookups by other
  networks' DNS servers go with the service.
- A socket's options are set before it connects, later they are refused: BBR is number 6 of `TCP_CONGESTION_ALGORITHM` (in no document; found by
  asking a Windows of each by name, 2026-12-30; from Windows 11 22H2), timestamps are asked for. So a new place that dials uses
  `congestion::connect`, or `choose` on a socket not connected yet.
- BBR for the apps' TCP and Fewer ACKs for the tunnels' own (`net::sends`): by Windows' TCP template InternetCustom, whose numbers `netsh` sets, and
  filters of ours (`firewall::Template`) that give it to the service's connections and to all that goes into the TUN, and end with the service.
  Never for everything, as guides on the internet do: Windows' BBR stalls programs that speak over 127.0.0.1. Reads at intervals
  (`roam::Pace`) save no ACK there, and cost MASQUE over HTTP/2 three quarters of its speed.
- Windows' store has only the roots it has needed so far, and gets each when it first wants it: `tls::system_roots` has Mozilla's beside them.
- Its clock wakes a program each 16 ms, too seldom for a pace: `windows::Ticks` makes it 1 ms while an engine runs, and in a test that has a pace.
- The spoof: a packet of ours goes by WinDivert, made from the probe that `SIO_KEEPALIVE_VALS` has the system send, which is caught by its TTL (213) and
  never leaves. Windows puts no timestamps on it: they are the connection's own, seen in its server's SYN-ACK. The driver is let go at each
  disconnect (`spoof::rest`). ttl needs none: the pages of a file that `TransmitFile` sent, from where the file stands, and has till the server
  has acknowledged them. The app itself has that one alone, for Proton's API and every download.

### The engine, `service/src/wg/`

- `tunnel.rs`: WireGuard (boringtun), Proton over UDP, TCP or Stealth, WARP over WireGuard and MASQUE. With no MTU chosen, `measure` finds
  it after the first handshake and each rebind (`packet::echoes`: pings of 1420 bytes down, with DF); `warp_link::measured` is Android's and chains'. MASQUE
  stays at 1280, all that Cloudflare supports there. Packets go in batches: big TCP
  packets from the TUN split, those for it joined (`net/src/offload.rs`), UDP GSO, GRO and recvmmsg (`udp.rs`).
  A tunnel that is over (three initiations unanswered, its socket failed, the computer slept through the session's life) is made again as a
  phone's is (`over`, `shake`; warp_link's `TRIES`, `SHAKE`, `slept`): each time a new socket, on it the noise and a handshake a second for 6 s,
  after 1, 2, 4... 30 s. Another network took 88 s before, 1.3 s now. Test: `ONLY=ends wg.sh`.
  Proton's first handshake is waited for at the connect (`proton::SILENT`, the chain's and Android's words too): else a filtered server says "Connected".
- `proxy.rs`: Jiyu TUN's TCP and UDP carried connection by connection: VMess, Trojan, VLESS, Argo, Fragment and chains (which
  every other config is); the DNS through the proxy too.
- `lanes.rs`: one thread, and another only once those there are full, given up again after: up to three for VMess, Trojan, VLESS
  and Argo, whose live connections move between them with their sockets (`net/src/roam.rs`) and TUN queues; a second for a
  WireGuard upload's sends; MHR one, MASQUE two fixed. `nap.rs`: 150 µs between a steady stream's packets, to take them together.
- `tun.rs`: the listener is on a second TUN in a network namespace of its own (`apart`), as a host firewall such as ufw drops
  connections into the first. `redirect.rs`: this host's own TCP never enters the TUN, an nftables rule sends it over `lo` to a
  listener on 127.0.0.1 (as sing-box's auto_redirect); the TUN's way is left for what the host forwards and where that rule is refused.
- `direct.rs`: what a rule sends direct goes by the kernel's routes, past the engine. nftables counts it for Home, and the connection tracking,
  by a mark of ours, says each connection's bytes for the Traffic page.
- A proxy's server may go by the name it reads in a hello instead of the address it is told (Xray's sniffing with `destOverride`; all of
  Argo's do, in TLS and HTTP, not in QUIC), so to its own DNS (a leak) or, where the name is made up, to another site. It reads one TLS
  record: `fragment::in_two` puts the name in the second, at no cost in time. `relay::relay` does so for the apps (Settings > DNS, Sites by Remote DNS
  alone, `dns::remote_only`), `chain::inside` for a hop in another (Settings > Chain; it also takes the user's own tricks off there, which are
  for a filter). Test: `against.sh behind_a_proxy`. Argo's servers also refuse ports 22, 23 and 80, and Vercel's two usual addresses
  (`argo::instead`).
- The kill switch works with direct rules through its nft sets `direct4`/`direct6`, filled while the engine runs.

### The shared code, `net/src/`

- TLS: `tls.rs`, the system's roots read once (each handshake read them twice before, 20 ms), browsers' TLS on BoringSSL (btls, with Jiyu's patch `vendor/btls-sys/patches/jiyu.patch`): Chrome 114 to 155 and Firefox
  102 to 148, each ClientHello tested against the uTLS one the core sends (`hellos/`). `fragment.rs`: the TLS tricks (tiny records,
  SNI cut, TCP segments, as Xray's; disorder, byedpi's: the SNI cut's first half dies at the first router, so the kernel sends it again
  after the second). `reality.rs` (the hello's session ID through a hook of the patch, ML-DSA-65), `ech.rs`, `https.rs`.
- ECH (`ech.rs`): a config's own, and Argo's by a tick on the Fragment page, with a fingerprint that has it (`takes_ech`). All sites at
  Cloudflare share one key, those too that have none in DNS; it is asked of the user's DNS servers, else got over Argo's fetch route.
  Cloudflare takes it under the outer name `cloudflare-ech.com` alone, in that very spelling, which the owner's network drops, in TLS and
  in DNS over UDP (2026-12-27; `crypto.cloudflare.com` has the same key and passes): so `ech-with` combines it with Fragment (tiny
  records get through there, the SNI cut does not); the spoof, where it is on, works with either. A server that has another key by now tells it, and `v2ray.rs` takes it
  (`ech_now`). Domain fronting is no way for Argo: Cloudflare answers 403 to another site's name.
- User-Agent (`tls::user_agent`, a static of each process, `tls::set` where `dns::set` is): a new way that sends a web request takes it from there, never one of its
  own, as Cloudflare marks a program's (gRPC said `grpc-go` till 1.2.0) and one whose hello is another browser's. `client_hints`: Chrome's Sec-CH-UA by its version.
  Not by it: subscriptions (`fetch::AGENTS`), Proton's API and MASQUE, whose servers want their own apps'.
- `spoof.rs`: the SNI spoof (Settings > Spoof), a fake ClientHello, as the connection's own browser, for a name the filter lets
  through, or a web request. It is before every TLS over TCP to a server, by `Tricks::begin` in the place of `wrap`: a new way that opens
  one uses `begin`, inside `spoof::again` (or asks `spoof::failed`), as a TTL that was too high wants the connection made anew. Without it,
  by the owner's word or as it is no help there: Tor's bridges, DNS over TLS, the profile Fragment (the apps' own TLS to the sites), what
  goes inside another hop (the hop Fragment has it then), OSSH and all else that is no TLS. It has no address: each has that on its own page.
  On for every install since 1.1.0, so it ends no connection: a mode that cannot be done (no root, no timestamps) is done by ttl, and that,
  where the server is under 4 hops away, on IPv6 or this host, by nothing; two resets for the fake packet and it is left out there for 10
  minutes; a server that does not answer it (some drop it in silence) is not waited for again. Test: `ends_no_connection`.
  `begin` puts it under the TLS tricks, which never cut it; nothing cuts the
  real one but the tricks the user has on (the owner's rule). `MODES`, by why the server drops the packet: seq (before its window),
  timestamp (from before the connection's first packet), ack (66,000 bytes old: past a server's window, within what a home router's NAT takes), no-ack (no ACK
  flag; no server answers it), ghost (seq's in one packet with RST and no window, then a `close_notify` after a ClientHello; after SNiBypass, never tried
  live; by the owner's word it takes no other mode by itself), md5sig (an MD5 signature nobody agreed on, 20 bytes of the data's place) and badsum (a wrong checksum).
  These two are dropped in silence, so there an answer means that the server took it: two, and it goes without the spoof for 10 minutes; Windows hears none.
  A home router with Linux's connection tracking lets neither ghost's RST nor no-ack's packet nor a wrong checksum by: they do nothing there. Each but ttl is forged (`packet::forged`) from a real
  packet of the kernel's own on the connection (one is made to go by toggling TCP_REPAIR, kept from the server by the socket's
  TTL of 1, and caught on an `AF_PACKET` tap), so every field (IP ID, DF, TOS, window, the timestamp it echoes) is the kernel's
  but for the one the mode changes; it goes whole over an `IPPROTO_RAW` socket. Root's (the service's on Windows, by WinDivert), and the app's own tests of them are the service's (rpc `Test`). ttl: sent from pages that
  then get the real hello, which the kernel sends again; no root, the only one of Android.
  "Content" (`http`) makes the fake packet a web request: a filter that gives the connection to its HTTP engine
  for it never reads the ClientHello after. On the owner's network (2026-12-28, TTL 10) a blocked site opened 12 times of 12 by it,
  4 of 12 by the fake ClientHello. In all but seq it has the numbers of the real hello's
  bytes, so it is as long as that one's first packet (a cookie); by ttl that one were cut otherwise, and with tricks on it is as long as the
  first of their pieces that has room for it, so that their cuts stay. All others with it: `spoof.sh` alone yet.
  Judge a mode on a network with the reverse test (`live`): a site that opens anyway must open past a fake name that is let through
  (the server dropped the packet) and must not past a blocked one (the filter read it). A blocked site opening proves nothing where
  the filter reads every ClientHello (a blacklist, as the owner's network on 2026-12-22): only the tricks open it there.
  A TTL that was too high, counted or set, goes a hop less for that server on the same connect, till one works. Who tries many servers
  (Psiphon, Proton's test) counts no hops, some 20 connections each: it begins with 10 (`uncounted`).
  The test of the page sets a TTL just past the filter, as Argo's servers may be nearer than the one tested.
- `url_test.rs`: the URL test (the second of two HEADs on one connection, `https::delay_on`, so no handshake counts, as Hiddify's) of Home and the config list, of a profile's own tunnel with no TUN, or of the connection there
  is; the apps' side is `src/url_test.rs` and `android/src/activity.rs` (`bind_pings`), their shared results `src/pings.rs`.
- A protocol's stream: `framing.rs` (frames, a header before the bytes, UDP as sized datagrams, UDP over TCP).
- Protocols over TCP: `shadowsocks.rs` (AEAD, 2022), its plugins `sip003.rs`, `shadowtls.rs` (1 to 3), `anytls.rs` (kept sessions,
  the padding scheme), `ssh.rs` (one connection, a channel each) with `ssh_keys.rs`, `naive.rs` (HTTP/2, HTTP/3). Over QUIC:
  `hysteria.rs` (1 and 2), `tuic.rs`, on `quic_way.rs` (obfuscation, port hopping, one session shared) and `congestion.rs`
  (Brutal; the switch BBR too, below). `kcp.rs`: mKCP with Xray's masks. `awg.rs`: AmneziaWG 1 to 3; its
  I1 to I5 look like another protocol, which may be the very thing a filter drops (the owner's network: a QUIC hello for
  www.gstatic.com closes the flow): `shaken` in `warp_link.rs` tries without them too, on a new socket, and keeps to what answered.
- Protocols after V2Ray: `socks.rs`, `http_proxy.rs`, `vmess.rs`, `trojan.rs`, `vless.rs` (after Xray: Vision, XUDP; its encryption `sealed.rs`, `blake3.rs`), carried by
  `relay.rs` on V2Ray's transports (`v2ray.rs`: WebSocket with early data, HTTPUpgrade, gRPC; `xhttp.rs`: every mode over HTTP/1.1, 2 and
  3, xmux), with buffers held only while bytes are in them (`pool.rs`). `proxy.rs` says which outbounds are read. VMess's `auto`
  is AES in TLS too: Xray's servers refuse none since 26.11.
- `mux.rs`: many connections on one, Xray's Mux and sing-box's (h2mux, smux, yamux, padded or not), under VLESS, VMess, Trojan and
  Shadowsocks (`relay::Client::Muxed`): an outbound's `multiplex`, whose `protocol` is `mux.cool` for Xray's.
- `config.rs`: a profile's entries, and which goes through which (`detour`).
- WARP: `warp.rs` (registration, endpoint scan), `warp_link.rs` (its device kept in `warp.json`; the
  WireGuard and MASQUE links of Android, of chains and of every imported WireGuard (several peers by their allowed IPs), `warp://` or
  `masque://` link: noise before every initiation, a link that is over made again by `kept`, or
  Android's `Warp::reconnect`, also after a phone's sleep, which only `boottime` sees),
  `masque.rs` (CONNECT-IP over HTTP/2 and HTTP/3; auto both at once; a rejected ECH dropped for a second try), `quic.rs`, `h3.rs`.
- `stealth.rs`, Jiyu Stealth: WireGuard to our own server alone, a config's `stealth` (`way`: `udp`, `tcp`, `worker`; `host`), its link `jiyu://`. Its names in the app: jiyu udp, jiyu tcp.
  UDP: `Veil`, a video call through a TURN server: on the owner's network (2026-12-31) a flow that begins as nothing known, or as QUIC, is dropped, STUN passes on
  3478 and 5349, and nothing on other ports. So each new socket begins with `Veil::join` (`turn.rs`: Allocate, 401, Allocate with a password, ChannelBind), before anything
  reads it or goes out on it, the user's noise too, which this way never has: a new place that opens a socket for a veil does the same (`new_udp` in `tunnel.rs`, `wireguard` in
  `warp_link.rs`). Then all is ChannelData with RTP's header in it, and WireGuard's header masked, the receiver as well as the counter: boringtun numbers its sessions one after
  another, each two minutes. 41 bytes a packet, WireGuard's are 32. `dress` writes it in place, before the message (`BEFORE`). At each tick of the timers `due` renews what the dialogue
  got, and `rests` is the keepalive, at no regular time, so boringtun's own is off. A Veil is one stream of RTP's, so the server has one for each
  user; `turn::Server` keeps no state and tells a stranger what any TURN server with passwords does. A change to what is on the wire takes new labels in `Veil::new`, and both sides new.
  A counter's high half is always 0, as a key lives 180 s. A handshake and a keepalive get random bytes after them. TCP: TunSafe's frames, in TLS as Proton's Stealth or, by a
  Worker, in a WebSocket; after a handshake and a keepalive a frame of zeros (`Send::padded`), which every version leaves out, never to Proton's servers. On Linux and Windows the first two run in `tunnel.rs`, the Worker's on the chain; Android has all on the chain.
  A device's links share one key, which the server knows at one place at a time: two tunnels at once wait 15 s for each other, so the URL test
  and Auto take those of one key one after the other (`url_test::device`).
- `serve.rs`, `site.rs`, `vmess/accept.rs`, `WebSocket::answered` and `Gun::answered` in `v2ray.rs`: a server's side, for `jiyu_serverside` alone. They share the
  client's code, so a mistake in both does not show between them: test against another's client (`jiyu_serverside/test.sh`: Xray's).
- `mhr/pieces.rs`: MHR with a server of the user's own behind the script (`jiyu-mhr`, port 8000; its line in Settings > MHR, `mhr.server`), which carries any TCP and UDP, as the
  profile and as a hop of a chain either way; without a server (`mhr::web_alone`) MHR is web requests alone, the profile only, with its CA. After meek: a stream in numbered requests, in it
  VMess over gRPC. The script and the relay send some twice and in any order, so the server gives a number that comes again what it got, and one the client is done with nothing: a change
  there wants `what_comes_again_takes_nothing` and the faulty script of `anything_goes_through_the_script`. Each request is a run of its own (`Relay::alone`), as a run is answered only when
  all in it are. Google's 20,000 fetches a day are what is saved (the owner's word, 2027-01-02): a tunnel nobody uses is silent (`Quiet`: gaps
  up to five minutes), no pings of HTTP/2 (`Outbound::slow`) nor keepalives of a WireGuard inside, what goes up or down waits a little for more. `Flight` keeps little on a slow line's way.
  An answer takes 1 to 3 s: what has a hop before it asks `Hop::slow` where that is too long for its own patience (WireGuard's first handshake, `warp_link::patience`).
- `argo.rs`, `mhr.rs` (relay, front scanner, CA, MITM server), `proton.rs` (ways, server test), `srp.rs`, `openvpn.rs`, `noise.rs`.
- `tunsafe.rs`, Proton's TCP and Stealth on both systems: the frames; `Waiting`, the queue before the stream (small packets first, an upload
  waits 200 ms at most: by time, as a size right for ADSL cut a 100 Mbit upload to 3; with Fewer ACKs a newer bare ACK in an older one's place). A
  change there wants `build/proton-adsl/adsl.sh` on a slow line, beside an upload (`LOAD=1`, five runs' median) and on a fast one both
  ways (`SEND=8`), and on one that loses (`LOSS=1%`).
- Psiphon: `psiphon.rs` searches (a server for each protocol in turn, 10 a second, those through the CDN 2 s later, what worked
  before first; what is learned in the data folder's `psiphon/`: `servers`, `worked.json`), then SSH (`ssh.rs`, hidden, with
  `Keep::psiphon`: its servers cap a new channel's window at 128 KB, and close one whose client half-closes). An upload is kept short of the wire, or a page beside it waits 2.3 s for 1 (100 ms, 4 Mbit up): little in the kernel
  (`roam::little_waits`), in SSH (`Keep::waiting`) and between two hops of a chain (`BETWEEN`), all three or none is of use. `entry.rs`: the signed list
  and what an entry says. A server has one port for each protocol, so a port that is picked (`ports`: OSSH and QUIC-OSSH alone have several) is a choice of
  servers; a name is asked for only where a filter sees it (`takes_name`), as no server goes by it. SSH offers ChaCha20 first in every protocol, as
  Psiphon does since 2.0.42 (AES-GCM shows packets' lengths). Its LIGHT protocols (in its master since 2026-12-16) are not here: looked at on 2026-12-31, no
  server of its list had them, and its own client had no way to get a proxy's entry. `meek.rs`: SSH in requests, which the server takes one after another: through a CDN one waits there
  while another is answered, never more, as two on their way may change places; a broken connection's are asked again from the byte that
  came (`Range`). `conduit.rs`: by a volunteer's device, which a broker finds; behind a hop with UDP too, only when
  picked (`Offer::through`, as a hard NAT). `tactics.rs`: which protocols its servers say get
  through here, which names, which brokers; new ones come with every handshake, the first are built in.
- `psiphon/edges.rs`, the CDN scanner, of a connect and of the page (`scan`, `src/edges.rs`: a real tunnel through each address, until 20
  work). `CDNS`: Akamai, which most fronted servers are behind, Fastly, and Cloudflare with one, each with its official ranges. An edge of
  Akamai's that answers 403 does not serve them under any name: of all its addresses one in a hundred does, of `edges.txt` one in five, of
  those DNS gives for the entries' own names nine in ten, so these come first. The hello has another site's name (`NAMES`): the owner's
  network (2026-12-23) drops every hello to Akamai but those of a few well known names, and `aN.*.akamai.net` with them. Fastly takes any
  name; Cloudflare none but the server's own, so its hello has none, which few of its addresses take but those the entry names. 40 new
  addresses a second at most. The page's CDN (`cdn`): Auto, or one that Psiphon then keeps to, with nothing straight and no volunteers.
- What Psiphon and Tor share: `front.rs` (requests under another site's name, by a CDN), `webrtc.rs` (a data channel to a volunteer: ICE,
  BoringSSL's DTLS, SCTP), `conjure.rs`; `cbor.rs` is Conduit's.
- Tor: `tor.rs` looks for a way in (`race`: another every 0.4 s, the faster kind waited for; what worked is first the next time) and
  again whenever that one is gone (`arti::Pulse`); `tor/bridges.rs` a bridge's line, the ways to it (`obfs4.rs`, `web.rs`: WebTunnel
  and meek, `snowflake.rs`) and Tor's own service, which gives new ones. `tor/arti.rs` puts the Tor Project's crates together: Arti
  dials nobody, every way in is a bridge to it, Tor's relays too, or it would wait 40 s for one that is blocked. Its memory of guards is
  emptied with each change of ways (`forget`): a bridge that came again another way it never used. `vendor/tor-proto`, "Jiyu:", for the
  processor's time (cells that wait taken together, a cell's stream in one go). `vendor/tor-geoip` is ours, in the place of Arti's:
  the country of an exit from a table of 270 KB, made by its `make.py`. Its memory is the directory, 10 MB; what reading one leaves is
  given back (`tidy`, `pool::give_back`), as glibc and Android's malloc keep it.
- `tun.rs`, Jiyu TUN: TCP is the kernel's, each connection's packets rewritten to a listener of ours and back, as sing-tun's system
  stack; UDP is ours, flow by flow; on Linux with a virtio header, so packets of up to 64 KB with no checksums.
- `stack.rs`: all of TCP on Android's TUN (its MTU is `stack::MTU`, 16 KB, unless the user set one), and everywhere TCP and DNS over a
  tunnel of IP packets. Only the socket a packet or a timer is for is looked at (`known`, `ready`, `timers`), never all of them. Buffers
  are lent by `memory`, mmap blocks, while bytes are in them. smoltcp is ours too (`vendor/smoltcp`, "Jiyu:"): `tcp/buffer.rs`,
  `tcp/sender.rs` (what was lost: RACK and a tail probe; how fast: BBR's pace), one socket and one packet at a time. A way is `Near` (the
  apps' side: no pace, no small windows), `Far` or `Careful`. Test a change with `service/tests/stack.sh`, both `apps` and `lines`, the vendored
  crate's own 428 tests from a copy with their dev-dependencies, and `stack::tests::no_packet_breaks_it` with other seeds.
- DNS: `dns.rs`, the user's two servers, the address says the way (UDP, `tcp://`, `tls://`, `quic://`, `https://`, `h3://`, `local`, `dhcp://`), that
  way alone. Over UDP a question goes again after each 2 s of silence (RFC 1035), three times at most, in a tunnel too (`Hop::dns`), as the standard has it: without that, from 0.9.6 to 1.1.2,
  one lost datagram was a DNS error at a connect or a fetch. `fake_dns.rs`. Hosts (Settings > DNS) is a static of each process, `dns::set`, before every
  server: `Client::ask` and `answered` look there first, `dns::system` in the place of `lookup_host` (it asks the user's servers, and this system's only where those say nothing), and a chain, which leaves names to
  its server, sends the address of one that is there. A name is itself alone, `*.name` those under it. A new place that looks a name up
  goes by one of these. MHR takes names only, so not Hosts.
- The switch BBR (Settings > Inbound, on by default; `congestion::set_bbr`, a static too) is how TCP sends, never how it receives: `choose`
  on each socket Jiyu dials, `congctl bbr` on the TUN's default route for the apps' own TCP inside WireGuard, and in our stack `Path::Far`,
  or `Path::Careful`, which slows after a loss, with the switch off. Where
  the kernel has none for an app (`kernel_has_bbr`; on Linux a module counts that is not loaded yet) the page has no switch, and our stack
  is `Far`. Proton's TCP and Stealth have it twice, the apps' TCP and the outer one: both are needed (60 s uploads, 20 and 100 Mbit: at 1%
  loss 14 and 66 Mbit/s, by the inner one alone 1.4 and 1.9, as with none). Measure with the line's delay there before the tunnel is:
  BBR keeps the least delay it saw for 10 s, and sends next to nothing meanwhile.
- The switch Fewer ACKs (Settings > Inbound, on by default; `congestion::fewer_acks`) is of what comes. `roam::Pace`: while a stream is
  full, for over a second, it is read at most every 10 ms or 64 KB, and the kernel acknowledges once for each. Every TCP to a server has it
  by its making: a `Dial` gives a `Roaming`, `Roaming::out` in the few functions that open a socket; a new one does the same. It stays on
  its thread till `roams` is asked for, one task's alone: Proton's TCP has a half on each of two threads, and stood still once. Inside a
  tunnel of IP packets `acks.rs` holds a full download's bare acknowledgements back as long, for the newest to go alone (Linux: `pump`;
  Android and chains: `acks::Up`), never past 64 KB, and nothing else waits. At 16 Mbit/s down and 0.5 up: WireGuard 9.3 to 12.3, Proton's Stealth 6 to 11;
  at 50 and 0.5: Shadowsocks and VMess 32 to 40, VLESS over gRPC 23 to 40, over XHTTP 26 to 37. A fast line's speed is the same.
  Under some 6 Mbit/s it did next to nothing till 1.2.0, as one wait brings less than `FULL` there. On the owner's own line (a DSL of 1 Mbit/s up, whose modem keeps 16 packets; a bare
  ACK of jiyu udp is 159 bytes in its cells) a download of 4 Mbit/s sent 173 ACKs a second, 91 now, and beside it and an upload 7 to 13% of a game's packets were lost, 1.5 to 3% now.
- The switch Smooth upload (Settings > Inbound, on by default; `congestion::smooth_upload`), `shape.rs`: WireGuard straight over UDP, on both engines (`tunnel.rs`, `carry` in
  `warp_link.rs`), jiyu udp, Proton, WARP and AmneziaWG with it. While there is an upload of 0.2 to 10 Mbit/s a small ping goes through the tunnel at each tick of the timers;
  two late ones and it sends 0.9 of what the line took, by `tunsafe::Waiting` (small packets first), and tries a little more now and then. A download makes pings late too: so
  after each cut one ping tells whether it helped, and it is undone if not (`judge`). Above 10 Mbit/s (`FAST`) it does nothing, no ping either: it is on for all, so it must cost a fast line
  nothing. Not under it: QUIC's (Hysteria, TUIC, MASQUE), which have a pace of their own, OpenVPN, a hop inside another. On the owner's line (`ONLY=line`), a game beside an upload 129 ms for 176, 138 for 239 without
  BBR, the line's own 102, 0 to 1% lost beside a download too for 2 to 14%, the upload 6 to 11% less; at 20 and 100 Mbit the same on and off. A change there wants `shape::tests` (lines made up),
  `ONLY=line` with `SMOOTH=false` beside it, and `UP=100mbit QUEUE=600`.
- `tools.rs`: the page Net tools (DNS by a server the user names, TCP, HTTP, ping), past the tunnel or through the connection that runs.
  Through it DNS by UDP goes by TCP, and a ping only where the VPN's TUN takes this process's packets.
- `cdn.rs`: the page's CDN scanner: on which addresses and ports the sites of `cdn/` (some 1,000 behind each of Cloudflare, Fastly and Akamai, each proven by its certificate
  from a free network, with no adult, betting or military ones) are reached. A router holds a TCP connection for minutes: at 25 a second the owner's took no new one after some
  500 to 2000, for 3 to 5 minutes, and only what was open went on, so a ping begun before shows nothing: judge it by new connections. So 12 a second, each ended by a reset, which a router forgets sooner; `lost` tells a full line from a
  silent site, waits, asks again and goes slower. It asks three addresses, those whose TLS was there first (`Proof`): the last that answered may be silent itself, as a filter that saw a
  blocked name keeps its address so for minutes, and the scan stood still on a line that was fine till 1.9.0. Scan anyway (`force`) goes on all the same. A filter's cut is quick and final; silence is asked twice. Test: `cdn::tests::live`, `N=`, `SKIP=`, `CDN=`.
- `resolvers.rs`: DNSTT's resolver scan and bank (`resolver_bank.txt` in the data folder). One socket, nothing kept of silent
  addresses; batches of 10 s with control questions, slower for good once those are lost. Never scan past 50 a second on the
  owner's network: 300 cut their internet. Its ranges `iran_ipv4.txt`, and `iran_resolvers.txt`, 60,000 known resolvers (Known resolvers on the page). Its test on the internet: `resolvers::tests::live`, `LIST=` a file.
  It looks for the records ticked on its page (TXT, A, CNAME, AAAA): by A where that is one of them, as some networks drop TXT, then each found is asked for all the ticked
  ones on one socket. The bank's last word says which pass (none: TXT, an older version's line), and `dnstt::config` takes those that pass the tunnel's own record first.
- A filter drops the DNS question with `v2ra` in a label (found 2026-12-29), which the letters of data have by chance, one in thousands. What
  goes again must go in other letters, or the tunnel stands still: DNSTT, NoizDNS and VayDNS leave out a byte before the packet every other
  time (`Wire::question`, `Kcp::turn`), MasterDNS ends a label inside the word (`masterdns.rs` `question`), the others encrypt anew.
  Tests: `past_a_filter_of_words`, `masterdns_past_the_filters_word`.
- DNS tunnels: `tunnel_links.rs` reads every link they are shared in into one flat config; its fixture `slipnet_links.jsonl` is
  what SlipNet's own Kotlin exporter made and its importer read. SlipNet's SSH, Naive, SOCKS5 and VLESS are ordinary configs
  (`outbounds`), for the config list; its Snowflake is `tor`, the page's seventh protocol, which `dnstt::config` makes a `tor` config. Its TLS checks no certificate, so theirs is `insecure`. A sender's lock and device are ignored and the end only
  shown (the owner's choice); the key of `slipnet-enc://` is not in SlipNet's source: the owner's is in `.env` (`slip-enc-key`, not
  in git, never to be printed), put in by the packaging scripts (`SLIPNET_KEY`), and one the user enters is tried first. `dnstt.rs` and
  `dnstt/`: DNSTT, NoizDNS and VayDNS, a transport as mKCP is, under SOCKS or SSH: `config` makes the config a connect runs,
  on `Chain::single` as any other. `ways.rs` spreads the questions: a window for each resolver, set by what it answers, and one
  question at a time before its first answer. `slipstream.rs`, the same transport: QUIC in questions, on quinn-proto with packets as
  small as they are (`vendor/quinn-proto`, "Jiyu:"); its server's certificate is checked by nobody. `soar.rs`: getlantern/soar from its
  SPEC.md, type `soardns`; its servers open ports 80 and 443 alone, so DNS goes to the same server's HTTPS. A resolver that refuses TXT, or drops it
  without a word, is asked for AAAA (`Path`): after 2 s of silence every other question goes so, and it stays so only once one got through and TXT after it
  did not, as a network that is gone for a moment looks the same. Test: `soar_where_a_record_is_dropped`, a few times over, as chance has a part in it.
  Numbered A records (`wire::in_order`: each address's first byte says its place, as resolvers shuffle them) are Jiyu's own servers' alone, and asked for only by the
  config's word, as users have the servers of others: VayDNS's record `a-numbered`, Soar's `jiyu_a` (`fallback` or `only`, in its link's `server`). The owner's
  Soar server has them since 2027-01-01; the tests here are against `numbering` in `dnstt/tests.rs`. A DNSTT, NoizDNS or VayDNS tunnel with no stream for 20 s ends (`UNUSED`): test `one_that_nobody_uses_is_quiet`.
  `masterdns.rs`: MasterDnsVPN's own protocol over the same `ways.rs`, type `masterdnsvpn` in a config (sing-box's old `masterdns` is
  refused); its answers are not encrypted, by the protocol itself. CottenDNS (`engine`: `cottendns`) is there too, in the format of its own servers: a session's number in two
  bytes, answers encrypted and bound to their question (never one in the open once asked for so, which a server older than that does not do: for it pick MasterDNS), a `record`
  of the user's choice, error correction (`erasure.rs`, as klauspost's), and the domains its server tells of, kept in the data folder's `cottendns_domains.txt` and tried only
  when the others say nothing. Its CottenMax (`cottenmax`) is `soar.rs` with a `secret`; its error correction is left out. Upstream: WhiteDNS/CottenDNS, read at v2026.11.04.
- Routing: `rules.rs` (domains, CIDRs, rule-sets), `flow_rules.rs` (process, package, port, source, network, protocol).
- `inbound.rs`: the HTTP and SOCKS listener of the Proxy, System Proxy (desktops only) and Router modes; it counts its own bytes for Home, as no TUN sees them, but where
  WireGuard or MASQUE has them in the TUN. `chain.rs`. `fetch.rs`: downloads over a fetch
  route, `ROUTES` of both apps (subscriptions, Psiphon's and Argo's lists, Proton's API); Tor and DNSTT are a chain opened for it, the
  latter's config put in the settings by `src/tunnels.rs` `for_route`. "Proxy" is the connection that runs (`set_live`: Linux's local
  listener, a stream of Android's engine), whichever profile, and an error while there is none; under MHR it takes the certificates of this
  install's own CA too (`own_ca`). An app's own sockets are past the tunnel otherwise
  (`argo::past_tunnel`).
- `import/`: share links, base64 lists, Clash, Xray and sing-box JSON, WireGuard and OpenVPN files, to one JSON. A list of whole configs, as panels
  answer v2rayNG with, is read as Hiddify does: each has tags of its own, its server the name of its `remarks`. What cannot be read is left out.
  `share.rs` is the way back, a config's link as other clients read it: a new option that a link has a word for goes in both, and its test writes and reads each kind again.
- `pool::rests`: the app's allocator gives back what it took, as the window rests most of its time; without it each URL test left 5 MB and more.

The page a config is edited on is `src/configs.rs` (each protocol's fields, a test asks the engine to take every one) and
`src/form.rs` (a draft till Save), of both apps: a new option of a protocol goes in its list there.
Ctrl+C and Share copy a config (the link it came by, else one made of it as it is now, else JSON: `configs::shared`), Ctrl+V adds what is in the clipboard: `back-keys` in
`ui/app.slint`. Slint knows a shortcut by its letter, so `shortcuts_of_every_layout` in `main.rs` makes a Persian layout's Latin.

### Testing a protocol on the internet: `jiyu open`

The installed app (`src/agent.rs`, the desktops') opens a tunnel for an agent's own tests, a SOCKS5 and HTTP proxy on 127.0.0.1, beside the
owner's connection and past it, so nothing of theirs is touched. Ask the owner for the password (Settings > Inbound > Tests by a program):
good for an hour from its first use. Never look for it, or for a key, in Jiyu's files.

- `JIYU_PASSWORD=… jiyu list`, then in the background, into a file: `JIYU_PASSWORD=… jiyu open proton stealth --minutes 10 > log.jsonl`. The
  line `opened` has the address, for `curl -x`; `jiyu --help` says what the others are. End the command when done: the tunnel goes with it.
- A SOCKS answer comes at once, before the server is reached: time by curl's `time_appconnect` and `time_starttransfer`, never by `time_connect`.
- What an outer connection loses: `ss -tinp` for the `process` the line `opened` has (TCP alone). A big download slows the owner's line too.
- One tunnel at a time. It is refused while the owner's connection has the same account or key, and closes when they connect.
- How it is made: the tunnel is a child process of the app's (`--test-tunnel`), so it can end neither the app nor the service; it is past the
  kill switch as the app's cgroup is. What it learns (WARP's device, Tor's directory) is in the data folder's `test-tunnel/`, its own.
  It runs `Chain`, not Linux's faster ways nor the TUN: how stable a protocol is, not how fast the VPN is.

### Tests

- `cargo test`. Service scripts (`service/tests/`, no password: namespaces, behind a firewall like ufw's, `lib.sh`, on the
  processor's fast cores, `cores.sh`: measure nothing beside them): `netns.sh`, `wg.sh`, `vmess.sh` (`PROXY=trojan` or `vless`
  against Xray; memory with `MEMORY=1`), `mhr.sh`, `chain.sh`, `openvpn.sh`, `plain.sh` (SOCKS, HTTP, Shadowsocks, the DNS
  tunnels, their resolvers over HTTPS and TLS too, and the URL test of each; `WAYS=` some, `KEEP=` a folder for the logs).
- `jiyu_serverside/test.sh`: our own servers with the service as their client, in three namespaces; `ONLY=stealth`, `vmess` or `shared`, `NUMBERS=1` the speeds;
  `ONLY=mhr` `jiyu-mhr` where only a Google front is open, with the real `Code.gs` in node behind it (`apps_script.js`), `SCRIPT_MS=1500` as slow as Google's, `LINE="1mbit 12mbit"` the owner's line; it says how many runs a page, a download and an upload take;
  `ONLY=line` a game's packets on the owner's line, `BESIDE="nothing download upload both"`, `BBR=false`, `ENGINE=chain` for Android's engine, `SMOOTH=false`, `UP=` and `QUEUE=` another line.
- `auto.sh`: the profile Auto, three proxies of which one is dead and one dies (90 s); `THEN=` a script of yours in its network.
- `stack.sh [apps|lines]`: `net/examples/stack.rs` on a TUN as Android's, then uploads in a tunnel over lines that delay, lose, double and
  reorder, beside the kernel's; `GO=gvisor` for sing-box's, `ONLY=` one, `RTT= RATE= LOSS=` a line. `cores.sh`'s cores.
- `spoof.sh`: every way of the spoof, and disorder, through a filter that resets every other name, three routers before the server, and behind a home router's NAT;
  `TEST=each_mode_is_itself` says of each mode, with each content, what sets its packet apart on the wire: its own change and no other's.
  `DELAY=20`, `TEST=` some. `SPOOF=seq` (any mode but ttl, the server is too near there) before `wg.sh`, `vmess.sh` or `mhr.sh`: the service
  with the spoof, and a filter that resets each TLS with none before it. Before `against.sh psiphon`: the spoof alone.
  It taps each connection past the first router and fails if a fake packet differs from the flow in anything but its mode's change.
  On the internet, as root for all but ttl: `spoof::tests::live`, and `live_argo` for Argo's servers by each way beside none
  (`ARGO_LIST=` the app's `argo_server_list`, `WAYS=ttl10,ttl10-http,fragment`, `SERVERS=8`).
- `against.sh [name]`: every other protocol against sing-box, Xray, amneziawg-go, Go's SSH and Psiphon's own server, straight and
  behind a CDN with a filter (`cdn.go`) (`net/src/against.rs`), 4 minutes for
  all, 80 s side by side, a name each. `servers.sh` unpacks them into `target/servers` from `build/test-servers.tar.zst`: keep it, their sources are gone.
  `against.sh pasted`: links, Clash's YAML and files as a user pastes them, read and then connected (`ONLY="VLESS, WebSocket"`: one of
  them, 60 times). A user's config on the internet: `net/examples/config.rs`, on stdin, `PAST_TUNNEL=1` past a running VPN.
- `tor.sh [test]`: Tor on a network of its own, of the Tor Project's own programs (authorities, relays, bridges of every kind, a broker,
  volunteers, CDNs), in 25 s: `net/src/tor/lab.rs`, then the service by each way (`tor_service.sh`; `WAYS=`, `TELL=1` why, `KEEP=` the
  logs). `HOLD=1` keeps the network for `nsenter`. A change to `tor/` wants all of it: what fails only after another bridge, or with half
  a line cut, connects well the first time. On the internet: `net/examples/tor.rs`, `ARTI=debug` for what Arti says.
- What a config costs, speed and processor: `net/examples/carry.rs`, ours or another client's SOCKS.
- DNS tunnels: `dnstt::tests` (ignored) wants dnstt-, noizdns-, vaydns-, slipstream- and soar-server, and their clients, in
  `target/servers` (`git show 2e9401e:plan.md` says from where); `ONLY=` a protocol, `CASE=` a number. Judge a change to its sending by `spread` and `beside_their_clients` together: what helps a
  resolver with a limit easily hurts one that loses, and the other way round. `TRACE=1` says what each tunnel does.
  MasterDNS's (`masterdns-server`, `-client`, from MasterDnsVPN) and CottenDNS's (`cottendns-server`, built from its source with Go) connect to no private address: run their
  tests under `unshare -rn`, with `ip addr add 198.51.100.7/32 dev lo` and `SITE=` that.
- Psiphon on the internet: `a_tunnel_to_each` in `src/psiphon.rs`, eight real servers; `net/examples/psiphon.rs` alone as a SOCKS
  server, `PAST_TUNNEL=1` past a running VPN, `TRACE=1` with each try. A change to `meek.rs` or the windows wants a slow way there and
  back (`tc netem`, 100 ms and more): all is fast without.
- Against Xray: `against_xray`, `vless_against_xray` in `net/src/relay.rs`. A real TUN: `unshare -rn <jiyu-service's test binary>
  --ignored real_tun`. Argo live: `cargo test -p jiyu-net argo_live -- --ignored --nocapture`, with `PAST_TUNNEL=1` past a running VPN,
  `SPOOF='{"enabled":true,"mode":"ttl","domain":"www.speedtest.net"}'` through the spoof.
  A chain on the internet as a SOCKS proxy, to measure: `net/examples/chain.rs`.
  A subscription's real servers: `links_for_the_engine` (`net/src/import/v2ray.rs`), then `live` in `wg/proxy.rs`.

## Features, and where they are

Android's side of each is the file of the same name in `android/src/`.

| Feature | Where |
|---|---|
| The look: theme and colour of the system or of the user's choice, the logo with them: window, panel, dock (`~/.local/share/icons`), Android's themed icon | `src/look.rs` (both apps), `Theme` in `ui/app.slint`, `android/res/drawable/icon.xml` |
| Fonts of our own, the system's for what they lack; the lion and sun on Iran's flag | `src/fonts.rs` (both apps), `assets/fonts/make.py` |
| Who a subscription is asked for as: Jiyu, v2rayNG, v2rayN, Hiddify, sing-box or the user's own | `fetch::AGENTS`, `src/agents.rs` (both apps) |
| DNS: only the user's two servers, for a proxy's server too | `net/src/dns.rs`, `relay::relay` |
| Hosts: names with addresses of the user's, before any server, for fetches too | `net/src/dns.rs`, `src/hosts.rs` (the page, both apps) |
| Net tools: DNS, TCP, HTTP and ping, Direct or Proxy | `net/src/tools.rs`, `src/tools.rs` (the page, both apps) |
| CDN scanner (Net tools): on which addresses and ports sites behind Cloudflare, Fastly and Akamai are reached | `net/src/cdn.rs`, `src/cdn.rs` (the page, both apps) |
| BBR: a loss does not slow what TCP sends | `net/src/congestion.rs`, `service/src/wg/net.rs`; Windows: `firewall.rs` `Template` |
| Fewer ACKs: a download by TCP leaves the upload free, in every protocol | `net/src/roam.rs`, `net/src/acks.rs`; Windows: the same `Template` |
| Smooth upload: beside an upload on a slow line a game over WireGuard waits and loses less | `net/src/shape.rs` |
| Share: a config of Mine, edited or not, as a link for any client | `net/src/import/share.rs`, `configs::shared` |
| UDP noise (stored as `wireguard-noise`; `stun` in a new install), the only noise source: WireGuard, WARP, the QUIC protocols, mKCP, OpenVPN; not AmneziaWG, jiyu udp, DNS or Psiphon | `net/src/noise.rs` |
| An idle or slept-through tunnel made again, noise before every handshake | `net/src/warp_link.rs`, `service/src/wg/tunnel.rs` |
| Chain (Settings > Chain): hops (Psiphon, Tor, WARP, Proton, Argo, MHR, Config; the unblocker also Fragment), built-ins WARP, Psiphon, Tor, Proton, MHR, Fragment, DNSTT, Argo; MHR is a hop too, with a server of the user's | `net/src/chain.rs`; `src/store.rs` `Chain` (the Config hop is the config picked last under Mine), `src/argo.rs` `BUILTINS` |
| Fingerprint for every handshake: Chrome 114 to 155, Firefox 102 to 148; Auto is this system's browser; a name gone since is Auto | `net/src/tls.rs`, `src/utls.rs` (the page, both apps) |
| User-Agent of every config's web requests: the fingerprint's browser's, or the user's own; a subscription's is another | `net/src/tls.rs` `user_agent`, `src/utls.rs` |
| Psiphon: options (region, protocol, its port, the SNI), servers by country and protocol (rows as Proton's), tests, IPs of the user's for the CDN, the scan of a CDN | `net/src/psiphon.rs`, `src/psiphon.rs`; `src/countries.rs`, `src/edges.rs` (both apps) |
| Tor: the kind of bridge, bridges of the user's, new ones from its service, the exit's country | `net/src/tor.rs`, `src/tor.rs` (the page, both apps) |
| Proton VPN: SRP login, CAPTCHA, 2FA, server list (cached) with loads and scores (`apply_status`, after ProtonVPN/proton-vpn-binary-status), Test, Smart location, WireGuard UDP/TCP/TLS, secrets sealed (Android Keystore); on Android a new login speaks as Proton's Android app with the phone's real details and can make a guest account, desktops stay its Windows app | `src/proton.rs` (account in its own owner-only `proton.json`), `src/proton_api.rs`, `src/captcha.rs` (WebKitGTK's window in a process of its own), `net/src/proton.rs` |
| TLS tricks: ClientHello fragment (tiny records, SNI cut or disorder) and TCP segment fragment, apart, each with a max split; presets; ECH for Argo | `net/src/fragment.rs`, `src/tricks.rs`, `net/src/ech.rs` |
| SNI spoof: a fake name before the real one, in a ClientHello or a web request, eight modes on the desktops, ttl on Android, its domain, the test that finds the TTL | `net/src/spoof.rs`; `src/store.rs` `Spoof` |
| Auto, the profile that finds the best way by itself | `net/src/auto.rs`; `auto_configs` in `src/main.rs`, `request` in `activity.rs` |
| Connect when Jiyu starts, or the phone | `connect_at_start` in `src/main.rs`, `android/java/JiyuBoot.java` |
| Routing rule-set files (date, Download, each day anew through the VPN: `keep_new`), region rule by its TLD, built-in QUIC block rule | `src/rules.rs`, `net/src/rules.rs`, `net/src/flow_rules.rs` |
| VPN service installed by the package, no password at connect, on demand by systemd's socket, stops when idle | `service/src/main.rs`, `install.rs`, `packaging/build-deb.sh` |
| Kill switch (nftables, the app and the engine exempt by cgroup) and TCP terminate on connect | `service/src/killswitch.rs`, `wg/terminate.rs` |
| Kill switch on Android: the system's Always-on VPN with its block, which exempts Jiyu's own sockets, so direct rules work; `addDisallowedApplication` for another app would cut it off | `android/java/JiyuVpn.java` (`killSwitch`, `onStartCommand`) |
| Download route of subscriptions, server lists and Proton's API: direct, proxy (the connection that runs), fragment, WARP, Tor, DNSTT, MHR | `net/src/fetch.rs` |
| Traffic: the connections each second, with program and pid, domain, direct / proxy / block | `service/src/wg/api.rs`, `direct.rs`, `src/main.rs` |
| `jiyu open`: a tunnel for a program's tests, by a password good for an hour, with the time left and Revoke on the Inbound page; desktops alone | `src/agent.rs` |
| URL test of Home and the config list, only on a tap | `net/src/url_test.rs`, `src/url_test.rs` |
| DNSTT: DNS tunnels, configs for each protocol from links or by hand, one of them the one that connects (in `dns_tunnels.json`), spread over 1, 8, 12 or 16 resolvers; the resolver scanner (Global, a file, by hand; test domain, speed limit, the records to look for) and bank, saved as txt for other apps | `net/src/dnstt.rs`, `slipstream.rs`, `soar.rs`, `masterdns.rs`, `tunnel_links.rs`, `net/src/resolvers.rs`; `src/tunnels.rs`, `src/resolvers.rs` (the page, both apps) |
| MHR: web requests through the user's Apps Script, a CA per install (never in backups), Google front scanner, MHR fetch route; everything else too through the user's own server behind the script | `net/src/mhr.rs`, `net/src/mhr/pieces.rs`, `src/mhr_ca.rs` |
| Argo: public / bridge / falcon, each at a Cloudflare address, `argo::IP` at first, the user's, or DNS's where it is blank; the ClientHello is cut only by the TLS tricks the user set; its servers close port 80; the session is signed out of at the end | `net/src/argo.rs`, `src/argo.rs` |

On Android an `opacity` on a row of a list is a layer of the GPU's each: dim by colour (`IconTile`'s `dim`). System Proxy is the desktops' alone. What must outlive a
dark screen (scans, server tests) is said by `working` in `activity.rs`, and `JiyuWork.java`, a foreground service, holds the wake lock for it.

A default that every install is to get, whatever it has: `Settings::renew` in `src/store.rs` and `renew` in `android/src/builtin.rs`, once
each, by `DEFAULTS`. Of 1.1.0: Argo's address, the spoof (on, `chatgpt.com`, a web request), and the profile Auto at that first start.

A new setting touches, in order: `src/store.rs`, its page in `ui/app.slint`, `src/main.rs`, `android/src/settings.rs`, then
the engine (`service/src/wg/plan.rs`, `net/`).

A new gRPC call must also be allowed in the service (`ALLOWED` in `service/src/engine.rs`) and answered in `wg/api.rs`.

### Tests on Windows

There is no Windows here. A push to the branch `windows` builds the tests on GitHub's Linux (`packaging/windows/build-tests.sh`, which runs here
too) and runs them on its Windows Server 2025 (`packaging/windows/test.ps1`: the tests of the code, the service, a connect by Fragment, WARP and
MASQUE, the kill switch, the spoof, the CAPTCHA window, pictures of the app in the artifact `seen`). It costs the owner's minutes, Windows' twice.
`[setup]` in the commit's message has the installer built as users get it and tried there too (`test-setup.ps1`), the artifact `setup`; `[quick]` asks
only what stands in `test.ps1` under `$Quick`.

## Not in git

- `build/hiddify-notes-2026-12-23/`: the owner's notes and patches from when this was Hiddify, and the WireGuard noise that worked
  on their network (`wg-noise-shapes-working.json`). Never commit them.
- `net/src/psiphon/server_list`: Psiphon's public signed server list, built in. `jiyu-net` does not compile without the
  file. Get it before building, from a network that reaches Amazon S3:
  `curl -fL -o server_list https://s3.amazonaws.com//psiphon/web/mjr4-p23r-puwl/server_list_compressed`
- `net/src/psiphon/tactics` and `net/src/tor/built_in`, without which it does not compile either: what Psiphon's servers said of
  Iran's networks (`psiphon/tactics.json` in the data folder of a Jiyu that has connected, as zlib), and Tor Browser's bridges
  (`https://bridges.torproject.org/moat/circumvention/builtin`, and Conjure's line of its `pt_config.json`), one on a line.
- `.env`: SlipNet's key for its encrypted links. Without it a build asks the user for it.
- The Android signing key, installers (`build/`), caches.

## Build

Linux x64: `packaging/build-deb.sh` builds Jiyu and its service into `dist/`
(version in `Cargo.toml`, `service/`, `net/` and `android/` too, and in `android/AndroidManifest.xml` with a higher
`versionCode`). The package's has an epoch, `1:`, as 1.0.0 came after 9.9.41.
`packaging/build-arch.sh` makes Arch's package out of that deb, with nothing compiled again.

GitHub builds all three (`.github/workflows/build.yml`, by hand or for a tag `v*`, in the private repository `xdcore/jiyu`), with the same
scripts. What git does not have comes from the repository's secrets: `PSIPHON_TACTICS` (base64), `TOR_BUILT_IN`, `SLIPNET_KEY` and
`ANDROID_KEYSTORE` (base64), the key that the phone's Jiyu is signed with. A run on `main` or a tag whose builds all pass
makes the release `v<version>`, with Arch's package made there out of the deb; one that is there already is left as it is and the run fails: raise the version first.

Windows x64, on Linux: `packaging/build-windows.sh` makes `dist/Jiyu-<version>-setup.exe` (mingw's posix g++, nasm, NSIS; here the last two are
unpacked in `build/windows/`). `packaging/windows/parts.sh` gets Wintun, WinDivert and WebView2's loader, each by its hash. The installer is not
signed, so Windows warns of an unknown publisher.

Android arm64: `android/build.sh`, into `dist/android/` (needs the SDK, NDK 30, JDK 17; signs with the debug
keystore, or `JIYU_KEYSTORE` and `JIYU_KEY_ALIAS`).

## Never

- Change the Android signing key, `applicationId` or the Windows `AppId`: updates would no longer install in place.
- Commit keys, real configs, server IPs, or anything personal.
- Download tools or SDKs without asking the owner.
- Work around an engine's bug in the UI; fix it in the layer it belongs to.
- Reuse, look for or unseal a Proton key for a live test. Keys the owner gave are revoked after the test; if a
  test needs one, stop and ask the owner for it, then delete it after the test. `jiyu open proton`, with the owner's password, is
  allowed: the app keeps the key to itself. Reading `proton.json` is not.
