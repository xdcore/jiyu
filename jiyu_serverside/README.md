# Jiyu's servers

Four programs for a Linux x64 server, on the app's own code (`../net`). Each is one file, with settings of its own, and does without the others.
[INSTALL.md](INSTALL.md) is how they are put on a server, step by step, for a person or an agent.

| Program | What it speaks | Port |
|---|---|---|
| `jiyu-stealth` | Jiyu Stealth, which Jiyu alone connects to: UDP with the look of a video call, and TCP in TLS or behind a Worker | 3478 UDP, 443 TLS, 3478 TCP for the Worker |
| `jiyu-vmess-ws` | VMess, WebSocket, TLS | 443 TLS |
| `jiyu-vmess-grpc` | VMess, gRPC, TLS | 443 TLS |
| `jiyu-mhr` | What MHR carries everything by: pieces of a stream in the web requests of the user's Apps Script | 8000 TCP |

`jiyu_serverside/build.sh` makes them, static, in `dist/server/`, with all that goes to the server; with a program's name, that one alone. `test.sh` tries them.

A port has one owner. So `jiyu-stealth` serves the other two's users as well, whose settings have the port that its own have as `tls_port`: once TLS is off, the first byte tells whose
a connection is. Whoever has no key finds a web server there, HTTP/1.1 and HTTP/2, with the settings' `site`, a folder: the paths and the service that are the users' answer a stranger as
any path that is not there, and what is no request at all gets a 400 (`strangers` in `test.sh`). A VMess server is a service by itself where there is no Stealth, or on another `port`.

## Jiyu Stealth

- `udp`: for games. Straight to the server; each socket begins as a call's client does at its TURN server, then a packet is that channel's,
  with RTP's header and 41 bytes of ours in all around it, WireGuard's own are 32 and up to 15 of padding. Whoever has no key finds a TURN server with passwords, whose realm is `turn`: the domain is never said there.
- `tcp`: Proton's Stealth, WireGuard in a browser's TLS. A handshake and a keepalive, which have one length each, have a frame of a random one after them (`tunsafe::Send::padded`). For a network that drops UDP; a lost packet holds up those after it.
- `worker`: the same frames in a WebSocket, by Cloudflare. A Worker cannot send UDP on to a server, so there is no other way through one. Put `worker.js` in a Worker with the
  server's name in it (a DNS record that is not proxied), then the Worker's name (`x.workers.dev`, or a domain of its own) in the settings' `worker`, and `links` has that way too. For a
  clean IP put it in the config's address, and the Worker's name in its host. Cloudflare's terms do not allow a VPN on its self-serve plans: it may close the account.

A link is one device's, as WireGuard's: somebody with three devices has three, 253 at most on a server. Its ways are for one or the other, not both at once. Users reach the internet
alone, neither each other nor the server's own network, and what happens to one tunnel is nothing to the others.

## MHR

For when only Google is open. MHR alone fetches web pages; with `jiyu-mhr` behind the script it carries any TCP and UDP: Jiyu's stream goes in numbered pieces, each a request
that the script posts to `http://SERVER:8000/PATH` (`net/src/mhr/pieces.rs`). In the stream is VMess over gRPC, so Google sees no site and no content. It is a service by itself,
on a port of its own: `jiyu-stealth` does not serve it. Google's servers call it, so 8000 has to be open to everybody; who does not know the path finds a web server, with the
settings' `site`. The script's `WORKER_URL` stays empty, as a Worker does not go to a bare address. Google gives an account 20,000 fetches a day: a page some ten or twenty, a download
two for each MB, an upload six, and a tunnel that nobody uses one every five minutes: it is silent, as Psiphon's meek is.

`add` prints a line, `http://ID@SERVER:8000/PATH`, which goes in Settings > MHR > Your server. One line may be many people's, each with their own script.

## VMess

One link may be many people's at once. UDP goes from Jiyu's client and from those that send it as plain VMess; Xray's clients send it by Mux (XUDP), which is refused.
