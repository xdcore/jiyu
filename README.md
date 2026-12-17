# Jiyu

A VPN client UI in Rust and [Slint](https://slint.dev). It drives the Go core of hiddify-core over
its gRPC API (`proto/`), and is replacing a Flutter UI screen by screen.

For now: Linux; profiles of every kind the core reads (subscription links, share links, sing-box,
Clash, WireGuard and OpenVPN configs); the General, DNS, Routing (LAN and Iran direct, with
Chocolate4U's rule-sets downloaded by the app), UDP noise and MHR settings. A profile's configs are listed
one by one, as in v2rayNG: one is picked, edited on its own page, and only it runs when connected.
Subscriptions show their traffic and days left, and download with their own user agent through
Direct, Fragment, WARP or MHR (the route needs a core with FetchUrl's route field).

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
