# Jiyu

A VPN client UI in Rust and [Slint](https://slint.dev). It drives the Go core of hiddify-core over
its gRPC API (`proto/`), and is replacing a Flutter UI screen by screen.

For now: Linux, WireGuard profiles, and the General, DNS and UDP noise settings.

## Build and run

Needs Rust (stable) and `protoc`. On Linux it runs the core installed at `/opt/hiddify/HiddifyCli`
(or the path in `JIYU_CORE`) and connects through the VPN service installed with it.

```bash
cargo build --release
./target/release/jiyu
```
