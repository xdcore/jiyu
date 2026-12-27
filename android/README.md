# Jiyu for Android

The ARM64 app runs on Android 8.0 and up. Build from the Jiyu directory with
`./android/build.sh`. The output is `dist/android/Jiyu-arm64-v8a.apk`.

The script uses the Rust target `aarch64-linux-android`, JDK 17, zip, Android SDK
platform 34, Build Tools 36.0.0 and NDK 30.0.16248370 on Linux x86-64.
`ANDROID_HOME`, `ANDROID_NDK_HOME` and `BUILD_TOOLS` override the defaults.
Signing uses the existing Android debug keystore. To sign with another existing
key, set `JIYU_KEYSTORE` and `JIYU_KEY_ALIAS`. The package ID is still
`app.hiddify.com`. Installing over an older build replaces its UI. Android
Jiyu keeps its own profiles and does not migrate Flutter settings.

## On the phone

1. Tap **+**, paste a subscription URL, share links or a config of any kind Linux takes,
   then tap **Save**. Choose a profile from the picker and a server from
   the config card beside the power button. Use the profile's **⋯** menu to
   update a subscription or delete the selected profile. Deleting a subscription
   also removes its servers. The gauge beside the profile shows its delay (a URL
   test through a tunnel of its own); in the config list it tests one or all.
2. Tap the power button and grant Android's VPN permission. The service runs while
   the activity is in the background. **Connected** means the VPN interface and
   packet engine are ready. Each app connection opens its own proxy stream.
3. While connected, a notification names the profile and shows its speeds and totals, with
   **Disconnect**; it goes with the connection. The **Jiyu** tile of the quick settings connects
   the selected profile without opening the app, and disconnects it. It opens the app only
   when Android asks for the VPN permission, or Proton's certificate has run out.
4. Use **Settings → Routing** to add, order and switch Direct, Proxy and Block
   rules. Download source or binary rule-sets from the rule's details. Reconnect
   to apply edited rules and downloaded files. Domain-only rules can select the
   domestic DNS server or refuse the lookup. Android 10 and newer expose
   connection ownership for package-name rules.
5. **Settings → UDP noise** shares the desktop presets and custom packet count,
   size and delay. The selected level is used for compatible UDP handshakes.
   Set **Remote DNS** and **Domestic DNS** in **Settings → DNS**. Use an IP
   alone for UDP, or enter a URI such as `udp://1.1.1.1:53`, `tcp://1.1.1.1`,
   `tls://one.one.one.one`, `https://1.1.1.1/dns-query`, `quic://dns.adguard-dns.com`
   or `h3://1.1.1.1/dns-query`. Use `local` or `dhcp://` to take the active
   network's DNS address at connection time. Direct rules use Domestic DNS.
   The URL in **Settings → General** applies to Argo and Psiphon server tests.
   Proton tests use a DNS request inside the WireGuard tunnel.
6. Open **Built in** and choose **WARP**, **Psiphon**, **Tor**, **Proton**, **MHR**,
   **Fragment**, **DNSTT** or **Argo**. Use **⋯ → Edit** for the profile's settings and the power
   button to connect. Switch back to **Mine** to use an imported profile.
7. For MHR, enter your Apps Script deployment ID and its key. Use **Save CA**
   and Android's security settings to install the certificate for apps that
   support user CAs.
8. In **Settings → Proton**, sign in or choose **Create free guest account**.
   Account creation uses the current phone's Android information. If Proton
   requests a CAPTCHA, complete it in the app. Choose a server or Auto before
   connecting. The app stores the session using Android Keystore.

9. Open **☰ → CHAIN** and choose **Unblocker** (added hop first) or
   **Extra security** (added hop last). The route is shown in traffic order.
   To use **Config**, first select a server in **Mine** and then switch to
   **Built in**. Set up any Proton account required by either hop before connecting.
   Use **Off** to disable the chain. See the [shared chain notes](../README.md#chain-on-linux-and-android).

## Implementation and coverage

Android and Linux compile the same Slint `AppWindow` using the Fluent style.
`MainActivity` hosts Slint and requests Android's VPN permission.
`JiyuVpn` owns the tunnel descriptor and signals cancellation by closing
a pipe. The Rust worker runs the shared TCP stack, UDP flows and relays from
`jiyu-net`. It shares the Rust domain, CIDR and rule-set compiler with Linux.
The Android matcher adds package, port, network and protocol filters. The desktop and mobile clients
use the same VLESS/Trojan reader,
subscription user agent and single-outbound parser.

This build routes IPv4 TCP and UDP, including DNS (default 1.1.1.1), through one
imported config, of the same protocols as on Linux and on the same code
(`net/src/chain.rs`). IPv6 is blocked by the VPN. The app
UID is excluded to avoid tunnelling proxy sockets back into the VPN. Proxy host
lookups and subscription downloads, over the fetch route each has, use the underlying network. Unsupported subscription protocols are skipped.

Standalone Proton and WARP VPNs enable IPv6 only if Android has an IPv6 address
and default route, the tunnel has an IPv6 address, the MTU is at least 1280,
and a TCP handshake to Cloudflare or Google on port 443 succeeds inside the
tunnel within 2.5 seconds. No application data is sent. Otherwise the VPN
stays IPv4-only until a new start, and the VPN DNS listener returns empty AAAA
answers. A dual-stack link is checked again after an internal reconnect.
Fragment forwards TCP directly with the selected TLS settings and
forwards UDP directly. Argo uses the shared Rust proxy engine, and MHR serves
HTTP and HTTPS with the per-install CA and its own DNS mapping. Tor carries
TCP only, Psiphon UDP too, but for QUIC. Their remote DNS supports TCP, TLS and HTTPS;
plain DNS goes over TCP, and QUIC and HTTP/3 are rejected for remote DNS.
Proton's account operations use the Rust client shared with Linux and Android
device information from Java. The WireGuard UDP, TCP and Stealth links and
chain orchestration run in Rust.

The kill switch is Android's own: "Always-on VPN" with "Block connections without
VPN", in its VPN settings, which only the user can turn on; the Inbound page opens
them and says whether it is on. Android then starts Jiyu at the first unlock, and
Jiyu connects what was connected last and, behind the block, tries again until it
does. Direct rules keep working: Jiyu carries those connections over sockets of its
own, which the block leaves alone. An app given to `addDisallowedApplication`
instead would lose the network, so only Jiyu itself is.

Run `cargo test -p jiyu-android` on Linux. The packet test uses a datagram socket
pair and a local Trojan peer. For a real import check, point `LINKS` at a private
file containing a subscription URL or its response and run
`cargo test -p jiyu-android panel_response -- --ignored --nocapture`.
It prints the counts without opening connections to the listed proxies.

Proxy starts the local HTTP and SOCKS listener without creating a VPN interface.
In VPN mode the local listener is
optional, and Fake DNS can be enabled in DNS settings. Linux Router mode
requires system gateway access unavailable through Android's VpnService API.
