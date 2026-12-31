#!/bin/sh
# The servers end to end, in namespaces of their own (no password, the host's network untouched): a client's, with Jiyu's own service; the
# server's; and the internet's, which knows no way back to the tunnel's addresses. Prints ok/FAIL lines, and with NUMBERS=1 the speeds.
# Usage: jiyu_serverside/test.sh
# ONLY=stealth, vmess, shared (all three on one port, four clients at once) or installs; WAYS="udp tcp worker", some, so that runs side by side take a minute; BUILT=1: nothing is built; SERVERS: their folder (target/debug); SERVICE_BIN: another build of the service; KEEP: a folder for the logs
set -eu
if [ "${TEST_INNER:-}" != 1 ]; then
  cd "$(dirname "$0")/.."
  export PATH="$HOME/.cargo/bin:$PATH"
  [ -z "${NUMBERS:-}" ] || . service/tests/cores.sh
  [ -n "${BUILT:-}" ] || cargo build -q --offline -p jiyu-service -p jiyu-serverside --bins --examples
  export root="$PWD" work="$(mktemp -d)"
  export servers="${SERVERS:-$root/target/debug}"
  trap '[ -z "${KEEP:-}" ] || cp "$work"/*.log "$KEEP"/; rm -rf "$work"' EXIT
  mkdir -p "$work/data" "$work/run" "$work/empty" "$work/www"
  head -c 48 /dev/urandom | base64 | tr -d '\n=' >"$work/data/control.secret"
  chmod 600 "$work/data/control.secret"
  echo hello >"$work/www/hello"
  truncate -s 300M "$work/www/big"
  truncate -s 100000000 "$work/www/big100"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=worker.test -addext subjectAltName=DNS:worker.test -days 2 \
    -keyout "$work/tls.key" -out "$work/tls.crt" 2>/dev/null
  TEST_INNER=1 unshare -rnm sh -eu "$0"
  exit
fi

trap 'kill $bg 2>/dev/null || true' EXIT
mount --bind "$work/empty" /run/dbus 2>/dev/null || true
mount --bind "$work/empty" /run/systemd 2>/dev/null || true
export DBUS_SYSTEM_BUS_ADDRESS=unix:path=/nonexistent
ip link set lo up
unshare -n sleep 1800 & server=$!
unshare -n sleep 1800 & site=$!
bg="$server $site"
sleep 0.3
S="nsenter -t $server -n" W="nsenter -t $site -n"
ip link add v0 type veth peer name v1 netns "$server"
ip addr add 10.99.0.2/24 dev v0
ip link set v0 up
ip route add default via 10.99.0.1
$S ip link set lo up
$S ip addr add 10.99.0.1/24 dev v1
$S ip link set v1 up
$S ip link add s0 type veth peer name s1 netns "$site"
$S ip addr add 203.0.113.1/24 dev s0
$S ip link set s0 up
$S ip route add 1.1.1.1 via 203.0.113.80
$S ip route add 192.168.77.1 via 203.0.113.80
$W ip link set lo up
$W ip addr add 203.0.113.80/24 dev s1
$W ip addr add 203.0.113.53/24 dev s1
$W ip link set s1 up
$W ip addr add 1.1.1.1/32 dev lo # answers the MTU's test
$W ip addr add 192.168.77.1/32 dev lo # another computer of the server's own network
# WireGuard's own messages, by their first four bytes: none is ever to be seen
# (what a packet has after its flags, the receiver and the counter, is looked at by numbers())
$S nft -f - <<'RULES'
table inet seen {
	counter wireguard { }
	counter quic { }
	counter noise { }
	chain both {
		udp dport 3074 @ih,0,32 { 0x01000000, 0x02000000, 0x03000000, 0x04000000 } counter name "wireguard" return
		udp sport 3074 @ih,0,32 { 0x01000000, 0x02000000, 0x03000000, 0x04000000 } counter name "wireguard" return
		udp dport 3074 @ih,0,32 0x00010000 counter name "noise" return
		meta l4proto udp @ih,0,2 1 counter name "quic"
	}
	chain input { type filter hook input priority -5; udp dport 3074 jump both; }
	chain output { type filter hook output priority -5; udp sport 3074 jump both; }
}
RULES
helpers="$root/service/tests/wg_helpers.py"
$W python3 -I "$helpers" dns 203.0.113.53 site.test=203.0.113.80 & bg="$bg $!"
$W python3 -I "$helpers" sink 203.0.113.80 8081 & bg="$bg $!"
$W python3 -I -m http.server --bind 0.0.0.0 -d "$work/www" 8080 2>>"$work/http.log" >/dev/null & bg="$bg $!"

export JIYU_SERVICE_DATA="$work/data" HIDDIFY_ADMIN_BG_DATA="$work/data" JIYU_SERVICE_RUN="$work/run"
export JIYU_SERVICE_LISTEN=127.0.0.1:18030 JIYU_ENGINE_NO_RESOLVED=1 SSL_CERT_FILE="$work/tls.crt"
"${SERVICE_BIN:-$root/target/debug/jiyu-service}" run >"$work/service.log" 2>&1 &
svc=$!
bg="$bg $svc"
probe="$root/target/debug/examples/probe"
export OWNER_PID=$$
. "$root/service/tests/lib.sh"
sleep 1
export SETTINGS='{"enable-tun":true,"chain-status":"off","log-level":"warn","log-file":"/dev/null","remote-dns-address":"udp://203.0.113.53","direct-dns-address":"udp://203.0.113.53","wireguard-noise":{"level":"stun"}}'

config() { # a jiyu:// link as the import makes it; $2: another address to go to, and its port
  python3 -I - "$1" "${2:-}" <<'PY'
import json, sys, urllib.parse as u
link = u.urlsplit(sys.argv[1]); q = dict(u.parse_qsl(link.query.replace("+", "%2B")))
host, port = (sys.argv[2].split(":") + [link.port])[:2] if sys.argv[2] else (link.hostname, link.port)
print(json.dumps({"endpoints": [{"type": "wireguard", "tag": "w", "mtu": 0, "address": [q["address"]], "private_key": u.unquote(link.username),
  "stealth": {"way": q["way"], "host": link.hostname if sys.argv[2] and q["way"] == "worker" else q.get("host", "")},
  "peers": [{"address": host, "port": int(port), "public_key": q["publickey"], "allowed_ips": ["0.0.0.0/0"], "persistent_keepalive_interval": 25}]}]}))
PY
}
opens() { [ "$(curl -s -m 3 http://203.0.113.80:8080/hello)" = hello ]; }
within() { i=0; while [ $i -lt $(($1 * 5)) ]; do opens && return 0; sleep 0.2; i=$((i + 1)); done; return 1; }
mem() { awk -v what="$1" '/^VmHWM/ {most = $2} /^VmRSS/ {now = $2} END {printf "%s: %.1f MB, %.1f at the most\n", what, now / 1024, most / 1024}' /proc/$2/status; }
cost() { # what a way adds, in IP packets on the wire with nothing joined by the kernel: a game's packets, 100 bytes each way, 100 a second; and a download
  for end in "ethtool -K v0" "$S ethtool -K v1"; do $end gso off tso off gro off tx-udp-segmentation off >/dev/null 2>&1 || true; done
  python3 -I - "$1" <<'PY'
import json, subprocess, sys
def seen():
    all = json.loads(subprocess.check_output(["ip", "-s", "-j", "link", "show", "v0"]))[0]["stats64"]
    # each has 14 bytes of Ethernet's
    return [all[way]["bytes"] - 14 * all[way]["packets"] for way in ("tx", "rx")]
def by(*command):
    before = seen(); subprocess.run(command, stdout=subprocess.DEVNULL, check=True); return [b - a for a, b in zip(before, seen())]
subprocess.run(["ping", "-c", "3", "-i", "0.2", "203.0.113.80"], stdout=subprocess.DEVNULL)
up, down = by("ping", "-q", "-s", "72", "-c", "300", "-i", "0.01", "203.0.113.80")
print(f"{sys.argv[1]}: a packet of 100 bytes is {up / 300:.0f} up and {down / 300:.0f} down on the wire")
up, down = by("curl", "-s", "-o", "/dev/null", "http://203.0.113.80:8080/random20")
print(f"{sys.argv[1]}: a download is {100 * down / 2e7 - 100:.1f}% longer on the wire, and {100 * up / 2e7:.1f}% of it goes up")
PY
  for end in "ethtool -K v0" "$S ethtool -K v1"; do $end gso on tso on gro on tx-udp-segmentation on >/dev/null 2>&1 || true; done
}

site() { # the settings $1 get a certificate and a site
  mkdir -p "$work/site/about"
  echo '<h1>A page</h1>' >"$work/site/index.html"; echo '<h1>About</h1>' >"$work/site/about/index.html"; echo no >"$work/site/.hidden"
  ln -sf /etc/passwd "$work/site/passwd"
  python3 -I - "$1" "$work" <<'PY'
import json, sys
path, work = sys.argv[1:]
s = json.load(open(path)); s.update(domain="worker.test", certificate=work + "/tls.crt", key=work + "/tls.key", site=work + "/site"); json.dump(s, open(path, "w"))
PY
}
strangers() { # what a prober finds at $1, which speaks the versions $2; $3: the paths that are users', which are to look like any other
  $W python3 -I - "$@" <<'PY'
import os, re, socket, ssl, subprocess, sys
host, versions, *secret = sys.argv[1:]
bad = 0
def check(what, fine, seen=""):
    global bad
    print(("ok   " if fine else "FAIL ") + f"{host}: {what}", "" if fine else seen); bad += not fine
def ask(version, path="/", *more):
    out = subprocess.run(["curl", "-s", "-i", "-m", "8", "--path-as-is", "--cacert", os.environ["SSL_CERT_FILE"], "--resolve", f"worker.test:443:{host}", version, *more, "https://worker.test" + path], capture_output=True).stdout.decode(errors="replace")
    head, _, body = out.partition("\r\n\r\n")
    lines = head.lower().split("\r\n")
    fields = dict(l.split(": ", 1) for l in lines[1:] if ": " in l)
    return (lines[0].split() + ["", ""])[1], fields, body, lines[0]
for version in versions.split():
    status, fields, body, first = ask(version)
    want = {"--http1.1": "http/1.1", "--http2": "http/2"}[version]
    check(f"{version}: the page, by a certificate that is verified", status == "200" and body == "<h1>A page</h1>\n" and first.startswith(want), (first, fields, body))
    check(f"{version}: a site's headers", fields.get("content-type") == "text/html; charset=utf-8" and fields.get("content-length") == "16" and "gmt" in fields.get("date", ""), fields)
    check(f"{version}: a page in a folder", ask(version, "/about/")[2] == "<h1>About</h1>\n")
    nothing = ask(version, "/nothing")
    check(f"{version}: no such page", nothing[0] == "404" and nothing[1].get("content-type") == "text/html" and "404 Not Found" in nothing[2], nothing)
    same = lambda a: (a[0], {k: v for k, v in a[1].items() if k != "date"}, a[2]) == (nothing[0], {k: v for k, v in nothing[1].items() if k != "date"}, nothing[2])
    for path in ["/../../etc/passwd", "/%2e%2e/%2e%2e/etc/passwd", "/passwd", "/.hidden", *secret]:
        a = ask(version, path); check(f"{version}: {'a path of the users' if path in secret else path} is no other than that", same(a), a)
    a = ask(version, "/", "-I"); check(f"{version}: HEAD", a[0] == "200" and a[1].get("content-length") == "16" and not a[2], a)
    for method in ["POST", "PUT", "OPTIONS", "DELETE"]:
        a = ask(version, "/", "-X", method, "-d", "x=1"); check(f"{version}: {method}", a[0] == "405" and a[1].get("allow") == "get, head" and "405" in a[2], a)
context = ssl.create_default_context(cafile=os.environ["SSL_CERT_FILE"])
def raw(data, tls=True, wait=5):
    s = socket.create_connection((host, 443), 5)
    if tls: s = context.wrap_socket(s, server_hostname="worker.test")
    s.settimeout(wait); s.sendall(data); got = b""
    try:
        while d := s.recv(65536): got += d
        return got, True
    except socket.timeout: return got, False
    except OSError as e: return got, True
# an initiation by the shape, from nobody; the same of data; frames of the four types; and what is no frame
for what, data in {"an initiation of nobody's": b"\0\x94\1\0\0\0" + os.urandom(144), "data of nobody's": b"\0\x40\4\0\0\0" + os.urandom(60), "zeros": bytes(200), "a frame of type 1": b"\x40" + os.urandom(99),
        "a frame of type 2": b"\x80\x20" + os.urandom(99), "a frame of type 3": b"\xff" * 99, "a word": b"hello\r\n\r\n", "SSH": b"SSH-2.0-OpenSSH_9.6\r\n"}.items():
    got, closed = raw(data); check(f"{what}, in TLS: 400, and closed", got.startswith(b"HTTP/1.1 400 Bad Request\r\n") and closed, (got, closed))
if "http1" in versions:
    got, closed = raw(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", False); check("a request with no TLS: 400, and closed", got.startswith(b"HTTP/1.1 400 ") and closed, (got, closed))
    got, closed = raw(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n" * 2, wait=2); check("two requests on one connection, which stays", got.count(b"HTTP/1.1 200 OK") == 2 and not closed, (got, closed))
    for path in secret:
        upgrade = f"GET {path} HTTP/1.1\r\nHost: a\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nConnection: close\r\n\r\n".encode()
        got, _ = raw(upgrade); check("half an upgrade at a path of the users'", got.startswith(b"HTTP/1.1 404 "), got)
sys.exit(bad > 0)
PY
}
strange() { if strangers "$@" >"$work/strangers.log" 2>&1; then echo "ok   a stranger at $1 ($2) finds a web server: $(grep -c '^ok' "$work/strangers.log") checks"; else grep -v '^ok' "$work/strangers.log"; fails=$((fails + 1)); fi; }

numbers() { # of the packets of a tunnel each way (PACKETS=13500: for 135 s, past a new session): no two have the same bytes in the place of WireGuard's receiver, nor does any bit there stand still
  ping -q -c $((${PACKETS:-200} + 100)) -i 0.01 -s 200 203.0.113.80 >/dev/null & pinged=$!
  $S python3 -I - ${PACKETS:-200} <<'PY' && echo "ok   no session's number on the wire" || { echo "FAIL no session's number on the wire"; fails=$((fails + 1)); }
import socket, sys
s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3)); s.bind(("v1", 0)); s.settimeout(5)
seen = {"to the server": [], "from it": []}
while min(map(len, seen.values())) < int(sys.argv[1]):
    p, about = s.recvfrom(65535)
    if about[1] != 0x0800 or p[9] != 17: continue
    at = (p[0] & 15) * 4
    ports, data = (int.from_bytes(p[at:at + 2]), int.from_bytes(p[at + 2:at + 4])), p[at + 8:]
    # one at a time, a packet of the ping's: nothing joined
    if 3074 in ports and len(data) == 253: seen["to the server" if ports[1] == 3074 else "from it"].append(data[1:5])
for way, ids in seen.items():
    n = [int.from_bytes(i) for i in ids]; any_, all_ = 0, 0xffffffff
    for i in n: any_ |= i; all_ &= i
    if len(set(n)) < len(n) - 1 or any_ != 0xffffffff or all_: raise SystemExit(f"{way}: {len(set(n))} of {len(n)}, {any_:08x} {all_:08x}")
PY
  wait $pinged || true
  echo "handshakes so far: $(grep -c 'a handshake by UDP' "$work/stealth.log")"
}

stealth() {
  export JIYU_SERVERS="$work/etc"
  mkdir -p "$JIYU_SERVERS"
  "$servers/jiyu-stealth" add one 10.99.0.1 >/dev/null
  "$servers/jiyu-stealth" add two >/dev/null
  sed -i 's/"worker": ""/"worker": "worker.test"/' "$JIYU_SERVERS/jiyu-stealth.json"
  links=$("$servers/jiyu-stealth" links | grep '^jiyu://' | head -3)
  check "the settings are root's alone" "[ \$(stat -c %a $JIYU_SERVERS/jiyu-stealth.json) = 600 ]"
  start() { $S env JIYU_SERVER_TELL=1 "$servers/jiyu-stealth" run >>"$work/stealth.log" 2>&1 & stealth=$!; bg="$bg $stealth"; sleep 1; }
  start
  # what a Worker does: TLS ends there, and the request goes on as it is
  $S python3 -I - "$work/tls.crt" "$work/tls.key" <<'PY' &
import asyncio, ssl, sys
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(*sys.argv[1:]); c.set_alpn_protocols(["http/1.1"])
async def pump(a, b):
    try:
        while d := await a.read(65536): b.write(d); await b.drain()
    except OSError: pass
    b.close()
async def one(r, w):
    # one thread: two on one TLS socket of Python's stand still now and then
    r2, w2 = await asyncio.open_connection("127.0.0.1", 3074)
    await asyncio.gather(pump(r, w2), pump(r2, w))
async def main():
    async with await asyncio.start_server(one, "10.99.0.1", 8443, ssl=c) as s: await s.serve_forever()
asyncio.run(main())
PY
  bg="$bg $!"
  for i in $(seq 50); do nc -z 10.99.0.1 8443 2>/dev/null && break; sleep 0.2; done
  for way in ${WAYS:-udp tcp worker}; do
    link=$(echo "$links" | grep "way=$way&")
    export CONFIG="$(config "$link" "$([ $way != worker ] || echo 10.99.0.1:8443)")"
    echo "--- Jiyu Stealth, $way"
    $probe start >"$work/start-$way.log" 2>&1 || cat "$work/start-$way.log"
    if within 8; then echo "ok   $way: a site opens"; else echo "FAIL $way: a site opens"; fails=$((fails + 1)); fi
    check "$way: by the server's own address" "tail -1 '$work/http.log' | grep -q '^203.0.113.1 '"
    check "$way: names" '[ "$(dig +short +tries=1 +time=3 @172.19.0.53 site.test)" = 203.0.113.80 ]'
    check "$way: not into the server's own network" '! curl -s -m 2 http://192.168.77.1:8080/hello | grep -q hello'
    cost $way
    mem "$way, the server's memory with one user" $stealth
    whole "$way: every byte of 3 files of 100 MB each way" 203.0.113.80 1 1
    if [ -n "${NUMBERS:-}" ]; then
      echo "$way: ping ms, min/avg/max: $(ping -q -c 200 -i 0.01 203.0.113.80 | sed -n 's/.*= \([0-9./]*\) .*/\1/p')"
      echo "$way: down $(speed down)"; echo "$way: up $(speed up)"
    fi
    if [ $way = udp ]; then
      $S nft list counters table inet seen | tr -d '\n\t' >"$work/seen.log"
      check "nothing on the wire is WireGuard's" "grep -q 'wireguard {[ ]*packets 0 ' $work/seen.log && grep -q 'quic {[ ]*packets [1-9]' $work/seen.log && grep -q 'noise {[ ]*packets [1-9]' $work/seen.log"
      numbers
      # the user goes to another network: the same tunnel, from another address
      ip addr add 10.99.0.3/24 dev v0; ip addr del 10.99.0.2/24 dev v0; ip route replace default via 10.99.0.1
      if within 40; then echo "ok   another network"; else echo "FAIL another network"; fails=$((fails + 1)); fi
      ip addr add 10.99.0.2/24 dev v0; ip addr del 10.99.0.3/24 dev v0; ip route replace default via 10.99.0.1
      kill $stealth; sleep 1
      check "it leaves no rules behind" "! $S nft list table inet jiyu_stealth"
      start
      if within 60; then echo "ok   a server that started again"; else echo "FAIL a server that started again"; fails=$((fails + 1)); fi
    fi
    $probe stop >/dev/null 2>&1; sleep 1
  done
  # whoever knocks without a key hears nothing
  $S python3 -I - <<'PY' && echo "ok   silent to strangers" || { echo "FAIL silent to strangers"; fails=$((fails + 1)); }
import os, socket
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(1); u.connect(("127.0.0.1", 3074))
for n in list(range(1, 200)) + [1200] * 50: u.send(bytes([0x40 | os.urandom(1)[0] & 0x1f]) + os.urandom(n))
try: u.recv(2000); raise SystemExit("an answer")
except socket.timeout: pass
PY
  kill $stealth; sleep 0.5
  # with no certificate and no site: a new machine's web server
  sed -i 's/"domain": ""/"domain": "a.test"/' "$JIYU_SERVERS/jiyu-stealth.json"
  start
  check "a certificate of its own has a name, and lives a year" "$S sh -c 'echo | openssl s_client -connect 127.0.0.1:443 2>/dev/null' | openssl x509 -noout -subject -ext subjectAltName -checkend 30000000 | tr -d ' \n' | grep -q 'CN=a.test.*DNS:a.test.*notexpire'"
  for version in --http1.1 --http2; do
    check "with no site a stranger's $version request: a page that says 404" "$S curl -sk -m 5 $version https://127.0.0.1/ -w '%{http_code} %{content_type}' | tr -d '\n' | grep -q '404 Not Found.*404 text/html$'"
  done
  check "and so on the Worker's port" "$S curl -s -m 5 http://127.0.0.1:3074/ | grep -q '404 Not Found'"
  kill $stealth
}

xrays() { # $1's server set up with a user, reached at $2, and Xray's configs for it
  "$servers/jiyu-vmess-$1" add one $2 >/dev/null
  site "$JIYU_SERVERS/jiyu-vmess-$1.json"
  python3 -I - "$JIYU_SERVERS/jiyu-vmess-$1.json" "$work" $1 $2 <<'PY'
import json, sys
path, work, kind, host = sys.argv[1:]
s = json.load(open(path)); s.update(dns="203.0.113.53"); json.dump(s, open(path, "w"))
stream = {"network": kind, "security": "tls", "tlsSettings": {"serverName": "worker.test", "certificates": [{"usage": "verify", "certificateFile": work + "/tls.crt"}]}}
stream.update({"wsSettings": {"path": s["path"], "host": "worker.test"}} if kind == "ws" else {"grpcSettings": {"serviceName": s["service"]}})
for security in ["auto", "chacha20-poly1305", "none"]:
    json.dump({"log": {"loglevel": "warning"}, "inbounds": [{"port": {"ws": 1080, "grpc": 1081}[kind], "listen": "127.0.0.1", "protocol": "socks", "settings": {"udp": True}}],
        "outbounds": [{"protocol": "vmess", "settings": {"vnext": [{"address": host, "port": s["port"], "users": [{"id": s["users"][0]["id"], "security": security}]}]}, "streamSettings": stream}]},
        open(f"{work}/xray-{kind}-{security}.json", "w"))
PY
}

secret() { python3 -I -c 'import json, sys; s = json.load(open(sys.argv[1])); print(s["path"] if "path" in s else "/" + s["service"] + "/Tun")' "$JIYU_SERVERS/jiyu-vmess-$1.json"; }
vmess() { # by Xray's own client: another's idea of the protocol than ours
  export JIYU_SERVER_PRIVATE=1 JIYU_SERVER_TELL=1
  for kind in ws grpc; do
    export JIYU_SERVERS="$work/etc-$kind"
    mkdir -p "$JIYU_SERVERS"
    xrays $kind 10.99.0.1
    $S "$servers/jiyu-vmess-$kind" run >"$work/vmess-$kind.log" 2>&1 & vmess=$!; bg="$bg $vmess"
    sleep 1
    export port=$([ $kind = ws ] && echo 1080 || echo 1081)
    mem "VMess $kind, its memory with nobody" $vmess
    want=$(sha256sum <"$work/www/random100")
    for security in auto chacha20-poly1305 none; do
      "$root/target/servers/xray" run -c "$work/xray-$kind-$security.json" >"$work/xray-$kind-$security.log" 2>&1 & xray=$!; bg="$bg $xray"
      sleep 1
      check "VMess $kind, Xray's client, $security: a name" '[ "$(curl -s -m 5 --socks5-hostname 127.0.0.1:$port http://site.test:8080/hello)" = hello ]'
      check "VMess $kind, Xray's client, $security: 100 MB" "[ \"\$(curl -s -m 60 --socks5-hostname 127.0.0.1:$port http://203.0.113.80:8080/random100 | sha256sum)\" = '$want' ]"
      kill $xray; sleep 0.3
    done
    mem "VMess $kind, its memory after three downloads" $vmess
    strange 203.0.113.1 "$([ $kind = ws ] && echo --http1.1 || echo '--http1.1 --http2')" $(secret $kind)
    kill $vmess
  done
}

installs() { # as a service, with the system's folders and its systemctl ours
  export JIYU_SERVERS="$work/etc-installs"
  mkdir -p "$JIYU_SERVERS" "$work/bin" "$work/units" "$work/fake"
  mount --bind "$work/bin" /usr/local/bin
  mount --bind "$work/units" /etc/systemd/system
  printf '#!/bin/sh\necho "$*" >>%s\n[ "$1" != is-active ] || [ -e %s ]\n' "$work/systemctl.log" "$work/up" >"$work/fake/systemctl"
  chmod +x "$work/fake/systemctl"
  export PATH="$work/fake:$PATH"
  check "with no user there is nothing to install" "! '$servers/jiyu-stealth' install"
  "$servers/jiyu-stealth" add one 10.99.0.1 >/dev/null
  check "a service that does not stay up is said to" "! '$servers/jiyu-stealth' install && '$servers/jiyu-stealth' install 2>&1 | grep -q 'does not stay up'"
  touch "$work/up"
  check "installed" "'$servers/jiyu-stealth' install"
  check "and again from where it is" "/usr/local/bin/jiyu-stealth install"
  check "the program is there" "cmp '$servers/jiyu-stealth' /usr/local/bin/jiyu-stealth"
  check "its unit is one" "systemd-analyze verify /etc/systemd/system/jiyu-stealth.service && grep -q '^ExecStart=/usr/local/bin/jiyu-stealth run' /etc/systemd/system/jiyu-stealth.service"
  check "enabled and started" "grep -q '^enable jiyu-stealth' $work/systemctl.log && grep -q '^restart jiyu-stealth' $work/systemctl.log"
  # what an agent is told to do with a port that is taken
  $S python3 -I -m http.server 443 >/dev/null 2>&1 & taken=$!; bg="$bg $taken"; sleep 0.5
  $S timeout 5 "$servers/jiyu-stealth" run >"$work/taken.log" 2>&1 || true
  check "a taken port is named" "grep -q 'port 443' $work/taken.log"
  kill $taken
}

shared() { # one server and one port: two users of Stealth, by TCP and by UDP, and Xray's two clients, all at once
  export JIYU_SERVERS="$work/etc-shared"
  mkdir -p "$JIYU_SERVERS" "$work/data2" "$work/run2"
  "$servers/jiyu-stealth" add one 10.99.0.1 >/dev/null
  "$servers/jiyu-stealth" add two >/dev/null
  xrays ws 203.0.113.1
  xrays grpc 203.0.113.1
  site "$JIYU_SERVERS/jiyu-stealth.json"
  check "VMess is not installed beside it on the same port" "! '$servers/jiyu-vmess-ws' install && '$servers/jiyu-vmess-ws' install 2>&1 | grep -q 'restart jiyu-stealth'"
  # the second user, elsewhere, with a service of their own
  unshare -n sleep 1800 & other=$!; bg="$bg $other"; sleep 0.3
  O="nsenter -t $other -n"
  $S ip link add o1 type veth peer name o0 netns "$other"
  $S ip addr add 10.98.0.1/24 dev o1; $S ip link set o1 up
  $O ip link set lo up; $O ip addr add 10.98.0.2/24 dev o0; $O ip link set o0 up; $O ip route add default via 10.98.0.1
  cp -p "$work/data/control.secret" "$work/data2/"
  $O env JIYU_SERVICE_DATA="$work/data2" HIDDIFY_ADMIN_BG_DATA="$work/data2" JIYU_SERVICE_RUN="$work/run2" "${SERVICE_BIN:-$root/target/debug/jiyu-service}" run >"$work/service2.log" 2>&1 & bg="$bg $!"
  $S env JIYU_SERVER_TELL=1 "$servers/jiyu-stealth" run >"$work/stealth.log" 2>&1 & stealth=$!; bg="$bg $stealth"
  for kind in ws grpc; do
    $W "$root/target/servers/xray" run -c "$work/xray-$kind-auto.json" >"$work/xray-$kind.log" 2>&1 & bg="$bg $!"
  done
  sleep 2
  links=$("$servers/jiyu-stealth" links | grep '^jiyu://')
  echo "--- one server, port 443: Jiyu Stealth, VMess over WebSocket and over gRPC"
  mem "its memory with nobody" $stealth
  check "with no Worker 3074 is closed to TCP, and open to UDP" "[ -z \"\$($S ss -Hltn 'sport = :3074')\" ] && [ -n \"\$($S ss -Hlun 'sport = :3074')\" ]"
  check "the link has the certificate's name" "echo '$links' | grep -q 'way=tcp&host=worker.test&'"
  check "one program has the port" "[ \$($S ss -Hltn 'sport = :443' | wc -l) = 1 ]"
  CONFIG="$(config "$(echo "$links" | grep 'way=tcp&' | head -1)")" $probe start >"$work/start-one.log" 2>&1 || cat "$work/start-one.log"
  CONFIG="$(config "$(echo "$links" | grep 'way=udp&' | tail -1)" 10.98.0.1:3074)" $O env JIYU_SERVICE_DATA="$work/data2" $probe start >"$work/start-two.log" 2>&1 || cat "$work/start-two.log"
  within 8 || true
  want=$(sha256sum <"$work/www/random100")
  get() { # $1: whose, then where and by what
    name=$1; shift
    [ "$("$@" -s -m 90 http://203.0.113.80:8080/random100 | sha256sum)" = "$want" ] && touch "$work/got-$name" || true
  }
  get tcp curl & a=$!
  get udp $O curl & b=$!
  get ws $W curl --socks5-hostname 127.0.0.1:1080 & c=$!
  get grpc $W curl --socks5-hostname 127.0.0.1:1081 & d=$!
  # and those who probe it meanwhile
  strange 203.0.113.1 "--http1.1 --http2" $(secret ws) $(secret grpc)
  wait $a $b $c $d
  for name in tcp udp ws grpc; do check "100 MB, with the three others at the same time: $name" "[ -e $work/got-$name ]"; done
  mem "its memory after four downloads at once" $stealth
  # one user breaks off in the middle: the other's download goes on
  $O curl -s -m 60 -o /dev/null http://203.0.113.80:8080/big & sleep 1
  get rest curl & a=$!
  sleep 1; $O ip link set o0 down
  wait $a
  check "one user's line is cut: the other's 100 MB come whole" "[ -e $work/got-rest ]"
  # a renewed certificate and another page, with a user on it
  serial() { $W sh -c 'echo | openssl s_client -connect 203.0.113.1:443 -servername worker.test 2>/dev/null' | openssl x509 -noout -serial; }
  was=$(serial)
  cp "$work/tls.crt" "$work/old.crt"
  : >"$work/tls.crt"; echo half >"$work/site/index.html"; kill -HUP $stealth; sleep 1
  check "a certificate that cannot be read leaves the old one, and its page" "[ '$was' = '$(serial)' ] && $W curl -sk -m 5 https://203.0.113.1/ | grep -q 'A page'"
  openssl req -x509 -key "$work/tls.key" -subj /CN=worker.test -addext subjectAltName=DNS:worker.test -days 2 -out "$work/tls.crt" 2>/dev/null
  get renewed curl & a=$!
  sleep 0.5; echo new >"$work/site/index.html"; kill -HUP $stealth; sleep 1
  check "a renewed one is there, and the new page" "[ -n '$was' ] && [ '$was' != '$(serial)' ] && $W curl -sk -m 5 https://203.0.113.1/ | grep -q new"
  wait $a
  check "a user's download goes on meanwhile" "[ -e $work/got-renewed ]"
  $probe stop >/dev/null 2>&1 || true
  kill $stealth
}

head -c 100000000 /dev/urandom >"$work/www/random100"
head -c 20000000 "$work/www/random100" >"$work/www/random20"
for one in ${ONLY:-stealth vmess shared installs}; do $one; done
kill $svc 2>/dev/null || true
echo "failed: $fails"
[ $fails = 0 ]
