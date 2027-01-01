#!/bin/sh
# The servers end to end, in namespaces of their own (no password, the host's network untouched): a client's, with Jiyu's own service; the
# server's; and the internet's, which knows no way back to the tunnel's addresses. Prints ok/FAIL lines, and with NUMBERS=1 the speeds.
# Usage: jiyu_serverside/test.sh
# ONLY=stealth, vmess, shared (all three on one port, four clients at once), mhr (wants node), installs or line (a game beside a download, on a line that takes few packets up); WAYS="udp tcp worker", some, so that runs side by side take a minute; BUILT=1: nothing is built; SERVERS: their folder (target/debug); SERVICE_BIN: another build of the service; KEEP: a folder for the logs
set -eu
if [ "${TEST_INNER:-}" != 1 ]; then
  cd "$(dirname "$0")/.."
  export PATH="$HOME/.cargo/bin:$PATH"
  [ -z "${NUMBERS:-}" ] || . service/tests/cores.sh
  [ -n "${BUILT:-}" ] || cargo build -q --offline -p jiyu-service -p jiyu-serverside --bins --examples
  [ -n "${BUILT:-}" ] || cargo build -q --offline -p jiyu-net --example mhr_front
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
# The owner's network (2026-12-31): UDP is let through only in a flow that began as STUN, on TURN's port. And what is seen: WireGuard's
# own messages, by their first four bytes, are never to be; numbers() looks at the rest
$S nft -f - <<'RULES'
table inet seen {
	counter wireguard { }
	counter refused { }
	counter stun { }
	counter channel { }
	chain input {
		type filter hook input priority -5
		meta l4proto != udp accept
		udp dport != 3478 return
		@ih,0,32 { 0x01000000, 0x02000000, 0x03000000, 0x04000000 } counter name "wireguard"
		@ih,0,2 0 @ih,32,32 0x2112a442 counter name "stun" ct mark set 1 accept
		ct mark != 1 counter name "refused" drop
		@ih,0,16 0x4000 counter name "channel" accept
		counter name "refused" drop
	}
	chain output {
		type filter hook output priority -5
		udp sport 3478 @ih,0,32 { 0x01000000, 0x02000000, 0x03000000, 0x04000000 } counter name "wireguard"
	}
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

numbers() { # the packets of a tunnel each way (PACKETS=13500: for 135 s, past a new session), as one who looks into the channel for a call has them
  ping -q -c $((${PACKETS:-200} + 100)) -i 0.01 -s 200 203.0.113.80 >/dev/null & pinged=$!
  $S python3 -I - ${PACKETS:-200} <<'PY' && echo "ok   a call's channel: RTP's number, time and source go on as they should, and nothing after them stands still" || { echo "FAIL a call's channel"; fails=$((fails + 1)); }
import socket, struct, sys, time
s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3)); s.bind(("v1", 0)); s.settimeout(5)
seen = {"to the server": [], "from it": []}
while min(map(len, seen.values())) < int(sys.argv[1]):
    p, about = s.recvfrom(65535)
    if about[1] != 0x0800 or p[9] != 17: continue
    at = (p[0] & 15) * 4
    ports, data = struct.unpack("!HH", p[at:at + 4]), p[at + 8:]
    if 3478 not in ports or data[0] >> 6 == 0: continue
    seen["to the server" if ports[1] == 3478 else "from it"].append((time.time(), data))
sources = set()
for way, packets in seen.items():
    def bad(why): raise SystemExit(f"{way}: {why}")
    heads = [struct.unpack("!HHBBHII", d[:16]) for _, d in packets]
    if any(h[0] != 0x4000 or h[1] != len(d) - 4 or h[2] != 0x80 or h[3] & 0x7f != 96 for h, (_, d) in zip(heads, packets)): bad("no channel's, or no RTP")
    if len({h[6] for h in heads}) != 1: bad("more than one source")
    sources.add(heads[0][6])
    if any((b[4] - a[4]) & 0xffff != 1 for a, b in zip(heads, heads[1:])): bad("the numbers")
    took, clock = packets[-1][0] - packets[0][0], ((heads[-1][5] - heads[0][5]) & 0xffffffff) / 90000
    if abs(took - clock) > 0.2 or any((b[5] - a[5]) & 0xffffffff > 90000 for a, b in zip(heads, heads[1:])): bad(f"{clock} s of its clock in {took}")
    for at in range(16, 41):
        some = [d[at] for _, d in packets]; any_, all_ = 0, 255
        for b in some: any_ |= b; all_ &= b
        if any_ != 255 or all_: bad(f"byte {at}: {any_:02x} {all_:02x}")
    ids = [d[17:21] for _, d in packets]
    if len(set(ids)) < len(ids) - 1: bad("a receiver twice")
if len(sources) != 2: raise SystemExit("one source both ways")
PY
  wait $pinged || true
  echo "handshakes so far: $(grep -c 'a handshake by UDP' "$work/stealth.log"); TURN's requests, three at first and two each four minutes: $($S nft list counter inet seen stun | sed -n 's/.*packets \([0-9]*\).*/\1/p')"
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
    r2, w2 = await asyncio.open_connection("127.0.0.1", 3478)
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
      check "nothing on the wire is WireGuard's, and a filter that knows TURN alone finds nothing else" "grep -q 'wireguard {[ ]*packets 0 ' $work/seen.log && grep -q 'refused {[ ]*packets 0 ' $work/seen.log && grep -q 'channel {[ ]*packets [1-9]' $work/seen.log && grep -q 'stun {[ ]*packets 3 ' $work/seen.log"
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
  $S python3 -I - <<'PY' && echo "ok   a stranger finds a TURN server with passwords" || { echo "FAIL a stranger finds a TURN server with passwords"; fails=$((fails + 1)); }
import os, socket
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(1); u.connect(("127.0.0.1", 3478))
for n in list(range(1, 200)) + [1200] * 50: u.send(bytes([0x40 | os.urandom(1)[0] & 0x1f]) + os.urandom(n))
def heard():
    try: return u.recv(2000)
    except socket.timeout: return None
if heard(): raise SystemExit("an answer to nothing")
# but TURN's requests are answered as RFC 8656 has it, whoever asks
import struct
def ask(kind, *attributes, cookie=0x2112a442):
    body = b"".join(struct.pack("!HH", k, len(v)) + v + bytes(-len(v) % 4) for k, v in attributes); id = os.urandom(12)
    u.send(struct.pack("!HHI", kind, len(body), cookie) + id + body); m = heard()
    if m is None: return None, {}
    kind, size, magic = struct.unpack("!HHI", m[:8]); assert (size, magic, m[8:20]) == (len(m) - 20, 0x2112a442, id), m
    at, found = 20, {}
    while at < len(m): k, n = struct.unpack("!HH", m[at:at + 4]); found[k] = m[at + 4:at + 4 + n]; at += 4 + n + -n % 4
    return kind, found
kind, found = ask(1)
port, ip = struct.unpack("!HI", found[0x20][2:]); assert kind == 0x101 and (ip ^ 0x2112a442, port ^ 0x2112) == (0x7f000001, u.getsockname()[1]), found
wanted = (0x19, b"\x11\0\0\0")
for kind in 3, 4, 8, 9:
    said, found = ask(kind, wanted); assert said == kind | 0x110 and found[9][:4] == b"\0\0\4\1" and found[0x14] and len(found[0x15]) == 16, (kind, said, found)
who = [(6, b"1799999999:a"), (0x14, found[0x14]), (0x15, found[0x15]), (8, os.urandom(20))]
assert ask(3, wanted, *who)[0] == 0x113, "a wrong password"
assert not any(b"iyu" in v for v in found.values()), found
assert ask(0x11)[0] is None and ask(0x113)[0] is None and ask(3, cookie=1)[0] is None, "an answer to what is no request"
u.send(b"\x40\0\0\x64\x80\x60" + os.urandom(98)); assert heard() is None, "a channel of nobody's"
PY
  kill $stealth; sleep 0.5
  # with no certificate and no site: a new machine's web server
  sed -i 's/"domain": ""/"domain": "a.test"/' "$JIYU_SERVERS/jiyu-stealth.json"
  start
  check "a certificate of its own has a name, and lives a year" "$S sh -c 'echo | openssl s_client -connect 127.0.0.1:443 2>/dev/null' | openssl x509 -noout -subject -ext subjectAltName -checkend 30000000 | tr -d ' \n' | grep -q 'CN=a.test.*DNS:a.test.*notexpire'"
  check "TURN's answer does not tell the domain" "$S python3 -I -c 'import os, socket; u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(3); u.sendto(bytes.fromhex(\"000300002112a442\") + os.urandom(12), (\"127.0.0.1\", 3478)); m = u.recv(999); assert m[:2] == bytes([1, 0x13]) and b\"a.test\" not in m, m'"
  for version in --http1.1 --http2; do
    check "with no site a stranger's $version request: a page that says 404" "$S curl -sk -m 5 $version https://127.0.0.1/ -w '%{http_code} %{content_type}' | tr -d '\n' | grep -q '404 Not Found.*404 text/html$'"
  done
  check "and so on the Worker's port" "$S curl -s -m 5 http://127.0.0.1:3478/ | grep -q '404 Not Found'"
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
  check "with no Worker 3478 is closed to TCP, and open to UDP" "[ -z \"\$($S ss -Hltn 'sport = :3478')\" ] && [ -n \"\$($S ss -Hlun 'sport = :3478')\" ]"
  check "the link has the certificate's name" "echo '$links' | grep -q 'way=tcp&host=worker.test&'"
  check "one program has the port" "[ \$($S ss -Hltn 'sport = :443' | wc -l) = 1 ]"
  CONFIG="$(config "$(echo "$links" | grep 'way=tcp&' | head -1)")" $probe start >"$work/start-one.log" 2>&1 || cat "$work/start-one.log"
  CONFIG="$(config "$(echo "$links" | grep 'way=udp&' | tail -1)" 10.98.0.1:3478)" $O env JIYU_SERVICE_DATA="$work/data2" $probe start >"$work/start-two.log" 2>&1 || cat "$work/start-two.log"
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

line() { # the owner's line (2026-12-31): a DSL of 1 Mbit/s up, whose modem keeps 16 packets and drops what comes then; 12 Mbit/s down, 100 ms
  export JIYU_SERVERS="$work/etc-line"
  mkdir -p "$JIYU_SERVERS"
  "$servers/jiyu-stealth" add one 10.99.0.1 >/dev/null
  $S env JIYU_SERVER_TELL=1 "$servers/jiyu-stealth" run >"$work/stealth.log" 2>&1 & stealth=$!; bg="$bg $stealth"; sleep 1
  # the modem between the two, or the client's own kernel would hold back what the line does not take
  unshare -n sleep 1800 & modem=$!; bg="$bg $modem"; sleep 0.3
  M="nsenter -t $modem -n"
  ip link del v0
  ip link add v0 type veth peer name m0 netns "$modem"
  $S ip link add v1 type veth peer name m1 netns "$modem"
  $M ip link add bridge type bridge; for end in m0 m1; do $M ip link set $end master bridge; $M ip link set $end up; done; $M ip link set bridge up
  ip addr add 10.99.0.2/24 dev v0; ip link set v0 up; ip route add default via 10.99.0.1
  $S ip addr add 10.99.0.1/24 dev v1; $S ip link set v1 up
  # in cells, as ATM has it, what one packet has beside its own bytes; and no packet of 64 KB, which would count as one
  $M tc qdisc add dev m1 root netem rate ${UP:-1mbit} 16 48 5 limit ${QUEUE:-16}
  $M tc qdisc add dev m0 root netem rate 12mbit 16 48 5 limit 100
  $S tc qdisc add dev v1 root netem delay 100ms limit 10000
  for end in "ethtool -K v0" "$S ethtool -K v1" "$M ethtool -K m0" "$M ethtool -K m1"; do $end gso off tso off gro off tx-udp-segmentation off >/dev/null 2>&1 || true; done
  # the download's server gives 4 Mbit/s
  $W tc qdisc add dev s1 root tbf rate 4mbit burst 20k latency 300ms
  export CONFIG="$(config "$("$servers/jiyu-stealth" links | grep 'way=udp&')")"
  # with a second peer, which nothing goes to, it runs on the chain's engine, Android's
  [ "${ENGINE:-}" != chain ] || CONFIG="$(echo "$CONFIG" | python3 -I -c 'import copy, json, sys; c = json.load(sys.stdin); p = c["endpoints"][0]["peers"]; p.append(dict(copy.deepcopy(p[0]), allowed_ips=["198.51.100.0/24"])); print(json.dumps(c))')"
  export SETTINGS="$(echo "$SETTINGS" | sed "s/^{/{\"bbr\":${BBR:-true},\"smooth-upload\":${SMOOTH:-true},/")"
  $probe start >"$work/start-line.log" 2>&1 || cat "$work/start-line.log"
  within 8 || true
  sleep 3 # the MTU's test
  for beside in ${BESIDE:-nothing download upload both}; do
    down=; up=
    case $beside in download | both) curl -s -m ${SECONDS_OF:-24} -o /dev/null -w "beside $beside: a download of %{speed_download} bytes a second\n" http://203.0.113.80:8080/big & down=$! ;; esac
    case $beside in upload | both) curl -s -m ${SECONDS_OF:-24} -o /dev/null -w "beside $beside: an upload of %{speed_upload} bytes a second\n" -H Expect: -T "$work/www/big100" http://203.0.113.80:8081/ & up=$! ;; esac
    sleep 3
    python3 -I - "$beside" <<'PY' & seen=$!
import collections, socket, sys, time
s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3)); s.bind(("v0", 0)); s.settimeout(1)
until, sizes, times = time.time() + 20, collections.Counter(), []
while time.time() < until:
    try: p, about = s.recvfrom(65535)
    except socket.timeout: continue
    if about[2] != 4 or about[1] != 0x0800 or p[9] != 17: continue
    n = len(p); sizes["to 130" if n < 130 else "to 200" if n < 200 else "to 1000" if n < 1000 else "more"] += 1; times.append(time.time())
bunch = most = 0
for a, b in zip(times, times[1:]): bunch = bunch + 1 if b - a < 0.001 else 1; most = max(most, bunch)
print(f"beside {sys.argv[1]}: up {len(times) / 20:.0f} packets a second, the most in a row {most}; by size {dict(sizes)}")
PY
    # a game's: 100 bytes, 20 a second
    echo "beside $beside: $(ping -q -c 390 -i 0.05 -s 72 203.0.113.80 | sed -n 's/.*received, \(.*\), time.*/\1/p; s/.*= \([0-9./]*\) .*/ms, least, mean, most \1/p' | tr '\n' ' ')"
    wait $seen $down $up || true
    sleep 1
  done
  $probe stop >/dev/null 2>&1 || true
  kill $stealth
}

mhr() { # only Google is open: a front with Code.gs itself behind it (apps_script.js), which fetches from jiyu-mhr; SCRIPT_MS: how long Google takes for a run
  export JIYU_SERVERS="$work/etc-mhr" SCRIPT_MS="${SCRIPT_MS:-300}"
  mkdir -p "$JIYU_SERVERS" "$work/ca"
  line=$("$servers/jiyu-mhr" add one 203.0.113.1 | grep '^http://')
  sed -i 's/"dns": "1.1.1.1"/"dns": "203.0.113.53"/' "$JIYU_SERVERS/jiyu-mhr.json"
  $S "$servers/jiyu-mhr" run >"$work/mhr.log" 2>&1 & mhr=$!
  $S "$root/target/debug/examples/mhr_front" 10.99.0.1:443 "$work/ca" node "$root/jiyu_serverside/apps_script.js" "$root/assets/mhr/Code.gs" >"$work/front.log" 2>&1 & bg="$bg $mhr $!"
  $S nft -f - <<'RULES'
table inet google_alone {
	counter others { }
	chain input { type filter hook input priority -10; iifname "v1" tcp dport != 443 counter name "others" drop; iifname "v1" meta l4proto udp counter name "others" drop; }
	chain forward { type filter hook forward priority -10; iifname "v1" counter name "others" drop; }
}
RULES
  WG="$(command -v wg || echo python3 -I $root/service/tests/wg_tool.py)"
  (umask 077; $WG genkey >"$work/server.key"); export WG_KEY="$($WG genkey)" WG_PEER="$($WG pubkey <"$work/server.key")"
  $S ip link add wg0 type wireguard
  $S $WG set wg0 private-key "$work/server.key" listen-port 51820 peer "$(echo "$WG_KEY" | $WG pubkey)" allowed-ips 10.8.0.2/32
  $S ip addr add 10.8.0.1/24 dev wg0; $S ip link set wg0 up; $S sysctl -qw net.ipv4.ip_forward=1
  $S nft 'add table ip out; add chain ip out post { type nat hook postrouting priority 100; }; add rule ip out post ip saddr 10.8.0.0/24 oifname "s0" masquerade'
  for i in $(seq 50); do [ -s "$work/ca/ca.crt" ] && $S nc -z 127.0.0.1 8000 2>/dev/null && break; sleep 0.1; done
  # the service reads its roots once: another one, which knows the front's
  $probe stop >/dev/null 2>&1 || true
  kill $svc; wait $svc 2>/dev/null || true
  cat "$work/ca/ca.crt" >>"$work/tls.crt"
  "${SERVICE_BIN:-$root/target/debug/jiyu-service}" run >>"$work/service.log" 2>&1 & svc=$!; bg="$bg $svc"; sleep 1
  # an answer takes a while here
  opens() { [ "$(curl -s -m 12 http://203.0.113.80:8080/hello)" = hello ]; }
  # LINE="1mbit 12mbit": a line, up and down, for the times beside an upload and a download; some checks are for a fast one
  [ -z "${LINE:-}" ] || { set -- $LINE; tc qdisc add dev v0 root tbf rate $1 burst 16k latency 1s; $S tc qdisc add dev v1 root tbf rate $2 burst 32k latency 1s; }
  own="$(echo "$SETTINGS" | sed 's/,"wireguard-noise.*//'),\"mhr\":{\"deployment-ids\":[\"AKfy\"],\"auth-key\":\"k\",\"front-address\":\"10.99.0.1:443\",\"server\":\"$line\"}"
  runs() { grep -c '^a run' "$work/front.log"; }
  with() { # $1: what it is, $2: more settings; CONFIG
    echo "--- $1"
    SETTINGS="$own,$2}" $probe start 2>&1 | tee "$work/start-mhr.log"
    if grep -q '^start: OK' "$work/start-mhr.log" && within 20; then echo "ok   $1: a site opens, with no certificate of ours"; else echo "FAIL $1: a site opens"; fails=$((fails + 1)); fi
    check "$1: by the server's own address" "tail -1 '$work/http.log' | grep -q '^203.0.113.1 '"
  }
  export CONFIG='{}'
  with "the profile MHR" '"builtin-profile":"mhr"'
  check "names, by UDP" '[ "$(dig +short +tries=1 +time=9 @172.19.0.53 site.test)" = 203.0.113.80 ]'
  check "not into the server's own network" '! curl -s -m 4 http://192.168.77.1:8080/hello | grep -q hello'
  echo "a page of one small file: $(curl -s -o /dev/null -w '%{time_total}' http://203.0.113.80:8080/hello) s, a run being $SCRIPT_MS ms and what node takes"
  before=$(runs)
  check "20 MB down, every byte" '[ "$(curl -s -m 60 http://203.0.113.80:8080/random20 -w "%{stderr}%{speed_download}" 2>$work/down | sha256sum)" = "$(sha256sum <$work/www/random20)" ]'
  echo "down: $(cat "$work/down") bytes a second, $(($(runs) - before)) runs"; before=$(runs)
  head -c 2000000 "$work/www/random20" >"$work/www/random2"
  crc="2000000 $(python3 -I -c 'import sys, zlib; print(zlib.crc32(open(sys.argv[1], "rb").read()))' "$work/www/random2")"
  check "2 MB up, every byte" "[ \"\$(curl -s -m 60 -H Expect: -T $work/www/random2 http://203.0.113.80:8081/check -w '%{stderr}%{speed_upload}' 2>$work/up)\" = '$crc' ]"
  echo "up: $(cat "$work/up") bytes a second, $(($(runs) - before)) runs"
  # a page as a browser has it: 30 files of 20 KB, six at a time, each on a connection of its own
  head -c 20000 "$work/www/random20" >"$work/www/small"
  for i in $(seq 30); do echo "url = http://203.0.113.80:8080/small"; echo "output = /dev/null"; done >"$work/page"
  sleep 2; before=$(runs)
  page=$(curl -s -m 60 --parallel --parallel-max 6 -K "$work/page" -w '%{time_total}\n' | wc -l)
  sleep 2; echo "a page of $page files, six at a time: $(($(runs) - before)) runs"
  curl -s -m 60 -o /dev/null http://203.0.113.80:8080/big & big=$!; sleep 4
  echo "such a page beside a download: $(curl -s -m 20 -o /dev/null -w '%{time_total}' http://203.0.113.80:8080/hello) s"
  kill $big; sleep 3
  curl -s -m 60 -o /dev/null -H Expect: -T "$work/www/big100" http://203.0.113.80:8081/ & big=$!; sleep 12
  echo "such a page beside an upload: $(curl -s -m 30 -o /dev/null -w '%{time_total}' http://203.0.113.80:8080/hello) s"
  kill $big; sleep 9; before=$(runs); sleep ${IDLE:-20}
  check "nobody uses it: it is silent ($(($(runs) - before)) runs in ${IDLE:-20} s)" "[ $(($(runs) - before)) -le 2 ]"
  $probe stop >/dev/null 2>&1; sleep 1
  check "what is no user's finds a web server" "$W curl -s -m 5 http://203.0.113.1:8000/ | grep -q '404 Not Found' && [ \$($W curl -s -m 5 -o /dev/null -w '%{http_code}' -d x=1 http://$(echo "$line" | sed 's/.*@//')) = 405 ]"
  with "MHR behind the hop Fragment" '"builtin-profile":"mhr","chain-status":"unblocker","unblocker":{"mode":"fragment"}'
  $probe stop >/dev/null 2>&1; sleep 1
  # WireGuard, which is UDP, in it: to a server that the line lets nobody reach
  "$servers/jiyu-stealth" add one 203.0.113.1 >/dev/null
  sed -i 's/"tls_port": 443/"tls_port": 8443/' "$JIYU_SERVERS/jiyu-stealth.json"
  $S env JIYU_SERVER_TELL=1 "$servers/jiyu-stealth" run >"$work/stealth.log" 2>&1 & stealth=$!; bg="$bg $stealth"; sleep 1
  CONFIG="$(config "$("$servers/jiyu-stealth" links | grep 'way=udp&')")"
  with "the hop MHR before a config of WireGuard (jiyu udp)" '"chain-status":"unblocker","unblocker":{"mode":"mhr"}'
  check "its handshake came through" "grep -q 'a handshake by UDP' $work/stealth.log"
  $probe stop >/dev/null 2>&1; sleep 1
  # and the kernel's WireGuard, as a config of anybody's, WARP's and Proton's is
  CONFIG=$(python3 -I - <<'PY'
import json, os
print(json.dumps({"endpoints": [{"type": "wireguard", "tag": "w", "address": ["10.8.0.2/32"], "private_key": os.environ["WG_KEY"],
  "peers": [{"address": "203.0.113.1", "port": 51820, "public_key": os.environ["WG_PEER"], "allowed_ips": ["0.0.0.0/0"]}]}]}))
PY
)
  with "the hop MHR before a config of plain WireGuard" '"chain-status":"unblocker","unblocker":{"mode":"mhr"}'
  $probe stop >/dev/null 2>&1; sleep 1
  kill $stealth; CONFIG='{}'
  with "the hop MHR after the profile Fragment" '"builtin-profile":"fragment","chain-status":"extra_security","extra-security":{"mode":"mhr"}'
  # the server starts again under it
  kill $mhr; sleep 1; $S "$servers/jiyu-mhr" run >>"$work/mhr.log" 2>&1 & mhr=$!; bg="$bg $mhr"
  if within 60; then echo "ok   a server that started again"; else echo "FAIL a server that started again"; fails=$((fails + 1)); fi
  mem "the server's memory" $mhr
  $probe stop >/dev/null 2>&1; sleep 1
  SETTINGS="$own,\"builtin-profile\":\"mhr\"}"; SETTINGS=$(echo "$SETTINGS" | sed 's/@203.0.113.1:8000\//&x/') $probe start >"$work/start-wrong.log" 2>&1 || true
  check "a line of another's is told so: $(head -c 150 "$work/start-wrong.log")" "grep -q 'does not know this line' $work/start-wrong.log"
  echo "what else than Google was tried, and dropped: $($S nft list counter inet google_alone others | sed -n 's/.*packets \([0-9]*\).*/\1/p') packets"
  kill $mhr
}

head -c 100000000 /dev/urandom >"$work/www/random100"
head -c 20000000 "$work/www/random100" >"$work/www/random20"
for one in ${ONLY:-stealth vmess shared mhr installs}; do $one; done
kill $svc 2>/dev/null || true
echo "failed: $fails"
[ $fails = 0 ]
