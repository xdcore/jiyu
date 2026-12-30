#!/bin/sh
# The profile Auto (net/src/auto.rs) end to end, in namespaces of its own (as plain.sh: no password, the host's network untouched): of
# three configs of the user's one is dead, and its own ways find no internet. It connects by one that works, remembers it, takes
# another once the user has left it at once, and one that dies is replaced under the VPN that runs. 90 s.
# Usage: service/tests/auto.sh     SERVICE_BIN: another build of the service; THEN= a script to run at the end, in there
set -eu
if [ "${AUTO_TEST_INNER:-}" != 1 ]; then
  cd "$(dirname "$0")/../.."
  export PATH="$HOME/.cargo/bin:$PATH"
  [ -n "${SERVICE_BIN:-}" ] || cargo build -q -p jiyu-service --bins --example probe
  service/tests/servers.sh
  export root="$PWD" work="$(mktemp -d)"
  trap 'rm -rf "$work"' EXIT
  mkdir -p "$work/data" "$work/run" "$work/empty"
  head -c 48 /dev/urandom | base64 | tr -d '\n=' >"$work/data/control.secret"
  chmod 600 "$work/data/control.secret"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=sites -addext subjectAltName=DNS:www.youtube.com,DNS:api.telegram.org,DNS:dl.google.com,DNS:raw.githubusercontent.com \
    -days 1 -keyout "$work/tls.key" -out "$work/tls.crt" 2>/dev/null
  AUTO_TEST_INNER=1 unshare -rnm sh -eu "$0"
  exit
fi
trap 'kill $bg 2>/dev/null || true' EXIT
mount --bind "$work/empty" /run/dbus 2>/dev/null || true
mount --bind "$work/empty" /run/systemd 2>/dev/null || true
export DBUS_SYSTEM_BUS_ADDRESS=unix:path=/nonexistent
ip link set lo up
unshare -n sleep 900 &
server=$!
bg=$server
sleep 0.2
S="nsenter -t $server -n"
ip link add v0 type veth peer name v1 netns "$server"
ip addr add 10.99.0.2/24 dev v0
ip link set v0 up
ip route add default via 10.99.0.1
$S ip link set lo up
$S ip addr add 10.99.0.1/24 dev v1
$S ip link set v1 up
$S ip addr add 203.0.113.80/32 dev lo
$S ip addr add 203.0.113.53/32 dev lo
# the sites are there through the proxies alone
$S nft -f - <<'RULES'
table inet t {
	chain c {
		type filter hook input priority 0; policy accept;
		iifname "v1" ip daddr { 203.0.113.80, 203.0.113.53 } drop
	}
}
RULES
$S python3 -I "$root/service/tests/wg_helpers.py" dns 203.0.113.53 www.youtube.com=203.0.113.80 api.telegram.org=203.0.113.80 dl.google.com=203.0.113.80 raw.githubusercontent.com=203.0.113.80 &
bg="$bg $!"
$S python3 -I - "$work" >/dev/null 2>&1 <<'P' &
import http.server, ssl, sys, zlib
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_HEAD(self): self.send_response(204); self.end_headers()
    def do_GET(self):
        body = bytes(1000000) if "range" in self.headers else b"SRS\x01" + zlib.compress(b"none") if self.path.endswith(".srs") else b"hello"
        self.send_response(206 if len(body) > 5 else 200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
s = http.server.ThreadingHTTPServer(("203.0.113.80", 443), H)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(sys.argv[1] + "/tls.crt", sys.argv[1] + "/tls.key")
s.socket = c.wrap_socket(s.socket, server_side=True, do_handshake_on_connect=False)
s.serve_forever()
P
bg="$bg $!"
proxy() { # one of its own on port $1: its process in $proxy
  mkdir -p "$work/box$1"
  echo "{\"log\":{\"level\":\"error\"},\"dns\":{\"servers\":[{\"type\":\"udp\",\"tag\":\"d\",\"server\":\"203.0.113.53\"}]},\"inbounds\":[{\"type\":\"socks\",\"listen\":\"10.99.0.1\",\"listen_port\":$1}],\"outbounds\":[{\"type\":\"direct\"}],\"route\":{\"default_domain_resolver\":\"d\"}}" >"$work/box$1/c.json"
  $S "$root/target/servers/JiyuCli" srun -D "$work/box$1" -c "$work/box$1/c.json" >"$work/box$1.log" 2>&1 &
  proxy=$!
  bg="$bg $proxy"
}
proxy 1001; first=$proxy
proxy 1002; second=$proxy
export JIYU_SERVICE_DATA="$work/data" JIYU_SERVICE_RUN="$work/run" JIYU_SERVICE_LISTEN=127.0.0.1:18030 SSL_CERT_FILE="$work/tls.crt"
export JIYU_ENGINE_NO_RESOLVED=1 DATA="$work/data"
"${SERVICE_BIN:-$root/target/debug/jiyu-service}" run >"$work/service.log" 2>&1 &
svc=$!
bg="$bg $svc"
for at in 127.0.0.1:18030 10.99.0.1:1001 10.99.0.1:1002; do
  i=0
  while [ $i -lt 100 ] && ! nc -z "${at%:*}" "${at#*:}" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
done
probe="$root/target/debug/examples/probe"
export OWNER_PID=$$
. "$root/service/tests/lib.sh"
if [ -n "${THEN:-}" ]; then . "$THEN"; exit; fi
config() { echo "{\"name\":\"$1\",\"config\":\"{\\\"outbounds\\\":[{\\\"type\\\":\\\"socks\\\",\\\"server\\\":\\\"10.99.0.1\\\",\\\"server_port\\\":$2}]}\"}"; }
export CONFIG='{"outbounds":[{"type":"socks","tag":"Auto","server":"127.0.0.1","server_port":9}]}'
export SETTINGS="{\"enable-tun\":true,\"chain-status\":\"off\",\"log-level\":\"info\",\"mixed-port\":12334,\"remote-dns-address\":\"udp://203.0.113.53\",\"direct-dns-address\":\"udp://10.99.0.1\",\"builtin-profile\":\"auto\",\"auto\":{\"configs\":[$(config dead 1003),$(config one 1001),$(config two 1002)]}}"
export site='curl -s -m 5 --cacert '"$work/tls.crt"' --resolve www.youtube.com:443:203.0.113.80 https://www.youtube.com/'
key() { python3 -Ic 'import json, sys; print(json.load(open(sys.argv[1]))[0][0])' "$work/data/auto.json"; }
check "the site is not there without the VPN" "! $site"
check "it connects" "$probe start"
check "the site is there through it" "$site | grep -q hello"
was=$(key)
$probe stop >/dev/null
check "off and on again at once" "$probe start"
[ "$(key)" != "$was" ] && echo "ok   it takes another way" || { echo "FAIL it takes the same way"; fails=$((fails + 1)); }
$probe stop >/dev/null
# as if the last had been on for an hour
python3 -Ic 'import json, sys; p = sys.argv[1]; k = json.load(open(p)); [w.__setitem__(2, w[2] - 3600) for w in k]; json.dump(k, open(p, "w"))' "$work/data/auto.json"
was=$(key)
check "it connects again, soon" "timeout 8 $probe start"
[ "$(key)" = "$was" ] && echo "ok   by what was good" || { echo "FAIL not by what was good"; fails=$((fails + 1)); }
# the proxy it goes by now dies
one=$(printf '{"outbounds":[{"type":"socks","server":"10.99.0.1","server_port":1001}]}' | sha256sum | cut -c1-16)
if [ "$(key)" = "config-$one" ]; then kill "$first"; else kill "$second"; fi
sleep 1
check "its proxy is dead" "! $site"
i=0
while [ $i -lt 110 ] && ! $site 2>/dev/null | grep -q hello; do sleep 1; i=$((i + 1)); done
check "another took its place under the VPN, after $i s" "$site | grep -q hello && [ $i -gt 5 ]"
$probe stop >/dev/null
[ $fails = 0 ] || { grep -a 'Auto' "$work/service.log" | tail -20; tail -5 "$work/service.log"; echo "failed: $fails"; exit 1; }
