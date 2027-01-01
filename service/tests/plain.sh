#!/bin/sh
# SOCKS and HTTP proxies on the Rust engine end to end, Shadowsocks beside them, and DNS tunnels (dnstt-server,
# masterdns-server, slipstream-server and soar-server, those that are in target/servers: jiyu/plan.md says from where),
# Psiphon straight to its server and through a CDN's edges, and the app's URL test of each, in namespaces of its own (as vmess.sh: no password, the host's network
# untouched). The servers are sing-box's (servers.sh); the site is reached through them alone.
# Usage: service/tests/plain.sh     SERVICE_BIN: another build of the service; WAYS=masterdns: that alone
set -eu
if [ "${PLAIN_TEST_INNER:-}" != 1 ]; then
  cd "$(dirname "$0")/../.."
  export PATH="$HOME/.cargo/bin:$PATH"
  cargo build -q -p jiyu-service --bins --example probe
  service/tests/servers.sh
  export root="$PWD" work="$(mktemp -d)"
  trap 'rm -rf "$work"' EXIT
  mkdir -p "$work/data" "$work/run" "$work/empty" "$work/www" "$work/box"
  head -c 48 /dev/urandom | base64 | tr -d '\n=' >"$work/data/control.secret"
  chmod 600 "$work/data/control.secret"
  echo hello >"$work/www/hello"
  head -c 3000000 /dev/urandom >"$work/www/random"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=front.test -days 1 -keyout "$work/tls.key" -out "$work/tls.crt" 2>/dev/null
  ! command -v go >/dev/null || go build -o "$work/doh" service/tests/doh.go
  PLAIN_TEST_INNER=1 unshare -rnm sh -eu "$0"
  exit
fi
trap 'kill $bg 2>/dev/null || true' EXIT
mount --bind "$work/empty" /run/dbus 2>/dev/null || true
mount --bind "$work/empty" /run/systemd 2>/dev/null || true
export DBUS_SYSTEM_BUS_ADDRESS=unix:path=/nonexistent
ip link set lo up

unshare -n sleep 600 &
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
$S nft -f - <<'RULES'
table inet t {
	chain c {
		type filter hook input priority 0; policy accept;
		iifname "v1" ip daddr { 203.0.113.80, 203.0.113.53 } drop
	}
}
RULES
helpers="$root/service/tests/wg_helpers.py"
$S python3 -I "$helpers" dns 203.0.113.53 site.test=203.0.113.80 &
bg="$bg $!"
$S python3 -I "$helpers" dns 10.99.0.1 none.test=192.0.2.7 &
bg="$bg $!"
$S python3 -I -m http.server --bind 203.0.113.80 -d "$work/www" 8080 2>/dev/null >/dev/null &
bg="$bg $!"
user='"users":[{"username":"me","password":"a pass"}]'
cat >"$work/box/c.json" <<CONFIG
{"log":{"level":"error"},"dns":{"servers":[{"type":"udp","tag":"d","server":"203.0.113.53"}]},"inbounds":[
{"type":"socks","tag":"s","listen":"10.99.0.1","listen_port":1001,$user},
{"type":"http","tag":"h","listen":"10.99.0.1","listen_port":1002,$user},
{"type":"http","tag":"t","listen":"10.99.0.1","listen_port":1003,$user,"tls":{"enabled":true,"certificate_path":"$work/tls.crt","key_path":"$work/tls.key"}},
{"type":"shadowsocks","tag":"g","listen":"10.99.0.1","listen_port":1004,"method":"aes-128-gcm","password":"p"}],
"outbounds":[{"type":"direct"}],"route":{"default_domain_resolver":"d"}}
CONFIG
(cd "$work/box" && exec $S "$root/target/servers/JiyuCli" srun -D "$work/box" -c "$work/box/c.json" >"$work/box.log" 2>&1) &
bg="$bg $!"

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=dns -addext subjectAltName=IP:203.0.113.53,IP:10.99.0.1,IP:10.99.0.3 -days 1 -keyout "$work/doh.key" -out "$work/doh.crt" 2>/dev/null
export SSL_CERT_FILE="$work/doh.crt"
tunnels=
if [ -x "$root/target/servers/dnstt-server" ] && [ -x "$root/target/servers/masterdns-server" ]; then
  tunnels="dnstt masterdns"
  "$root/target/servers/dnstt-server" -gen-key -privkey-file "$work/dnstt.key" -pubkey-file "$work/dnstt.pub" >/dev/null 2>&1
  $S "$root/target/servers/dnstt-server" -udp 10.99.0.1:5301 -privkey-file "$work/dnstt.key" t.example.com 10.99.0.1:1001 >"$work/dnstt.log" 2>&1 &
  bg="$bg $!"
  mkdir "$work/master"
  echo 0123456789abcdef0123456789abcdef >"$work/master/encrypt_key.txt"
  printf 'DOMAIN = ["m.example.com"]\nUDP_HOST = "10.99.0.1"\nUDP_PORT = 5302\nDATA_ENCRYPTION_METHOD = 5\n' >"$work/master/server_config.toml"
  # it looks names up as the system does
  echo 203.0.113.80 site.test >"$work/hosts"
  (cd "$work/master" && exec $S unshare -m sh -c 'mount --bind "$1" /etc/hosts; exec "$2"' sh "$work/hosts" "$root/target/servers/masterdns-server" >"$work/master.log" 2>&1) &
  bg="$bg $!"
fi
if [ -x "$root/target/servers/slipstream-server" ]; then
  tunnels="$tunnels slipstream"
  $S "$root/target/servers/slipstream-server" --dns-listen-host 10.99.0.1 --dns-listen-port 5303 --domain l.example.com --target-address 10.99.0.1:1001 --cert "$work/slip.crt" --key "$work/slip.key" >"$work/slip.log" 2>&1 &
  bg="$bg $!"
fi
if [ -x "$root/target/servers/soar-server" ]; then
  tunnels="$tunnels soar"
  echo AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8= >"$work/soar.key"
  echo 203.0.113.80 site.test >"$work/hosts"
  # as its maker runs it, but for the site's port: DNS goes to the same server's HTTPS
  $S unshare -m sh -c 'mount --bind "$1" /etc/hosts; shift; exec "$@"' sh "$work/hosts" "$root/target/servers/soar-server" -listen 10.99.0.1:5304 -zone s.example.com -key-file "$work/soar.key" -allow-ports 80,443,8080 -allow-private >"$work/soar.log" 2>&1 &
  bg="$bg $!"
  $S "$work/doh" 203.0.113.53 "$work/doh.crt" "$work/doh.key" 203.0.113.53:53 2>"$work/doh.log" &
  bg="$bg $!"
fi
# a tunnel whose resolver is asked over HTTPS and over TLS
if [ -x "$work/doh" ] && [ -n "$tunnels" ]; then
  tunnels="$tunnels dnstt-doh dnstt-dot slipstream-doh slipstream-dot"
  $S ip addr add 10.99.0.3/32 dev v1
  $S "$work/doh" 10.99.0.1 "$work/doh.crt" "$work/doh.key" 10.99.0.1:5301 2>>"$work/doh.log" &
  bg="$bg $!"
  $S "$work/doh" 10.99.0.3 "$work/doh.crt" "$work/doh.key" 10.99.0.1:5303 2>>"$work/doh.log" &
  bg="$bg $!"
fi

psiphond() { # $1: its folder, $2: its address, the rest PROTOCOL:port; its entry goes where the service knows servers from
  dir="$work/$1" at=$2
  shift 2
  mkdir -p "$dir" "$work/data/psiphon"
  LOG_LEVEL=error "$root/target/servers/psiphond" generate "$dir" "$at" "$@"
  python3 -I -c 'import json, sys; p = sys.argv[1]; c = json.load(open(p)); c.update(AllowBogons=True, RunPacketTunnel=False); json.dump(c, open(p, "w"))' "$dir/psiphond.config"
  (cat "$dir/entry"; echo) >>"$work/data/psiphon/servers"
  # it looks names up as the system does
  echo 203.0.113.80 site.test >"$work/hosts"
  $S unshare -m sh -c 'mount --bind "$1" /etc/hosts; exec "$2" run "$3"' sh "$work/hosts" "$root/target/servers/psiphond" "$dir" >"$dir.log" 2>&1 &
  bg="$bg $!"
}
for i in 5 20 25; do $S ip addr add 10.99.0.$i/24 dev v1; done
psiphond psiphon 10.99.0.1 OSSH:2002 UNFRONTED-MEEK-OSSH:2005
psiphond fronted 10.99.0.5 FRONTED-MEEK-OSSH:443
front=$(python3 -I -c 'import json, sys; t = bytes.fromhex(open(sys.argv[1]).read().strip()).decode(); e = json.loads(t[t.index("{"):]); print(e.get("meekFrontingHost") or e["meekFrontingHosts"][0])' "$work/fronted/entry")
$S "$root/target/servers/cdn" https://10.99.0.5:443 "$front" store.steampowered.com 10.99.0.20 10.99.0.25 >"$work/cdn.log" 2>&1 &
bg="$bg $!"

export JIYU_SERVICE_DATA="$work/data" JIYU_SERVICE_RUN="$work/run" JIYU_SERVICE_LISTEN=127.0.0.1:18030
export JIYU_ENGINE_NO_RESOLVED=1 DATA="$work/data"
"${SERVICE_BIN:-$root/target/debug/jiyu-service}" run >"$work/service.log" 2>&1 &
svc=$!
for at in 127.0.0.1:18030 10.99.0.1:1001 10.99.0.1:1004; do
  i=0
  while [ $i -lt 100 ] && ! nc -z "${at%:*}" "${at#*:}" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
done
probe="$root/target/debug/examples/probe"
export OWNER_PID=$$
. "$root/service/tests/lib.sh"
check "the site is not reachable without a proxy" '! curl -s -m 1 http://203.0.113.80:8080/hello'

settings() { echo "{\"enable-tun\":$1,\"set-system-proxy\":false,\"chain-status\":\"off\",\"log-level\":\"warn\",\"mixed-port\":12334,\"connection-test-url\":\"http://site.test:8080/hello\",\"remote-dns-address\":\"udp://203.0.113.53\",\"direct-dns-address\":\"udp://10.99.0.1\"}"; }
login='"username":"me","password":"a pass"'
over() { # how a tunnel's resolver is asked, by the end of its name; $2: that resolver, $3: the tunnel's server, over UDP
  case $1 in
    *-doh) echo "\"dns\":\"doh\",\"doh_url\":\"https://$2/dns-query\"" ;;
    *-dot) echo "\"dns\":\"dot\",\"resolvers\":\"$2\"" ;;
    *) echo "\"resolvers\":\"10.99.0.1:$3\"" ;;
  esac
}
for way in ${WAYS:-socks http https shadowsocks psiphon psiphon-meek psiphon-cdn $tunnels}; do
  udp=yes count=10 psiphon= out='"type":"direct"'
  case $way in
    psiphon) psiphon='"protocol":"OSSH","server":"10.99.0.1"' ;;
    psiphon-meek) psiphon='"protocol":"UNFRONTED-MEEK-OSSH","server":"10.99.0.1"' ;;
    psiphon-cdn) psiphon='"protocol":"FRONTED-MEEK-CDN-OSSH","server":"10.99.0.5","edges":"10.99.0.16/28"' ;;
    socks) out="\"type\":\"socks\",\"server_port\":1001,$login" ;;
    http) out="\"type\":\"http\",\"server_port\":1002,$login" udp= ;;
    https) out="\"type\":\"http\",\"server_port\":1003,$login,\"tls\":{\"enabled\":true,\"insecure\":true,\"server_name\":\"front.test\"}" udp= ;;
    dnstt | dnstt-*) out="\"type\":\"socks\",\"server_port\":5301,\"network\":\"tcp\",$login,\"transport\":{\"type\":\"dnstt\",\"protocol\":\"dnstt\",\"domain\":\"t.example.com\",\"key\":\"$(cat "$work/dnstt.pub")\",$(over "$way" 10.99.0.1 5301)}" udp= count=2 ;;
    slipstream | slipstream-*) out="\"type\":\"socks\",\"server_port\":5303,\"network\":\"tcp\",$login,\"transport\":{\"type\":\"dnstt\",\"protocol\":\"slipstream\",\"domain\":\"l.example.com\",$(over "$way" 10.99.0.3 5303)}" udp= count=2 ;;
    soar) out="\"type\":\"soardns\",\"server_port\":5304,\"domain\":\"s.example.com\",\"key\":\"A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=\",\"resolvers\":\"10.99.0.1:5304\"" udp= count=2 ;;
    masterdns) out="\"type\":\"masterdnsvpn\",\"server_port\":5302,\"domain\":\"m.example.com\",\"key\":\"0123456789abcdef0123456789abcdef\",\"method\":5,\"resolvers\":\"10.99.0.1:5302\"" udp= count=2 ;;
    shadowsocks) out='"type":"shadowsocks","server_port":1004,"method":"aes-128-gcm","password":"p"' ;;
  esac
  export CONFIG="{\"outbounds\":[{\"tag\":\"p\",\"server\":\"10.99.0.1\",$out}]}" SETTINGS="$(settings true)"
  if [ -n "$psiphon" ]; then
    udp=
    SETTINGS="${SETTINGS%\}},\"builtin-profile\":\"psiphon\",\"unblocker\":{\"psiphon\":{$psiphon}}}"
  fi
  echo "--- $way"
  check "the URL test, with no TUN and no service" "$probe delay | grep -q 'delay ms'"
  check "the service's own test" "$probe test | grep -q 'delay ms'"
  $probe start
  check "web through the proxy" '[ "$(curl -s -m 8 http://203.0.113.80:8080/hello)" = hello ]'
  check "on the engine" "grep 'Rust engine: ' '$work/service.log'"
  check "DNS through the proxy" '[ "$(dig +short +tries=1 +time=5 @172.19.0.53 site.test)" = 203.0.113.80 ]'
  [ -z "$udp" ] || check "an app's own UDP" '[ "$(dig +short +tries=1 +time=5 @203.0.113.53 site.test)" = 203.0.113.80 ]'
  check "$count downloads at once, whole" "for i in \$(seq $count); do curl -s -m 30 http://203.0.113.80:8080/random -o '$work/d'\$i & done; wait; for i in \$(seq $count); do cmp '$work/d'\$i '$work/www/random' || exit 1; done"
  $probe stop
  check "the TUN and any module gone" "! ip link show tun-jiyu && for i in \$(seq 20); do cat /proc/$svc/task/*/children | grep -q . || exit 0; sleep 0.1; done; exit 1"
done
for tun in false true; do
  echo "--- the local proxy, a TUN beside it: $tun"
  export SETTINGS="$(settings $tun | sed 's/^{/{"local-proxy-in-vpn":true,/')" CONFIG="{\"outbounds\":[{\"tag\":\"p\",\"type\":\"socks\",\"server\":\"10.99.0.1\",\"server_port\":1001,$login}]}"
  $probe start
  SECONDS=4 $probe speeds >"$work/speeds.log" &
  watching=$!
  sleep 1.5
  check "a download through it, whole" "curl -s -m 8 -x http://127.0.0.1:12334 http://203.0.113.80:8080/random | cmp - '$work/www/random'"
  wait $watching
  check "Home shows its speed" "grep -q 'KB/s up [0-9]* down [1-9]' '$work/speeds.log'"
  check "its bytes are counted once: 3 MB and some headers" "$probe streams | grep -qE '^total up [0-9]{2,3} down 3000[0-9]{3},'"
  $probe stop
done
echo "--- refused"
SETTINGS="$(settings true)" CONFIG='{"outbounds":[{"type":"socks","server":"10.99.0.1","server_port":1001,"username":"me","password":"wrong"}]}'
check "a wrong password is the test's reason" "$probe delay | grep -q 'refused the username or password'"
CONFIG='{"outbounds":[{"type":"snell"}]}'
check "a removed protocol is said by name" "$probe delay | grep -q 'snell is no longer supported'"

kill $svc 2>/dev/null || true
wait $svc 2>/dev/null || true
echo "--- service log"
tail -n 8 "$work/service.log"
[ -z "${KEEP:-}" ] || cp "$work"/*.log "$KEEP"/
grep -v '^$' "$work/box.log" | tail -n 3 | cut -c1-300
echo "failed: $fails"
[ $fails = 0 ]
