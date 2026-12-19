#!/bin/sh
# VMess, Trojan or VLESS on the Rust engine end to end, in namespaces of its own (as wg.sh: no password, the host's
# network untouched): sing-box's VMess server (the core's `srun`) over TCP, WebSocket in TLS and gRPC in TLS, or
# Xray's server (xray.sh), Trojan's over TLS, WebSocket in TLS and gRPC in TLS, or VLESS's: Vision in REALITY
# (its numbers of a site in TLS, as that is what goes direct), XHTTP with VLESS's encryption over HTTP/1.1, XHTTP's
# POSTs over HTTP/2 in TLS, and WebSocket with early data. A DNS and a web server in one network
# namespace; the service, driven by examples/probe.rs, in another.
# Usage: service/tests/vmess.sh [go]   (go: the same proxies on the Go engine module)
#        PROXY=trojan (or vless) service/tests/vmess.sh   (Rust's alone: the Go core does not know them)
# CORE: another core, with SERVICE_BIN an older service's, to time what Go had
# SERVICE_BIN: another build of the service (target/release/jiyu-service, for the numbers)
# EARLY: the most early data VLESS over WebSocket sends (0: none)
# WAYS: only these of "tcp ws grpc" (VLESS: "vision xhttp h2 ws"); MEMORY=1: the service's memory with many connections, not the speeds
set -eu
if [ "${VMESS_TEST_INNER:-}" != 1 ]; then
  cd "$(dirname "$0")/../.."
  export PATH="$HOME/.cargo/bin:$PATH"
  . service/tests/cores.sh
  cargo build -q -p jiyu-service --bins --example probe
  export root="$PWD" mode="${1:-rust}" work="$(mktemp -d)" PROXY="${PROXY:-vmess}"
  [ "$PROXY" = vmess ] || service/tests/xray.sh
  trap 'rm -rf "$work"' EXIT
  mkdir -p "$work/data" "$work/run" "$work/empty" "$work/www" "$work/box"
  head -c 48 /dev/urandom | base64 | tr -d '\n=' >"$work/data/control.secret"
  chmod 600 "$work/data/control.secret"
  echo hello >"$work/www/hello"
  truncate -s 300M "$work/www/big"
  truncate -s 100000000 "$work/www/big100"
  head -c 3000000 /dev/urandom >"$work/www/random"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=front.test -days 1 -keyout "$work/tls.key" -out "$work/tls.crt" 2>/dev/null
  VMESS_TEST_INNER=1 unshare -rnm sh -eu "$0"
  exit
fi
trap 'kill $bg 2>/dev/null || true' EXIT
mount --bind "$work/empty" /run/dbus 2>/dev/null || true
mount --bind "$work/empty" /run/systemd 2>/dev/null || true
export DBUS_SYSTEM_BUS_ADDRESS=unix:path=/nonexistent
ip link set lo up

# the server
unshare -n sleep 1800 &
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
# only the server's own addresses answer from outside: the sites are reached through the proxy alone
$S nft -f - <<'RULES'
table inet t {
	chain c {
		type filter hook input priority 0; policy accept;
		iifname "v1" ip daddr 203.0.113.80 counter drop
	}
}
RULES
helpers="$root/service/tests/wg_helpers.py"
$S python3 -I "$helpers" dns 203.0.113.53 site.test=203.0.113.80 direct.test=192.0.2.66 vm.test=10.99.0.1 &
bg="$bg $!"
$S python3 -I "$helpers" dns 10.99.0.1 direct.test=192.0.2.7 &
bg="$bg $!"
$S python3 -I -m http.server --bind 203.0.113.80 -d "$work/www" 8080 2>"$work/http.log" >/dev/null &
bg="$bg $!"
$S python3 -I "$helpers" sink 203.0.113.80 8081 &
bg="$bg $!"
$S python3 -I "$helpers" hold 203.0.113.80 8082 &
bg="$bg $!"
# a container of this host's: its packets are forwarded, not sent by a socket here
unshare -n sleep 1800 &
guest=$!
bg="$bg $guest"
sleep 0.2
ip link add g0 type veth peer name g1 netns "$guest"
ip addr add 10.98.0.1/24 dev g0
ip link set g0 up
echo 1 >/proc/sys/net/ipv4/ip_forward
G="nsenter -t $guest -n"
$G ip addr add 10.98.0.2/24 dev g1
$G ip link set g1 up
$G ip route add default via 10.98.0.1
uuid=b831381d-6324-4d53-ad4f-8cda48b30811
user="\"users\":[{\"uuid\":\"$uuid\",\"alterId\":0}]"
tls() { echo "\"tls\":{\"enabled\":true,\"alpn\":[\"$1\"],\"certificate_path\":\"$work/tls.crt\",\"key_path\":\"$work/tls.key\"}"; }
ws='"transport":{"type":"ws","path":"/w"'
grpc='"transport":{"type":"grpc","service_name":"svc"}'
cat >"$work/box/c.json" <<CONFIG
{"log":{"level":"error"},"inbounds":[
{"type":"vmess","tag":"tcp","listen":"10.99.0.1","listen_port":1001,$user},
{"type":"vmess","tag":"ws","listen":"10.99.0.1","listen_port":1002,$user,$(tls http/1.1),$ws}},
{"type":"vmess","tag":"grpc","listen":"10.99.0.1","listen_port":1003,$user,$(tls h2),$grpc}],
"outbounds":[{"type":"direct"}]}
CONFIG
if [ "$PROXY" = vless ]; then
  "$root/target/xray" x25519 >"$work/reality"
  private=$(sed -n 's/^PrivateKey: //p' "$work/reality") public=$(sed -n 's/.*PublicKey): //p' "$work/reality")
  "$root/target/xray" vlessenc >"$work/encryption"
  decryption=$(sed -n 's/"decryption": "\(.*\)"/\1/p' "$work/encryption" | tail -1) encryption=$(sed -n 's/"encryption": "\(.*\)"/\1/p' "$work/encryption" | tail -1)
  certs="\"certificates\":[{\"certificateFile\":\"$work/tls.crt\",\"keyFile\":\"$work/tls.key\"}]"
  xin() { echo "{\"listen\":\"10.99.0.1\",\"port\":$1,\"protocol\":\"vless\",\"settings\":{\"clients\":[{\"id\":\"$uuid\",\"flow\":\"$2\"}],\"decryption\":\"$3\"},\"streamSettings\":{$4}}"; }
  # the site and the sink again, in TLS
  front() { echo "{\"listen\":\"$1\",\"port\":$2,\"protocol\":\"dokodemo-door\",\"settings\":{\"rewriteAddress\":\"203.0.113.80\",\"rewritePort\":$3,\"allowedNetwork\":\"tcp\"},\"streamSettings\":{\"security\":\"tls\",\"tlsSettings\":{\"alpn\":[\"http/1.1\"],$certs}}}"; }
  cat >"$work/box/x.json" <<CONFIG
{"log":{"loglevel":"warning"},"inbounds":[
$(xin 1001 xtls-rprx-vision none "\"network\":\"raw\",\"security\":\"reality\",\"realitySettings\":{\"target\":\"203.0.113.80:8443\",\"serverNames\":[\"front.test\"],\"privateKey\":\"$private\",\"shortIds\":[\"0123ab\"]}"),
$(xin 1002 "" "$decryption" '"network":"xhttp","xhttpSettings":{"path":"/x"}'),
$(xin 1003 "" none "\"network\":\"xhttp\",\"xhttpSettings\":{\"path\":\"/x\"},\"security\":\"tls\",\"tlsSettings\":{$certs}"),
$(xin 1004 "" none "\"network\":\"ws\",\"wsSettings\":{\"path\":\"/w\"},\"security\":\"tls\",\"tlsSettings\":{$certs}")],
"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow"}]}}]}
CONFIG
  cat >"$work/box/front.json" <<CONFIG
{"log":{"loglevel":"warning"},"inbounds":[$(front 203.0.113.80 8443 8080),$(front 203.0.113.80 8444 8081)],
"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow"}]}}]}
CONFIG
  # with no splice: Xray's would take this inbound's TLS for none
  XRAY_BUF_SPLICE=disable $S "$root/target/xray" run -c "$work/box/front.json" >"$work/front.log" 2>&1 &
  bg="$bg $!"
  $S "$root/target/xray" run -c "$work/box/x.json" >"$work/box.log" 2>&1 &
elif [ "$PROXY" = trojan ]; then
  xtls="\"security\":\"tls\",\"tlsSettings\":{\"certificates\":[{\"certificateFile\":\"$work/tls.crt\",\"keyFile\":\"$work/tls.key\"}]}"
  xin() { echo "{\"listen\":\"10.99.0.1\",\"port\":$1,\"protocol\":\"trojan\",\"settings\":{\"clients\":[{\"password\":\"$uuid\"}]},\"streamSettings\":{$xtls,$2}}"; }
  cat >"$work/box/x.json" <<CONFIG
{"log":{"loglevel":"warning"},"inbounds":[
$(xin 1001 '"network":"raw"'),
$(xin 1002 '"network":"ws","wsSettings":{"path":"/w"}'),
$(xin 1003 '"network":"grpc","grpcSettings":{"serviceName":"svc"}')],
"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow"}]}}]}
CONFIG
  $S "$root/target/xray" run -c "$work/box/x.json" >"$work/box.log" 2>&1 &
else
  (cd "$work/box" && exec $S "$root/target/core/JiyuCli" srun -D "$work/box" -c "$work/box/c.json" >"$work/box.log" 2>&1) &
fi
bg="$bg $!"

# the service
export JIYU_SERVICE_DATA="$work/data" HIDDIFY_ADMIN_BG_DATA="$work/data" JIYU_SERVICE_RUN="$work/run"
export JIYU_SERVICE_LISTEN=127.0.0.1:18030 JIYU_CORE="${CORE:-$root/target/core/JiyuCli}" JIYU_ENGINE_NO_RESOLVED=1
"${SERVICE_BIN:-$root/target/debug/jiyu-service}" run >"$work/service.log" 2>&1 &
svc=$!
for at in 127.0.0.1:18030 10.99.0.1:1001 10.99.0.1:1002 10.99.0.1:1003; do
  i=0
  while [ $i -lt 100 ] && ! nc -z "${at%:*}" "${at#*:}" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
done
probe="$root/target/debug/examples/probe"
export OWNER_PID=$$

. "$root/service/tests/lib.sh"
check "the site is not reachable without the proxy" '! curl -s -m 1 http://203.0.113.80:8080/hello'

rules='{"rules":[{"enabled":true,"list_order":1,"name":"d","outbound":"direct","domain_suffix":["direct.test"]},{"enabled":true,"list_order":2,"name":"b","outbound":"block","domain":["blocked.test"]}]}'
extra=""
[ "$mode" = go ] && extra=',"local-proxy-in-vpn":true' # anything the Rust engine leaves to Go
settings="{\"enable-tun\":true,\"chain-status\":\"off\",\"log-level\":\"warn\",\"log-file\":\"/dev/null\",\"tls-fingerprint\":\"hellochrome_155\",\"tun-implementation\":\"system\",\"remote-dns-address\":\"udp://203.0.113.53\",\"direct-dns-address\":\"udp://10.99.0.1\",\"route-rule\":$rules$extra}"
client_tls='"tls":{"enabled":true,"insecure":true,"server_name":"front.test","utls":{"enabled":true,"fingerprint":"chrome"}}'
[ "$PROXY" = vless ] && all="vision xhttp h2 ws" || all="tcp ws grpc"
for way in ${WAYS:-$all}; do
  more='' own=''
  case $way in
    tcp) more='"server_port":1001' own='"security":"auto","authenticated_length":true' ;;
    ws) more="\"server_port\":1002,$client_tls,$ws,\"headers\":{\"Host\":\"front.test\"}}" own='"security":"auto"' ;;
    grpc) more="\"server_port\":1003,$client_tls,$grpc" own='"security":"chacha20-poly1305"' ;;
  esac
  name=VMess user="\"uuid\":\"$uuid\",\"packet_encoding\":\"xudp\",$own"
  if [ "$PROXY" = trojan ]; then
    name=Trojan user="\"password\":\"$uuid\""
    [ $way = tcp ] && more="$more,$client_tls"
  fi
  if [ "$PROXY" = vless ]; then
    name=VLESS user="\"uuid\":\"$uuid\",\"packet_encoding\":\"xudp\"" web=http://203.0.113.80:8080 sink=http://203.0.113.80:8081
    case $way in
      vision)
        user="$user,\"flow\":\"xtls-rprx-vision\"" web=https://203.0.113.80:8443 sink=https://203.0.113.80:8444
        more="\"server_port\":1001,\"tls\":{\"enabled\":true,\"server_name\":\"front.test\",\"utls\":{\"enabled\":true,\"fingerprint\":\"chrome\"},\"reality\":{\"enabled\":true,\"public_key\":\"$public\",\"short_id\":\"0123ab\"}}" ;;
      xhttp) user="$user,\"encryption\":\"$encryption\"" more='"server_port":1002,"transport":{"type":"xhttp","path":"/x","mode":"stream-up"}' ;;
      h2) more="\"server_port\":1003,$client_tls,\"transport\":{\"type\":\"xhttp\",\"path\":\"/x\",\"mode\":\"packet-up\"}" ;;
      ws) more="\"server_port\":1004,$client_tls,$ws,\"headers\":{\"Host\":\"front.test\"},\"max_early_data\":${EARLY:-2560},\"early_data_header_name\":\"Sec-WebSocket-Protocol\"}" ;;
    esac
  fi
  # by name over WebSocket: asked of the remote DNS before the tunnel is up
  host=10.99.0.1
  [ $way = ws ] && [ "$mode" = rust ] && host=vm.test
  export CONFIG="{\"outbounds\":[{\"type\":\"$PROXY\",\"tag\":\"v\",\"server\":\"$host\",$user,$more}]}"
  echo "--- $name over $way ($mode engine)"
  # both DNS servers over TCP in one of them
  export SETTINGS="$settings"
  [ $way = grpc ] && SETTINGS=$(echo "$settings" | sed 's,udp://,tcp://,g')
  $probe start
  check "web through the proxy" '[ "$(curl -s -m 8 http://203.0.113.80:8080/hello)" = hello ]'
  if [ "$mode" = rust ]; then
    check "on the Rust engine, the kernel's TCP" "grep 'Rust engine: $name over' '$work/service.log' | tail -1 | grep -q \"the kernel's TCP on the loopback\""
    check "a container's, through the TUN, whole" "$G curl -s -m 30 http://203.0.113.80:8080/random | cmp - '$work/www/random'"
    [ "$PROXY" != vless ] || check "a site in TLS, whole" "curl -sk -m 30 https://203.0.113.80:8443/random | cmp - '$work/www/random'"
    check "two connections from one port, to two sites" "python3 -I '$helpers' oneport 203.0.113.80 8080 8081"
    check "DNS through the proxy" '[ "$(dig +short +tries=1 +time=5 @172.19.0.53 site.test)" = 203.0.113.80 ]'
    check "twelve lookups at once" '[ "$(for i in 1 2 3 4 5 6 7 8 9 10 11 12; do dig +short +tries=1 +time=5 @172.19.0.53 site.test & done; wait)" = "$(yes 203.0.113.80 | head -12)" ]'
    check "an app's own UDP, its reply from the address asked" '[ "$(dig +short +tries=1 +time=5 @203.0.113.53 site.test)" = 203.0.113.80 ]'
    check "a direct rule's name asks the direct DNS" '[ "$(dig +short +tries=1 +time=3 @172.19.0.53 direct.test)" = 192.0.2.7 ]'
    check "its address routed direct" 'ip route get 192.0.2.7 | grep -q "dev v0"'
    check "a blocked name refused" 'dig +tries=1 +time=3 @172.19.0.53 blocked.test | grep -q REFUSED'
    check "twenty downloads at once, whole" "for i in \$(seq 20); do curl -s -m 30 http://203.0.113.80:8080/random -o '$work/d'\$i & done; wait; for i in \$(seq 20); do cmp '$work/d'\$i '$work/www/random' || exit 1; done"
    check "ten uploads at once, whole" "want=\"3000000 \$(python3 -I -c 'import sys, zlib; print(zlib.crc32(open(sys.argv[1], \"rb\").read()))' '$work/www/random')\"; for i in \$(seq 10); do curl -s -m 30 -H 'Expect:' -T '$work/www/random' http://203.0.113.80:8081/check -o '$work/u'\$i & done; wait; for i in \$(seq 10); do [ \"\$(cat '$work/u'\$i)\" = \"\$want\" ] || exit 1; done"
    check "a closed port ends the connection" 'timeout 5 sh -c "! curl -s http://203.0.113.80:9/"'
    rm -f "$work/slow"
    curl -s --limit-rate 30k -o "$work/slow" http://203.0.113.80:8080/big &
    dl=$!
    i=0
    while [ $i -lt 50 ] && ! [ -s "$work/slow" ]; do sleep 0.1; i=$((i + 1)); done
    $probe streams >"$work/streams.log" || true
    kill $dl 2>/dev/null || true
    check "Traffic: the program, its pid and the name" "grep -q 'connection: curl pid $dl site.test proxy' '$work/streams.log'"
    whole "eighteen files of 100 MB down, six at once, and nine up, whole" 203.0.113.80 6 3
    check "nothing of it through the TUN" "awk '/tun-jiyu:/ {b = \$2 + \$10} END {exit !(b && b < 10000000)}' /proc/net/dev"
    check "on more than one thread" "grep -q 'threads: 2' '$work/service.log'"
  fi
  [ -z "${MEMORY:-}" ] || memory 203.0.113.80
  [ -n "${MEMORY:-}" ] || numbers
  $probe stop
  check "the TUN gone" '! ip link show tun-jiyu'
done

kill $svc 2>/dev/null || true
wait $svc 2>/dev/null || true
echo "--- service log"
tail -n 12 "$work/service.log"
grep -v '^$' "$work/box.log" | tail -n 5 | cut -c1-300
echo "failed: $fails"
[ $fails = 0 ]
