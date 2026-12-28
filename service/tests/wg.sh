#!/bin/sh
# The Rust WireGuard engine end to end, in namespaces of its own (no password, the host's network
# untouched): a kernel WireGuard server with a DNS server, a web server and a TunSafe relay (Proton's
# WireGuard over TCP) in one network namespace; the service, driven by examples/probe.rs, in another;
# a veth pair between them. Prints ok/FAIL lines and the numbers.
# Usage: service/tests/wg.sh
# WG: the wg tool (without one installed, wg_tool.py)
# ONLY=1: plain WireGuard alone
# SERVICE_BIN: another build of the service (target/release/jiyu-service, for the numbers)
set -eu
if [ "${WG_TEST_INNER:-}" != 1 ]; then
  cd "$(dirname "$0")/../.."
  export PATH="$HOME/.cargo/bin:$PATH"
  . service/tests/cores.sh
  cargo build -q -p jiyu-service --bins --example probe
  cargo build -q -p jiyu-net --example masque_edge
  command -v wg >/dev/null || WG="${WG:-python3 -I $PWD/service/tests/wg_tool.py}"
  export WG="${WG:-wg}" root="$PWD" work="$(mktemp -d)"
  trap 'rm -rf "$work"' EXIT
  mkdir -p "$work/data" "$work/run" "$work/empty" "$work/www"
  head -c 48 /dev/urandom | base64 | tr -d '\n=' >"$work/data/control.secret"
  chmod 600 "$work/data/control.secret"
  echo hello >"$work/www/hello"
  truncate -s 300M "$work/www/big"
  truncate -s 100000000 "$work/www/big100"
  umask 077
  $WG genkey >"$work/server.key"
  $WG genkey >"$work/client.key"
  WG_TEST_INNER=1 unshare -rnm sh -eu "$0"
  exit
fi

# whatever way this ends, the servers in the background end with it
trap 'kill $bg 2>/dev/null || true' EXIT
mount --bind "$work/empty" /run/dbus 2>/dev/null || true
mount --bind "$work/empty" /run/systemd 2>/dev/null || true
export DBUS_SYSTEM_BUS_ADDRESS=unix:path=/nonexistent
ip link set lo up

# the server
unshare -n sleep 300 &  # holds the server's namespace; ends by itself too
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
$S ip addr add 1.1.1.1/32 dev lo # answers the MTU's test
$S ip link add wg0 type wireguard
$S $WG set wg0 private-key "$work/server.key" listen-port 51820 peer "$($WG pubkey <"$work/client.key")" allowed-ips 10.8.0.2/32,10.2.0.2/32,2a07:b944::2:2/128
$S ip addr add 10.8.0.1/24 dev wg0
$S ip link set wg0 up
$S ip route add 10.2.0.2/32 dev wg0
$S ip -6 addr add 2001:db8:80::80/128 dev lo
$S ip -6 route add 2a07:b944::2:2/128 dev wg0
# packets to WireGuard's port that are no WireGuard message: the noise
$S nft -f - <<'EOF'
table inet t {
	chain c {
		type filter hook input priority 0; policy accept;
		udp dport 51820 @ih,0,8 > 4 counter
	}
}
EOF
helpers="$root/service/tests/wg_helpers.py"
$S python3 -I "$helpers" dns 203.0.113.53 site.test=203.0.113.80 direct.test=192.0.2.66 &
bg="$bg $!"
$S python3 -I "$helpers" dns 10.99.0.1 site.test=198.51.100.9 direct.test=192.0.2.7 &
bg="$bg $!"
$S python3 -I "$helpers" relay 10.99.0.1 443 51820 2>"$work/relay.log" &
bg="$bg $!"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=relay -days 1 -keyout "$work/tls.key" -out "$work/tls.crt" 2>/dev/null
$S python3 -I "$helpers" relay 10.99.0.1 8443 51820 "$work/tls.crt" "$work/tls.key" 2>"$work/tls-relay.log" &
bg="$bg $!"
for site in 203.0.113.80 2001:db8:80::80; do
  $S python3 -I "$helpers" sink $site 8081 &
  bg="$bg $!"
  $S python3 -I -m http.server --bind $site -d "$work/www" 8080 2>>"$work/http.log" >/dev/null &
  bg="$bg $!"
done

# the service
export JIYU_SERVICE_DATA="$work/data" HIDDIFY_ADMIN_BG_DATA="$work/data" JIYU_SERVICE_RUN="$work/run"
export JIYU_SERVICE_LISTEN=127.0.0.1:18030 JIYU_ENGINE_NO_RESOLVED=1
"${SERVICE_BIN:-$root/target/debug/jiyu-service}" run >"$work/service.log" 2>&1 &
svc=$!
for i in 1 2 3 4 5 6 7 8 9 10; do sleep 0.3; nc -z 127.0.0.1 18030 2>/dev/null && break; done
probe="$root/target/debug/examples/probe"
export OWNER_PID=$$

. "$root/service/tests/lib.sh"
handshake() { # waits up to $1 s for a handshake with the server
  i=0
  while [ $i -lt $(($1 * 4)) ]; do
    $S $WG show wg0 latest-handshakes | awk '{exit !($2 > 0)}' && return 0
    sleep 0.25; i=$((i + 1))
  done
  return 1
}
rss() { # the service's memory and its engine module's, kB
  total=$(awk '/VmRSS/ {print $2}' "/proc/$svc/status")
  for c in $(cat /proc/$svc/task/*/children 2>/dev/null); do
    total=$((total + $(awk '/VmRSS/ {print $2}' "/proc/$c/status" 2>/dev/null || echo 0)))
  done
  echo "$total"
}

server_pub=$($WG pubkey <"$work/server.key")
client_key=$(cat "$work/client.key")
# as many ranges as a country's geoip list: thousands of routes at the connect
many=$(seq 0 2999 | awk '{printf "%s\"100.%d.%d.0/24\"", (NR > 1 ? "," : ""), 64 + int($1 / 256), $1 % 256}')
rules='{"rules":[{"enabled":true,"list_order":1,"name":"d","outbound":"direct","domain_suffix":["direct.test"]},{"enabled":true,"list_order":2,"name":"b","outbound":"block","domain":["blocked.test"],"ip_cidr":["198.18.0.0/15"]},{"enabled":true,"list_order":3,"name":"many","outbound":"direct","ip_cidr":['"$many"']}]}'
extra=',"hosts":[["site.test","203.0.113.80"],["mine.test","192.0.2.9"],["*.mine.test","192.0.2.9"]]'
export SETTINGS="{\"enable-tun\":true,\"chain-status\":\"off\",\"log-level\":\"warn\",\"log-file\":\"/dev/null\",\"remote-dns-address\":\"udp://203.0.113.53\",\"direct-dns-address\":\"udp://10.99.0.1\",\"wireguard-noise\":{\"level\":\"dht\"},\"route-rule\":$rules$extra}"
export CONFIG="{\"endpoints\":[{\"type\":\"wireguard\",\"tag\":\"wg\",\"address\":[\"10.8.0.2/32\"],\"private_key\":\"$client_key\",\"peers\":[{\"address\":\"10.99.0.1\",\"port\":51820,\"public_key\":\"$server_pub\",\"allowed_ips\":[\"0.0.0.0/0\"]}]}]}"

echo "--- WireGuard over UDP"
echo "service rss idle kB: $(rss)"
$probe start
if handshake 5; then echo "ok   handshake"; else echo "FAIL handshake"; fails=$((fails + 1)); fi
check "web through the tunnel" '[ "$(curl -s -m 5 http://203.0.113.80:8080/hello)" = hello ]'
check "the server saw the tunnel's address" "grep -q '^10.8.0.2' '$work/http.log'"
check "noise before the handshake" "$S nft list ruleset | grep -q 'counter packets [1-9]'"
check "DNS through the tunnel" '[ "$(dig +short +tries=1 +time=3 @172.19.0.53 site.test)" = 203.0.113.80 ]'
check "a direct rule's name asks the direct DNS" '[ "$(dig +short +tries=1 +time=3 @172.19.0.53 direct.test)" = 192.0.2.7 ]'
check "its address routed direct" 'ip route get 192.0.2.7 | grep -q "dev v0"'
check "other addresses through the TUN" 'ip route get 192.0.2.8 | grep -q "dev tun-jiyu"'
check "a blocked name refused" 'dig +tries=1 +time=3 @172.19.0.53 blocked.test | grep -q REFUSED'
check "a blocked range prohibited" 'ip route show table 19033 | grep -q "prohibit 198.18.0.0/15"'
check "a name of Hosts, asked of no server" '[ "$(dig +short +tries=1 +time=3 @172.19.0.53 mine.test a.b.mine.test | sort -u)" = 192.0.2.9 ]'
check "nor its HTTPS record" 'dig +tries=1 +time=3 @172.19.0.53 mine.test TYPE65 | grep -q "status: NOERROR.*" && [ -z "$(dig +short +tries=1 +time=3 @172.19.0.53 mine.test TYPE65)" ]'
check "no AAAA: no IPv6 in the tunnel" '[ -z "$(dig +short +tries=1 +time=3 AAAA @172.19.0.53 site.test)" ]'
curl -s --limit-rate 30k -o /dev/null http://203.0.113.80:8080/big &
dl=$!
sleep 2.5
$probe streams >"$work/streams.log" || true
kill $dl 2>/dev/null || true
check "Traffic: the program, its pid and the name" "grep -q 'connection: curl pid $dl site.test proxy' '$work/streams.log'"
check "Traffic: a blocked lookup" "grep -q 'blocked.test block' '$work/streams.log'"
check "totals" "grep -q 'total up [1-9]' '$work/streams.log'"
whole "files of 100 MB, three at once, down and up, whole" 203.0.113.80 3 3
lossy() { # MB/s of an upload over a line that loses 1 of 100 and is 40 ms there and back; and how the app's TCP sends
  tc qdisc add dev v0 root netem delay 40ms loss 1% limit 10000
  curl -s -m 8 -o /dev/null -w '%{size_upload} %{time_total}\n' -H 'Expect:' -T "$work/www/big" "$sink/" >"$work/lossy" &
  sleep 3
  sent=$(ss -tinH dst 203.0.113.80 | grep -o 'bbr\|cubic\|reno' | head -1)
  wait $! || true
  tc qdisc del dev v0 root
  awk -v by="$sent" '{printf "%.1f MB/s by %s\n", $1 / $2 / 1e6, by}' "$work/lossy"
}
bbr=$(lossy)
echo "upload over a line that loses 1%, BBR on: $bbr"
check "Auto MTU: the longest there is, on the TUN" "grep -q 'MTU: 1420 is' '$work/service.log' && ip link show tun-jiyu | grep -q 'mtu 1420'"
numbers
echo "service rss connected kB: $(rss)"
$probe stop
SETTINGS="$(echo "$SETTINGS" | sed 's/^{/{"bbr":false,/')" $probe start
handshake 5 || true
plain=$(lossy)
echo "upload over a line that loses 1%, BBR off: $plain"
echo "upload MB/s, BBR off: $(speed up)"
if modprobe -n tcp_bbr 2>/dev/null || grep -q bbr /proc/sys/net/ipv4/tcp_available_congestion_control 2>/dev/null; then
  check "BBR as the switch says" "echo '$bbr' | grep -q 'by bbr' && ! echo '$plain' | grep -q 'by bbr'"
fi
$probe stop
ip link set v0 mtu 1400; $S ip link set v1 mtu 1400
$probe start
handshake 5 || true; sleep 1.5
check "Auto MTU: on a way of 1400 bytes" "grep -q 'MTU: 1340 is' '$work/service.log' && ip link show tun-jiyu | grep -q 'mtu 1340'"
check "web through it" '[ "$(curl -s -m 5 http://203.0.113.80:8080/hello)" = hello ]'
$probe stop
ip link set v0 mtu 1500; $S ip link set v1 mtu 1500
SETTINGS="$(echo "$SETTINGS" | sed 's/^{/{"wireguard-mtu":1380,/')" $probe start
handshake 5 || true; sleep 1.5
check "a chosen MTU stays" "ip link show tun-jiyu | grep -q 'mtu 1380'"
$probe stop
sleep 0.3
check "the TUN gone" '! ip link show tun-jiyu'
check "the routing undone" '! ip rule | grep -q "lookup 19033"'
check "the firewall table gone" '! nft list table inet jiyu_engine'
echo "service rss after kB: $(rss)"

if [ -z "${ONLY:-}" ]; then
  echo "--- Proton over TCP (TunSafe)"
  export CONFIG='{}'
  export SETTINGS="{\"enable-tun\":true,\"fewer-acks\":false,\"chain-status\":\"off\",\"remote-dns-address\":\"udp://203.0.113.53\",\"builtin-profile\":\"proton\",\"proton\":{\"private-key\":\"$client_key\",\"protocol\":\"wireguard-tcp\",\"tcp-port\":443,\"servers\":[{\"public-key\":\"$server_pub\",\"udp-ip\":\"10.99.0.1\",\"tcp-ip\":\"10.99.0.1\"}]}}"
  $probe start
  check "web through WireGuard over TCP" '[ "$(curl -s -m 5 http://203.0.113.80:8080/hello)" = hello ]'
  check "the server saw Proton's address" "grep -q '^10.2.0.2' '$work/http.log'"
  check "upload as type 2 (no data header)" "grep -q 'type 2' '$work/relay.log'"
  check "IPv6 into the TUN: Proton's tunnel has it" 'ip -6 route get 2001:db8::1 | grep -q "dev tun-jiyu"'
  whole "files of 100 MB over IPv6, down and up, whole" "[2001:db8:80::80]" 1 1
  echo "download MB/s over TCP: $(speed down)"
  echo "upload MB/s over TCP: $(speed up)"
  $probe stop

  echo "--- Proton's Stealth (TunSafe in Chrome's TLS)"
  export SETTINGS="{\"enable-tun\":true,\"chain-status\":\"off\",\"remote-dns-address\":\"udp://203.0.113.53\",\"tls-fingerprint\":\"chrome\",\"builtin-profile\":\"proton\",\"proton\":{\"private-key\":\"$client_key\",\"protocol\":\"wireguard-tls\",\"tls-port\":8443,\"servers\":[{\"public-key\":\"$server_pub\",\"udp-ip\":\"10.99.0.1\",\"tls-ip\":\"10.99.0.1\"}]}}"
  $probe start
  check "web through Stealth" '[ "$(curl -s -m 5 http://203.0.113.80:8080/hello)" = hello ]'
  check "on the Rust engine, Chrome's TLS" "grep -q 'over TLS (hellochrome_155)' '$work/service.log'"
  check "one of Proton's server names" "grep -q '^sni [a-z]' '$work/tls-relay.log'"
  check "TLS 1.3" "grep -q '^tls TLSv1.3' '$work/tls-relay.log'"
  check "upload as type 2 in TLS" "grep -q 'type 2' '$work/tls-relay.log'"
  whole "files of 100 MB through Stealth, down and up, whole" 203.0.113.80 1 1
  echo "download MB/s over Stealth, fewer ACKs: $(speed down)"
  echo "upload MB/s over Stealth: $(speed up)"
  $probe stop

  echo "--- Stealth as Firefox (Auto) with the TLS tricks' fragments"
  export SETTINGS="{\"enable-tun\":true,\"chain-status\":\"off\",\"remote-dns-address\":\"udp://203.0.113.53\",\"tls-tricks\":{\"enable-fragment\":true,\"fragment-size\":\"20-40\",\"fragment-sleep\":\"1-3\",\"enable-segment-fragment\":true,\"segment-packets\":\"1-2\",\"segment-size\":\"30-60\"},\"builtin-profile\":\"proton\",\"proton\":{\"private-key\":\"$client_key\",\"protocol\":\"wireguard-tls\",\"tls-port\":8443,\"servers\":[{\"public-key\":\"$server_pub\",\"udp-ip\":\"10.99.0.1\",\"tls-ip\":\"10.99.0.1\"}]}}"
  $probe start
  check "web through Stealth in fragments" '[ "$(curl -s -m 5 http://203.0.113.80:8080/hello)" = hello ]'
  check "on the Rust engine, Firefox's TLS" "grep -q 'over TLS (hellofirefox_148)' '$work/service.log'"
  echo "download MB/s over Stealth, Firefox, fragments: $(speed down)"
  $probe stop

  echo "--- WARP over WireGuard (a kept device: its peer given, then a scan's)"
  cat >"$work/data/warp.json" <<EOF
{"devices":[{"id":"d","token":"t","private_key":"$client_key","license":"","v4":"10.8.0.2","v6":"","peer_key":"$server_pub","host":"","peer_v4":"10.99.0.1:0","peer_v6":"","ports":[51820]}]}
EOF
  chmod 600 "$work/data/warp.json"
  warp_settings() { # the unblocker hop's warp options
    echo "{\"enable-tun\":true,\"chain-status\":\"off\",\"remote-dns-address\":\"udp://203.0.113.53\",\"wireguard-noise\":{\"level\":\"dht\"},\"builtin-profile\":\"$1\",\"unblocker\":{\"warp\":$2}}"
  }
  export CONFIG='{}' SETTINGS="$(warp_settings warp '{"endpoint":"custom","clean-ip":"10.99.0.1","clean-port":51820}')"
  $probe start
  check "web through WARP" '[ "$(curl -s -m 5 http://203.0.113.80:8080/hello)" = hello ]'
  check "on the Rust engine, the given peer" "grep -q 'WARP: peer 10.99.0.1:51820' '$work/service.log'"
  $probe stop
  export SETTINGS="$(warp_settings warp '{"endpoint":"scan","scanner":{"cidrs":["10.99.0.1/32"],"ports":[51819,51820],"count":16,"timeout":500}}')"
  $probe start
  check "web through WARP, a scan's peer" '[ "$(curl -s -m 5 http://203.0.113.80:8080/hello)" = hello ]'
  check "the scan ran" "grep -q 'WARP: scanning' '$work/service.log'"
  check "its peer kept for the next connect" "grep -q '\"last\":\"10.99.0.1:51820\"' '$work/data/warp.json'"
  $probe stop

  echo "--- WARP over MASQUE (HTTP/2)"
  $S ip addr add 162.159.198.2/32 dev lo
  $S "$root/target/debug/examples/masque_edge" 162.159.198.2:443 "$work/edge.key" 2>"$work/edge.log" &
  bg="$bg $!"
  sleep 0.5
  ec=$(openssl ecparam -name prime256v1 -genkey -noout -outform DER | base64 -w0)
  cat >"$work/data/warp.json" <<EOF
{"masque":[{"license":"","private":"$ec","edge_key":"$(cat "$work/edge.key")","v4":"10.8.0.2","v6":"","id":"m","token":"t"}]}
EOF
  export SETTINGS="$(warp_settings warp_masque '{"masque":{"vhttp":"h2"}}')"
  $probe start
  check "a ping through MASQUE" 'ping -c 2 -W 3 198.51.100.77 >/dev/null'
  check "on the Rust engine, HTTP/2" "grep -q 'MASQUE: connected over HTTP/2' '$work/service.log'"
  check "the edge took cf-connect-ip with the device's certificate" "grep -q 'connect CONNECT cf-connect-ip' '$work/edge.log'"
  $probe stop

  echo "--- a rebind after unanswered handshakes"
  $S nft -f - <<'EOF'
table inet lost {
	chain c {
		type filter hook input priority -10; policy accept;
		udp dport 51820 drop
	}
}
EOF
  export SETTINGS='{"enable-tun":true,"remote-dns-address":"udp://203.0.113.53"}' CONFIG="{\"endpoints\":[{\"type\":\"wireguard\",\"tag\":\"wg\",\"address\":[\"10.8.0.2/32\"],\"private_key\":\"$client_key\",\"peers\":[{\"address\":\"10.99.0.1\",\"port\":51820,\"public_key\":\"$server_pub\"}]}]}"
  $probe start
  sleep 17
  check "a new socket after 3 unanswered handshakes" "grep -q 'unanswered: a new socket' '$work/service.log'"
  $S nft delete table inet lost
  handshake 10 || true
  check "connected again" '[ "$(curl -s -m 5 http://203.0.113.80:8080/hello)" = hello ]'
  $probe stop
fi

kill $svc 2>/dev/null || true
wait $svc 2>/dev/null || true
echo "--- service log"
tail -n 12 "$work/service.log"
echo "failed: $fails"
[ $fails = 0 ]
