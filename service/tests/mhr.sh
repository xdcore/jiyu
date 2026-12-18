#!/bin/sh
# MHR on the Rust engine end to end, in namespaces of its own (as vmess.sh): a Google front with an Apps
# Script behind it (net/examples/mhr_front.rs) in one, the service, driven by examples/probe.rs, in another.
# Usage: service/tests/mhr.sh
# SERVICE_BIN: another build of the service (target/release/jiyu-service, for the numbers)
set -eu
if [ "${MHR_TEST_INNER:-}" != 1 ]; then
  cd "$(dirname "$0")/../.."
  export PATH="$HOME/.cargo/bin:$PATH"
  . service/tests/cores.sh
  cargo build -q -p jiyu-service --bins --example probe
  cargo build -q --release -p jiyu-net --example mhr_front
  export root="$PWD" work="$(mktemp -d)"
  trap 'rm -rf "$work"' EXIT
  mkdir -p "$work/data" "$work/run" "$work/empty" "$work/ca"
  head -c 48 /dev/urandom | base64 | tr -d '\n=' >"$work/data/control.secret"
  chmod 600 "$work/data/control.secret"
  MHR_TEST_INNER=1 unshare -rnm sh -eu "$0"
  exit
fi
trap 'kill $bg 2>/dev/null || true' EXIT
mount --bind "$work/empty" /run/dbus 2>/dev/null || true
mount --bind "$work/empty" /run/systemd 2>/dev/null || true
export DBUS_SYSTEM_BUS_ADDRESS=unix:path=/nonexistent
ip link set lo up
unshare -n sleep 300 &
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
# one CA for both: the front's, which the service trusts, and the one that ends the apps' TLS
$S "$root/target/release/examples/mhr_front" 10.99.0.1:443 "$work/ca" &
bg="$bg $!"
i=0
while [ $i -lt 50 ] && ! nc -z 10.99.0.1 443 2>/dev/null; do sleep 0.1; i=$((i + 1)); done

export JIYU_SERVICE_DATA="$work/data" HIDDIFY_ADMIN_BG_DATA="$work/data" JIYU_SERVICE_RUN="$work/run" SSL_CERT_FILE="$work/ca/ca.crt"
export JIYU_SERVICE_LISTEN=127.0.0.1:18030 JIYU_CORE="$root/target/core/JiyuCli" JIYU_ENGINE_NO_RESOLVED=1
"${SERVICE_BIN:-$root/target/debug/jiyu-service}" run >"$work/service.log" 2>&1 &
svc=$!
i=0
while [ $i -lt 50 ] && ! nc -z 127.0.0.1 18030 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
probe="$root/target/debug/examples/probe"
export OWNER_PID=$$
. "$root/service/tests/lib.sh"

export CONFIG='{}' SETTINGS="{\"enable-tun\":true,\"chain-status\":\"off\",\"log-level\":\"warn\",\"log-file\":\"/dev/null\",\"tls-fingerprint\":\"hellochrome_155\",\"remote-dns-address\":\"udp://1.1.1.1\",\"direct-dns-address\":\"udp://1.1.1.1\",\"builtin-profile\":\"mhr\",\"mhr\":{\"deployment-ids\":[\"AKfy\"],\"auth-key\":\"k\",\"front-address\":\"10.99.0.1:443\",\"certificate-path\":\"$work/ca/ca.crt\",\"key-path\":\"$work/ca/ca.key\"}}"
$probe start
# any address the TUN takes will do: the name in the TLS hello is the site's
export CURL="curl -s -m 60 --cacert $work/ca/ca.crt --connect-to ::198.18.0.9:"
check "a page through MHR, its certificate the CA's" '[ "$($CURL https://site.test/1234 | wc -c)" = 1234 ]'
check "on the kernel's TCP" "grep -q \"MHR, the kernel's TCP\" '$work/service.log'"
check "a name gets a fake address" 'dig +short +tries=1 +time=3 @172.19.0.53 site.test | grep -q "^198.18"'
head -c 3000000 /dev/urandom >"$work/random"
check "an upload, whole" '[ "$($CURL -H Expect: --data-binary @$work/random https://site.test/up)" = 3000000 ]'
check "twenty at once" "[ \"\$(for i in \$(seq 20); do \$CURL https://s\$i.test/50000 & done | wc -c)\" = 1000000 ]"

cost() { # runs $1 and prints how long it took and the engine's CPU time
  before=$(ticks); t0=$(date +%s%N)
  sh -c "$1" >/dev/null
  echo "$((($(date +%s%N) - t0) / 1000000)) ms, CPU ms: $(( ($(ticks) - before) * 1000 / $(getconf CLK_TCK) ))"
}
echo "300 MB down: $(cost 'for i in 1 2 3 4 5 6 7 8 9 10; do $CURL https://site.test/30000000; done')"
head -c 30000000 /dev/zero >"$work/zeros"
echo "150 MB up: $(cost 'for i in 1 2 3 4 5; do $CURL -H Expect: --data-binary @$work/zeros https://site.test/up; done')"
for i in $(seq 300); do echo "url = https://s$((i % 40)).test/20000"; echo "output = /dev/null"; done >"$work/page"
echo "5 pages of 300 files of 40 sites, 30 at once: $(cost 'for i in 1 2 3 4 5; do $CURL --parallel --parallel-max 30 -K $work/page; done')"
$S tc qdisc add dev v1 root tbf rate 50mbit burst 64k latency 30ms
echo "such a page at 50 Mbit/s, three times: $(cost 'for i in 1 2 3; do $CURL --parallel --parallel-max 30 -K $work/page; done')"
$S tc qdisc del dev v1 root
$probe stop
check "the TUN gone" '! ip link show tun-jiyu'
kill $svc 2>/dev/null || true
wait $svc 2>/dev/null || true
echo "--- service log"
tail -n 8 "$work/service.log"
echo "failed: $fails"
[ $fails = 0 ]
