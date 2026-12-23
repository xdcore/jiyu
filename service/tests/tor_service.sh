# Tor on the service with its TUN, on the network of tor.sh, which sources this: the built-in profile by each bridge, a config of
# its type, chains with it before and after another, the proxy alone
mkdir -p "$work/data" "$work/run" "$work/box"
head -c 48 /dev/urandom | base64 | tr -d '\n=' >"$work/data/control.secret"
chmod 600 "$work/data/control.secret"
mount --bind "$work/empty" /run/dbus 2>/dev/null || true
# where the system's resolv.conf may be too
mkdir -p "$work/systemd/resolve"
: >"$work/systemd/resolve/stub-resolv.conf"
mount --bind "$work/systemd" /run/systemd 2>/dev/null || true
mount --bind "$work/client.conf" "$(readlink -f /etc/resolv.conf)"
export DBUS_SYSTEM_BUS_ADDRESS=unix:path=/nonexistent
. "$root/service/tests/lib.sh"
# a proxy of somebody's, for what goes before Tor and after it
cat >"$work/box/x.json" <<CONFIG
{"log":{"loglevel":"warning"},"dns":{"servers":["39.1.0.1"]},"inbounds":[
{"listen":"33.1.0.1","port":1443,"protocol":"trojan","settings":{"clients":[{"password":"p"}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"certificates":[{"certificateFile":"$work/tls.crt","keyFile":"$work/tls.key"}]}}},
{"listen":"33.1.0.1","port":1444,"protocol":"shadowsocks","settings":{"method":"aes-128-gcm","password":"p","network":"tcp"}}],
"outbounds":[{"protocol":"freedom","sendThrough":"33.1.0.1","settings":{"domainStrategy":"UseIPv4"}}]}
CONFIG
run box "$servers/xray" run -c "$work/box/x.json"
wait_for "the proxy" "$S python3 -I -c 'import socket; [socket.create_connection((\"33.1.0.1\", p)) for p in (1443, 1444)]'" 10
export JIYU_SERVICE_DATA="$work/data" JIYU_SERVICE_RUN="$work/run" JIYU_SERVICE_LISTEN=127.0.0.1:18030 JIYU_ENGINE_NO_RESOLVED=1 DATA="$work/data" OWNER_PID=$$
"${SERVICE_BIN:-$root/target/debug/jiyu-service}" run >"$work/service.log" 2>&1 &
svc=$!
bg="$bg $svc"
for _ in $(seq 100); do nc -z 127.0.0.1 18030 2>/dev/null && break; sleep 0.1; done
probe="$root/target/debug/examples/probe"
head -c 3000000 "$work/www/big" >"$work/www/random"
settings() { # $1: the rest of them
  echo "{\"enable-tun\":true,\"set-system-proxy\":false,\"log-level\":\"warn\",\"mixed-port\":12334,\"connection-test-url\":\"http://site.test:8080/hello\",\"direct-dns-address\":\"udp://39.1.0.1\",\"remote-dns-address\":\"udp://39.1.0.1\"$1}"
}
lines() { grep "^$1" "$work/b1.lines" | tr '\n' ' '; }
tor() { echo "\"unblocker\":{\"mode\":\"${2:-tor}\",\"tor\":{$1}}"; }
trojan='{"type":"trojan","tag":"t","server":"33.1.0.1","server_port":1443,"password":"p","tls":{"enabled":true,"server_name":"front.test"}}'
shadow='{"type":"shadowsocks","tag":"s","server":"33.1.0.1","server_port":1444,"method":"aes-128-gcm","password":"p"}'
nobody='{"outbounds":[{"type":"socks","tag":"Tor","server":"127.0.0.1","server_port":9}]}'
from() { # who asked the site last
  tail -n 1 "$work/site.log" | cut -d' ' -f1
}
# TELL=1: what a check that fails has said
[ -z "${TELL:-}" ] || check() { if out="$(sh -c "$2" 2>&1)"; then echo "ok   $1"; else echo "FAIL $1: $(echo "$out" | tail -n 3 | cut -c1-300)"; fails=$((fails + 1)); fi; }
for way in ${WAYS:-relays obfs4 webtunnel meek snowflake config behind before fake proxy}; do
  export CONFIG="$nobody" exit='55.1.0.1|56.1.0.1|57.1.0.1' tun=yes
  built=',"chain-status":"off","builtin-profile":"tor",'
  case $way in
    relays) SETTINGS="$(settings "$built$(tor '"bridge":"none"')")" ;;
    obfs4 | webtunnel | snowflake) SETTINGS="$(settings "$built$(tor "\"bridge\":\"custom\",\"lines\":\"$(lines $way)\"")")" ;;
    meek) SETTINGS="$(settings "$built$(tor "\"bridge\":\"custom\",\"lines\":\"$(lines meek_lite)\"")")" ;;
    # as a link of SlipNet's becomes one
    config) SETTINGS="$(settings ',"chain-status":"off"')" CONFIG="{\"outbounds\":[{\"type\":\"tor\",\"tag\":\"T\",\"bridge\":\"custom\",\"lines\":\"$(lines obfs4)\"}]}" ;;
    # the config's server sees Tor, and the site the server
    behind) SETTINGS="$(settings ",\"chain-status\":\"unblocker\",$(tor '"bridge":"none"')")" CONFIG="{\"outbounds\":[$trojan]}" exit=33.1.0.1 ;;
    # Tor sees the config's server, and the site an exit
    before) SETTINGS="$(settings ",\"chain-status\":\"extra_security\",\"extra-security\":{\"mode\":\"tor\"},$(tor '"bridge":"none"')")" CONFIG="{\"outbounds\":[$shadow]}" ;;
    fake) SETTINGS="$(settings "$built\"enable-fake-dns\":true,$(tor '"bridge":"none"')")" ;;
    proxy) SETTINGS="$(settings "$built\"enable-mixed-port\":true,$(tor '"bridge":"none"')" | sed 's/"enable-tun":true/"enable-tun":false/')" tun= ;;
  esac
  export SETTINGS
  echo "--- $way"
  check "its own test, before" "$probe test 2>&1 | tee '$work/said' | grep -q 'delay ms' || { cat '$work/said'; false; }"
  check "it starts" "$probe start"
  # the system's DNS is the TUN's then
  [ -z "$tun" ] || echo "nameserver 172.19.0.53" >"$work/client.conf"
  site=http://38.1.0.1:8080
  [ -n "$tun" ] || export http_proxy=http://127.0.0.1:12334
  check "a page" "[ \"\$(curl -s -m 15 $site/hello)\" = hello ]"
  check "from one of its exits" "echo '$exit' | tr '|' '\n' | grep -qx \"$(from)\""
  check "a page by its name" '[ "$(curl -s -m 15 http://site.test:8080/hello)" = hello ]'
  [ -z "$tun" ] || [ $way = fake ] || check "DNS over it" '[ "$(dig +short +tries=1 +time=8 @172.19.0.53 site.test)" = 38.1.0.1 ]'
  check "10 downloads at once, whole" "for i in \$(seq 10); do curl -s -m 40 $site/random -o '$work/d'\$i & done; wait; for i in \$(seq 10); do cmp '$work/d'\$i '$work/www/random' || exit 1; done"
  check "an upload, whole" "[ \"\$(curl -s -m 40 -H 'Expect:' -T '$work/www/random' http://38.1.0.1:8081/check)\" = \"3000000 $(python3 -I -c 'import sys, zlib; print(zlib.crc32(open(sys.argv[1], "rb").read()))' "$work/www/random")\" ]"
  check "a site that refuses says so soon" 'curl -sf -m 12 http://38.1.0.1:1/; case $? in 0 | 28) false ;; esac'
  unset http_proxy
  $probe stop
  echo "nameserver 39.1.0.1" >"$work/client.conf"
  check "the TUN is gone" "! ip link show tun-jiyu"
  check "its folder is free again" "sleep 2; [ \$(ls -l /proc/$svc/fd | grep -c 'state-') = 0 ]"
done
echo "--- what does not go together"
SETTINGS="$(settings ",\"chain-status\":\"unblocker\",$(tor '"bridge":"none"')")" CONFIG='{"outbounds":[{"type":"hysteria2","server":"33.1.0.1","server_port":1,"password":"p","tls":{"enabled":true}}]}'
check "a config that needs UDP" "$probe start 2>&1 | tee '$work/said' | grep -q 'UDP' || { cat '$work/said'; false; }"
CONFIG='{"outbounds":[{"type":"tor","bridge":"none"}]}'
check "Tor through Tor" "$probe start 2>&1 | grep -q 'Tor does not go through Tor'"
SETTINGS="$(settings ',"chain-status":"off"')" CONFIG='{"outbounds":[{"type":"tor","bridge":"custom","lines":"obfs9 1.2.3.4:5"}]}'
check "a line of no known kind" "$probe start 2>&1 | grep -q 'No such kind of bridge: obfs9'"
echo "memory of the service: $(awk '/VmRSS/{print int($2 / 1024)}' /proc/$svc/status) MB"
echo "--- service log"
tail -n 4 "$work/service.log" | cut -c1-200
echo "failed: $fails"
