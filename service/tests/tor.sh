#!/bin/sh
# Tor on a network of its own: authorities, relays, exits and bridges of every kind, all the Tor Project's own programs, in namespaces
# (no password, nothing leaves this host). What runs on it: net/src/tor/lab.rs, then the service with its TUN as a connect has it.
# Usage: service/tests/tor.sh [test]     one of lab.rs, or `service`; HOLD=1: the network alone, till it is stopped; its folder is said;
# KEEP=: a folder for the logs
set -eu
if [ "${TOR_TEST_INNER:-}" != 1 ]; then
  cd "$(dirname "$0")/../.."
  export PATH="$HOME/.cargo/bin:$PATH"
  service/tests/servers.sh
  [ "${HOLD:-}" ] || [ "${1:-service}" != service ] || cargo build -q --offline -p jiyu-service --bins --example probe
  [ "${HOLD:-}" ] || [ "$*" = service ] || bin="$(cargo test --offline -p jiyu-net --no-run --message-format=json 2>/dev/null | sed -n 's/.*"executable":"\([^"]*jiyu_net[^"]*\)".*/\1/p' | tail -1)"
  export root="$PWD" work="$(mktemp -d)" bin="${bin:-}"
  trap '[ -z "${KEEP:-}" ] || { mkdir -p "$KEEP" && cp "$work"/*.log "$KEEP" && for i in "$work"/*/info; do n="${i%/info}"; cp "$i" "$KEEP/${n##*/}.info"; done; }; rm -rf "$work"' EXIT
  trap 'exit 1' INT TERM
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=lab -addext "subjectAltName=DNS:front.test,DNS:front.example,DNS:web1.test,DNS:web2.test" -days 1 -keyout "$work/tls.key" -out "$work/tls.crt" 2>/dev/null
  mkdir -p "$work/www" "$work/empty"
  head -c 20000000 /dev/urandom >"$work/www/big"
  echo hello >"$work/www/hello"
  TOR_TEST_INNER=1 unshare -rnm sh -eu "$0" "$@"
  exit
fi
bg=
trap 'kill $bg 2>/dev/null || true' EXIT
trap 'exit 1' INT TERM
servers="$root/target/servers"
ip link set lo up
unshare -n sleep 36000 &
server=$!
bg=$server
sleep 0.2
S="nsenter -t $server -n"
ip link add v0 type veth peer name v1 netns "$server"
ip addr add 60.1.0.1/24 dev v0
ip link set v0 up
ip route add default via 60.1.0.254
$S ip link set lo up
$S ip addr add 60.1.0.254/24 dev v1
$S ip link set v1 up
$S ip route add default via 60.1.0.1
# each of them in a /16 of its own, as Tor's paths want it
for n in $(seq 30 59); do $S ip addr add "$n.1.0.1/32" dev lo; done
echo "nameserver 39.1.0.1" | tee "$work/resolv.conf" >"$work/client.conf"
mount --bind "$work/client.conf" "$(readlink -f /etc/resolv.conf)"
run() { # $1: its log; the rest: what runs among the servers
  log="$work/$1.log"
  shift
  $S "$@" >"$log" 2>&1 &
  bg="$bg $!"
}
helpers="$root/service/tests/wg_helpers.py"
run dns python3 -I "$helpers" dns 39.1.0.1 site.test=38.1.0.1 front.test=37.1.0.1 front.example=36.1.0.1 web1.test=35.1.0.1 web2.test=34.1.0.1 broker.test=33.1.0.1
run stun python3 -I "$helpers" stun 39.1.0.1 3478
run site python3 -I -m http.server --bind 38.1.0.1 -d "$work/www" 8080
run sink python3 -I "$helpers" sink 38.1.0.1 8081

common() { # $1: its name, $2: its address
  mkdir -p "$work/$1/keys"
  chmod 700 "$work/$1"
  cat <<TORRC
TestingTorNetwork 1
AssumeReachable 1
NumCPUs 1
PathsNeededToBuildCircuits 0.67
ServerDNSResolvConfFile $work/resolv.conf
ServerDNSDetectHijacking 0
ServerDNSTestAddresses
ServerDNSAllowBrokenConfig 1
DataDirectory $work/$1
Nickname $1
ContactInfo none@site.test
Address $2
OutboundBindAddress $2
ORPort $2:9001 IPv4Only
SocksPort 0
Log notice file $work/$1/log
Log info file $work/$1/info
GeoIPFile $work/empty/none
GeoIPv6File $work/empty/none
TORRC
}
# the authorities: their keys first, as every torrc names them
authority() { # $1: its number
  common "a$1" "4$1.1.0.1" >"$work/a$1.rc"
  echo | "$servers/tor-gencert" --create-identity-key --passphrase-fd 0 -m 12 -a "4$1.1.0.1:9030" -i "$work/a$1/keys/authority_identity_key" -s "$work/a$1/keys/authority_signing_key" -c "$work/a$1/keys/authority_certificate" >/dev/null 2>&1
  print="$("$servers/tor" --list-fingerprint --orport 9001 --dirserver "x 127.0.0.1:1 ffffffffffffffffffffffffffffffffffffffff" --datadirectory "$work/a$1" --nickname "a$1" 2>/dev/null | tail -1 | cut -d' ' -f2- | tr -d ' ')"
  ident="$(sed -n 's/^fingerprint //p' "$work/a$1/keys/authority_certificate")"
  echo "$ident" >"$work/a$1.ident"
  echo "DirAuthority a$1 orport=9001 no-v2 v3ident=$ident 4$1.1.0.1:9030 $print" >"$work/a$1.line"
}
for n in 1 2 3; do authority "$n" & keys="${keys:-} $!"; done
wait $keys
cat "$work"/a?.line >"$work/authorities"
cat "$work"/a?.ident >"$work/idents"
for n in 1 2 3; do
  cat >>"$work/a$n.rc" <<TORRC
DirPort 4$n.1.0.1:9030 IPv4Only
AuthoritativeDirectory 1
V3AuthoritativeDirectory 1
ExitPolicy reject *:*
TestingV3AuthInitialVotingInterval 15
TestingV3AuthInitialVoteDelay 3
TestingV3AuthInitialDistDelay 3
V3AuthVotingInterval 20 seconds
V3AuthVoteDelay 3
V3AuthDistDelay 3
TestingDirAuthVoteGuard *
MinUptimeHidServDirectoryV2 0
TestingMinExitFlagThreshold 0
TestingMinFastFlagThreshold 0
AuthDirFastGuarantee 1 bytes
AuthDirMaxServersPerAddr 0
ConsensusParams cc_alg=2 cc_cwnd_full_gap=4 cc_cwnd_full_minpct=25 cc_cwnd_inc=1 cc_cwnd_inc_rate=31 cc_cwnd_min=124 cc_sscap_exit=600 cc_vegas_alpha_exit=186 cc_vegas_delta_exit=310 UseOptimisticData=1 circ_max_cell_queue_size=1750 circ_max_cell_queue_size_out=1500 sendme_accept_min_version=1 guard-n-primary-dir-guards-to-use=2 guard-n-primary-guards-to-use=2
TORRC
done
for n in 1 2 3 4; do common "r$n" "5$n.1.0.1" >"$work/r$n.rc" && echo "ExitPolicy reject *:*" >>"$work/r$n.rc"; done
for n in 5 6 7; do
  common "r$n" "5$n.1.0.1" >"$work/r$n.rc"
  # a port no exit goes to, and one that a single exit does
  { echo ExitRelay 1; echo ExitPolicyRejectPrivate 0; echo "ExitPolicy reject *:25"; [ $n = 7 ] || echo "ExitPolicy reject *:4444"; echo "ExitPolicy accept *:*"; } >>"$work/r$n.rc"
done
for n in 1 2; do
  at="3$n.1.0.1" web="$((36 - n)).1.0.1"
  common "b$n" "$at" >"$work/b$n.rc"
  cat >>"$work/b$n.rc" <<TORRC
ExitPolicy reject *:*
BridgeRelay 1
PublishServerDescriptor 0
ExtORPort auto
ServerTransportPlugin obfs4 exec $servers/lyrebird
ServerTransportListenAddr obfs4 $at:443
ServerTransportOptions obfs4 iat-mode=$((n - 1))
ServerTransportPlugin webtunnel exec $servers/webtunnel-server
ServerTransportListenAddr webtunnel $at:15000
ServerTransportOptions webtunnel url=https://web$n.test/hidden/path
ServerTransportPlugin snowflake exec $servers/snowflake-server --disable-tls --log $work/b$n/snowflake --unsafe-logging
ServerTransportListenAddr snowflake $at:8080
ServerTransportPlugin meek exec $servers/meek-server --disable-tls --log $work/b$n/meek
ServerTransportListenAddr meek $at:7002
ServerTransportPlugin conjure exec $servers/conjure-server --allowed-stations 30.1.0.1 --log $work/b$n/conjure --unsafe-logging
ServerTransportListenAddr conjure $at:7003
TORRC
  CERT="$work/tls.crt" KEY="$work/tls.key" H2=0 run "web$n" "$servers/cdn" "http://$at:15000" "web$n.test" "web$n.test" "$web"
done
start() { # $1: a tor's name
  cat "$work/authorities" >>"$work/$1.rc"
  run "$1" "$servers/tor" -f "$work/$1.rc"
  echo $! >"$work/$1.pid"
}
for one in a1 a2 a3 r1 r2 r3 r4 r5 r6 r7 b1 b2; do start $one; done
# a CDN: the filter lets front.test's name through, and there is what meek and the broker are asked for by
CERT="$work/tls.crt" KEY="$work/tls.key" run meek "$servers/cdn" http://31.1.0.1:7002 meek.test front.test 37.1.0.1
CERT="$work/tls.crt" KEY="$work/tls.key" run front "$servers/cdn" http://33.1.0.1:80 broker.test front.example 36.1.0.1
wait_for() { # $1: what for, $2: a command that says it is there, $3: seconds
  for _ in $(seq $(($3 * 5))); do if eval "$2" >/dev/null 2>&1; then return; fi; sleep 0.2; done
  echo "FAIL $1 is not there after $3 s; its logs are in $work" >&2
  [ -z "${HOLD:-}" ] || { sleep 36000 & wait $!; }
  exit 1
}
wait_for "a bridge's key" "[ -s $work/b1/fingerprint ] && [ -s $work/b2/fingerprint ] && [ -s $work/b1/pt_state/obfs4_bridgeline.txt ] && [ -s $work/b2/pt_state/obfs4_bridgeline.txt ]" 30
for n in 1 2; do
  id="$(cut -d' ' -f2 "$work/b$n/fingerprint")" at="3$n.1.0.1"
  cert="$(sed -n 's/^Bridge obfs4 .* cert=\([^ ]*\).*/\1/p' "$work/b$n/pt_state/obfs4_bridgeline.txt")"
  {
    echo "$at:9001 $id"
    echo "obfs4 $at:443 $id cert=$cert iat-mode=$((n - 1))"
    echo "webtunnel 192.0.2.$n:443 $id url=https://web$n.test/hidden/path"
    echo "snowflake 192.0.2.3:$n $id fingerprint=$id url=https://broker.test/ fronts=front.example ice=stun:39.1.0.1:3478"
    [ $n = 2 ] || echo "meek_lite 192.0.2.20:80 url=https://meek.test/ front=front.test"
    echo "conjure $at:7003 $id"
  } >"$work/b$n.lines"
done
printf '{"displayName":"one","webSocketAddress":"ws://31.1.0.1:8080/","fingerprint":"%s"}\n{"displayName":"two","webSocketAddress":"ws://32.1.0.1:8080/","fingerprint":"%s"}\n' "$(cut -d' ' -f2 "$work/b1/fingerprint")" "$(cut -d' ' -f2 "$work/b2/fingerprint")" >"$work/bridge-list"
echo '{"open_poll_interval":1000,"moderate_poll_interval":1000,"strict_poll_interval":1000}' >"$work/poll"
run broker "$servers/snowflake-broker" -poll-interval-filepath "$work/poll" -disable-tls -addr 33.1.0.1:80 -disable-geoip -bridge-list-path "$work/bridge-list" -allowed-relay-pattern '$' -unsafe-logging
wait_for "the broker" "$S python3 -I -c 'import socket; socket.create_connection((\"33.1.0.1\", 80))'" 10
volunteer() { # $1: its number
  run "v$1" "$servers/snowflake-proxy" -broker http://33.1.0.1/ -relay ws://31.1.0.1:8080/ -allow-proxying-to-private-addresses -allow-non-tls-relay -keep-local-addresses -stun stun:39.1.0.1:3478 -allowed-relay-hostname-pattern '$' -nat-probe-server http://33.1.0.1:1/ -poll-interval 2s -unsafe-logging -verbose
  echo $! >"$work/v$1.pid"
}
volunteer 1
volunteer 2
run station "$servers/station" 30.1.0.1:443 30.1.0.1
# everybody in the consensus, the exits with their flag
all="$work/a1/cached-microdesc-consensus"
wait_for "a consensus with every relay" "[ \$(grep -c '^r ' $all) = 10 ] && [ \$(grep -c '^s .*Exit Fast' $all) = 3 ] && [ \$(grep -c 'w Bandwidth' $all) = 10 ]" 90
# an exit refuses a circuit by a relay it does not know yet
for n in 5 6 7; do wait_for "what exit $n knows" "cat $work/r$n/cached-*consensus | grep '^r ' | cut -d' ' -f3 | sort -u | wc -l | grep -qx 10" 60; done
for one in a1 a2 a3 r1 r2 r3 r4; do
  case $one in a*) at="4${one#a}" ;; r*) at="5${one#r}" ;; esac
  echo "$at.1.0.1:9001 $(cut -d' ' -f2 "$work/$one/fingerprint") $(cut -d' ' -f2 "$work/$one/fingerprint-ed25519")"
done >"$work/relays"
export TOR_LAB="$work" TOR_LAB_SERVER="$server" SSL_CERT_FILE="$work/tls.crt" REGISTRAR=30.1.0.1
if [ "${HOLD:-}" ]; then
  echo "TOR_LAB=$work TOR_LAB_SERVER=$server SSL_CERT_FILE=$SSL_CERT_FILE REGISTRAR=$REGISTRAR; its namespace: $$"
  sleep 36000 & wait $!
fi
failed=0
[ "$*" = service ] || (cd "$root/net" && "$bin" --ignored --nocapture --test-threads=1 "tor::lab::tests::$*") || failed=1
if [ "${1:-service}" = service ]; then . "$root/service/tests/tor_service.sh"; [ $fails = 0 ] || failed=1; fi
exit $failed
