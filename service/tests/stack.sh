#!/bin/sh
# The user-space TCP stack (net/src/stack.rs, vendor/smoltcp) as Android has it: on a TUN, with this kernel's TCP as its apps, in
# namespaces (no password). Speed, processor, memory, then every byte of hundreds of connections, on a TUN that loses some too; and
# in a tunnel, on lines that are far, slow or lose packets, beside the kernel's own TCP.
# Usage: service/tests/stack.sh [apps|lines]     MTU=16424; ONLY=down,quiet; RTT= RATE= LOSS= QUEUE= LATE= TWICE= one line of your own
#   GO=gvisor: sing-box's stack in our place, to compare with (as a relay: DIRECT=there for ours)
set -eu
if [ "${STACK_TEST_INNER:-}" != 1 ]; then
  cd "$(dirname "$0")/../.."
  export PATH="$HOME/.cargo/bin:$PATH"
  [ -z "${GO:-}" ] || service/tests/servers.sh
  cargo build -q --release --offline -p jiyu-net --example stack
  STACK_TEST_INNER=1 exec unshare -rnm sh -eu "$0" "$@"
fi
. service/tests/cores.sh
bin=target/release/examples/stack mtu="${MTU:-16424}" work="$(mktemp -d)" all=
trap 'kill $all 2>/dev/null; rm -rf "$work"' EXIT
trap 'exit 1' INT TERM
# three cores of those there are: the stack's, and two of its apps
set -- "${1:-all}" $(taskset -cp $$ | sed 's/.*: //; s/,/ /g' | tr ' ' '\n' | while IFS=- read -r a b; do seq "$a" "${b:-$a}"; done | sed -n '3p;5p;7p')
what=$1 core="${2:-0}" apps="${3:-0},${4:-0}"
unshare -n sleep 3600 & there=$! all=$!
sleep 0.2
T="nsenter -t $there -n"
ip link set lo up
$T ip link set lo up
ip addr add 10.9.0.1/16 dev lo
settle() { # $1: a TUN, $2: its MTU: it goes to the others, with all their traffic
  ip link set "$1" netns "$there"
  $T ip addr replace 172.19.0.1/30 dev "$1"
  $T ip link set "$1" mtu "$2" txqueuelen 10000 up
  $T ip route replace default dev "$1"
}
failed=0
if [ "$what" != lines ]; then
  [ -z "${DIRECT:-}${GO:-}" ] || { $bin site >"$work/site" & all="$all $!"; }
  if [ "${GO:-}" ]; then
    echo '{"log":{"level":"error"},"inbounds":[{"type":"tun","interface_name":"tun0","address":["172.19.0.1/30"],"mtu":'"$mtu"',"auto_route":false,"stack":"'"$GO"'"}],"outbounds":[{"type":"direct"}]}' >"$work/c.json"
    ip link add d0 type dummy && ip addr add 192.0.2.1/24 dev d0 && ip link set d0 up && ip route add default via 192.0.2.2
    GOMAXPROCS=1 taskset -c "$core" target/servers/JiyuCli srun -D "$work" -c "$work/c.json" >"$work/log" 2>&1 & server=$!
  else
    ip tuntap add dev tun0 mode tun
    taskset -c "$core" $bin serve tun0 "$mtu" >"$work/log" 2>&1 & server=$!
  fi
  all="$all $server"
  for _ in $(seq 50); do ip link show tun0 >/dev/null 2>&1 && { [ "${GO:-}" ] || grep -q ready "$work/log"; } && break; sleep 0.1; done
  sleep 0.3
  # the core keeps its full speed: this runs only when nothing else does
  taskset -c "$core" chrt -i 0 python3 -I -c 'import os
while 1: os.sched_yield()' & all="$all $!"
  settle tun0 "$mtu"
  $T taskset -c "$apps" $bin drive $server
  if [ -z "${GO:-}${DIRECT:-}${ONLY:-}" ]; then
    $T $bin check 400 | tee "$work/check"
    echo "--- and with one packet in a hundred lost, each way"
    $T tc qdisc add dev tun0 root netem loss 1% limit 10000
    $T nft 'add table inet f; add chain inet f i { type filter hook input priority 0; }; add rule inet f i iif tun0 numgen random mod 100 < 1 drop'
    $T $bin check 300 | tee -a "$work/check"
    [ "$(grep -c 'right' "$work/check")" = 2 ] && ! grep -q "BAD" "$work/check" "$work/log" && [ "$(sed -n 's/^\([0-9]*\) of \([0-9]*\) .*/\1 \2/p' "$work/check" | awk '$1 != $2' | wc -l)" = 0 ] || failed=1
  fi
  $T ip link del tun0
fi
if [ "$what" != apps ]; then
  $T $bin site >"$work/far" & all="$all $!"
  line() { # a line of these values: ours on it, then the kernel's TCP
    echo "--- $*"
    ip tuntap add dev t0 mode tun
    env "$@" $bin far t0 & one=$!
    sleep 0.05
    settle t0 1280
    wait $one || failed=1
    $T ip link del t0
    [ -z "${CHECK:-}" ] || return 0
    ip tuntap add dev t1 mode tun
    ip tuntap add dev t2 mode tun
    env "$@" $bin bridge t1 t2 >"$work/bridge" & one=$!
    sleep 0.2
    settle t1 1280
    ip addr add 10.2.0.2/24 dev t2
    ip link set t2 mtu 1280 txqueuelen 10000 up
    ip route replace default dev t2
    env "$@" $bin ask kernel || failed=1
    kill $one
    wait $one || true
    $T ip link del t1
    ip link del t2
  }
  if [ "${RTT:-}${LOSS:-}${RATE:-}${QUEUE:-}" ]; then line MB="${MB:-5}"; else
    line RTT=100
    line RTT=100 LOSS=2 MB=3
    line RTT=100 QUEUE=20
    line RTT=50 RATE=0.25 QUEUE=1000 MB=1
    line RTT=100 LOSS=2 SMALL=1
    CHECK=150 line RTT=40 LOSS=3 LATE=5 TWICE=1 CHECK=150
  fi
  ! grep "BAD" "$work/far" || failed=1
fi
exit $failed
