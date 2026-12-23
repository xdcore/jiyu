#!/bin/sh
# Every protocol against servers that are not ours (net/src/against.rs), in a network namespace: no root, nothing leaves
# this host. `against.sh tuic` runs those alone.
set -eu
cd "$(dirname "$0")/../.."
"$PWD/service/tests/servers.sh"
bin="$(cargo test --offline -p jiyu-net --no-run --message-format=json 2>/dev/null | sed -n 's/.*"executable":"\([^"]*jiyu_net[^"]*\)".*/\1/p' | tail -1)"
# sing-box wants a way to the internet, which leads nowhere here
exec unshare -rn sh -c 'ip link set lo up; ip link add d0 type dummy; for i in 1 11 12 13 14 15 17 18 19 20 25 36 41; do ip addr add 10.99.0.$i/24 dev d0; done; ip link set d0 up; ip route add default via 10.99.0.2; cd net; exec "$0" --ignored --nocapture --test-threads=1 "against::$1"' "$bin" "${1:-}"
