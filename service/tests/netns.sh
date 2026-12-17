#!/bin/sh
# Runs a VPN service and the probe (examples/probe.rs) in a user, network and mount namespace of
# their own: no password, nothing of the host's network touched. The host's D-Bus and systemd are
# hidden, so the engine's TUN cannot ask resolved to change the host's DNS.
# Usage: service/tests/netns.sh rust|go   (go: the Go service it replaces, for the numbers)
set -eu
cd "$(dirname "$0")/../.."
mode="${1:-rust}"
export PATH="$HOME/.cargo/bin:$PATH"
cargo build -q -p jiyu-service --example probe
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/data" "$work/run" "$work/empty"
head -c 48 /dev/urandom | base64 | tr -d '\n=' >"$work/data/control.secret"
chmod 600 "$work/data/control.secret"
root="$PWD"
unshare -rnm sh -eu -c '
mount --bind "$0/empty" /run/dbus 2>/dev/null || true
mount --bind "$0/empty" /run/systemd 2>/dev/null || true
ip link set lo up
export DBUS_SYSTEM_BUS_ADDRESS=unix:path=/nonexistent
export JIYU_SERVICE_DATA="$0/data" HIDDIFY_ADMIN_BG_DATA="$0/data" JIYU_SERVICE_RUN="$0/run"
export JIYU_SERVICE_LISTEN=127.0.0.1:18030 JIYU_CORE="$1/target/core/JiyuCli"
if [ "$2" = go ]; then
  (cd "$1/target/core" && exec ./JiyuCli admin_bgservice run) >"$0/service.log" 2>&1 &
else
  "${SERVICE_BIN:-$1/target/debug/jiyu-service}" run >"$0/service.log" 2>&1 &
fi
pid=$!
for i in 1 2 3 4 5 6 7 8 9 10; do sleep 0.3; nc -z 127.0.0.1 18030 2>/dev/null && break; done
SERVICE_PID=$pid "$1/target/debug/examples/probe" || { cat "$0/service.log"; exit 1; }
echo "--- kill switch"
KILL_SWITCH=1 SERVICE_PID=$pid "$1/target/debug/examples/probe" >"$0/probe2.log" || { cat "$0/probe2.log" "$0/service.log"; exit 1; }
nft list table inet jiyu_killswitch >/dev/null 2>&1 && echo "kill switch after the disconnect, app still open: held" || echo "kill switch after the disconnect, app still open: none"
sleep 5
nft list table inet jiyu_killswitch >/dev/null 2>&1 && echo "kill switch 5 s after the app is gone: held" || echo "kill switch 5 s after the app is gone: lifted"
kill $pid; wait $pid 2>/dev/null || true
echo "--- service log"; cat "$0/service.log" | tail -n 15
' "$work" "$root" "$mode"
