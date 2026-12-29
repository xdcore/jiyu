#!/bin/bash
# Runs only in private user, network and mount namespaces. A minimal Trojan peer
# answers the TCP request so no working internet connection or VPN account is needed.
set -euo pipefail
cd "$(dirname "$0")/../.."
export PATH="$HOME/.cargo/bin:$PATH"
cargo build --offline --locked -j 2 -p jiyu-service --bins --example probe
export SERVICE_BIN="${SERVICE_BIN:-$PWD/target/debug/jiyu-service}"
unshare -rnm bash -eu <<'INNER'
mount --make-rprivate /
mount -t tmpfs -o size=32M,mode=755 tmpfs /run
export DBUS_SYSTEM_BUS_ADDRESS=unix:path=/nonexistent JIYU_ENGINE_NO_RESOLVED=1
ip link set lo up
ip link add dummy0 type dummy
ip addr add 10.77.0.2/24 dev dummy0
ip link set dummy0 up
ip route add default via 10.77.0.1
export JIYU_SERVICE_RUN=/run/engine JIYU_SERVICE_DATA=/run/data
export JIYU_SERVICE_LISTEN=127.0.0.1:18030 OWNER_PID=$$
mkdir -m 700 /run/data
head -c 48 /dev/urandom | base64 > /run/data/control.secret
"$SERVICE_BIN" run >/run/log 2>&1 &
svc=$!
trap 'kill "$svc" 2>/dev/null || true; wait "$svc" || true; tail -12 /run/log' EXIT
for i in {1..50}; do nc -z 127.0.0.1 18030 && break; sleep 0.1; done
export CONFIG='{"outbounds":[{"type":"trojan","server":"127.0.0.1","server_port":38655,"password":"test"}]}'
export SETTINGS='{"enable-tun":true,"chain-status":"unblocker","unblocker":{"mode":"fragment"},"remote-dns-address":"1.1.1.1","direct-dns-address":"1.1.1.1","route-rule":{"rules":[{"enabled":true,"list_order":1,"name":"d","outbound":"direct","ip_cidr":["198.51.100.0/24"]}]}}'
probe=target/debug/examples/probe
"$probe" start
ip link show tun-jiyu
python3 - <<'PY'
import socket,threading
with socket.create_server(('127.0.0.1',38655)) as server:
    server.settimeout(8)
    with socket.create_connection(('192.0.2.1',8080),timeout=8) as app:
        app.sendall(b'ping')
        peer,_=server.accept()
        with peer:
            peer.settimeout(8)
            data=peer.recv(72,socket.MSG_WAITALL)
            assert data[58:]==bytes([1,1,192,0,2,1,31,144])+b'\r\nping',data[58:]
            peer.sendall(b'pong')
            assert app.recv(4,socket.MSG_WAITALL)==b'pong'
print('Rust Chain TCP round trip OK')
PY
# what a rule sends direct goes by the kernel, which counts it, with its program
python3 -c '
import socket,time
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.connect(("198.51.100.9",9000))
for _ in range(20): s.send(bytes(1000)); time.sleep(0.1)' & app=$!
sleep 1
"$probe" streams >/run/streams
grep "connection: python3.* pid $app 198.51.100.9 direct" /run/streams
wait $app
"$probe" streams >/run/streams
[ "$(sed -n 's/^total up \([0-9]*\) .*/\1/p' /run/streams)" -ge 20000 ]
[ "$(cat /proc/sys/net/netfilter/nf_conntrack_acct)" = 1 ]
"$probe" stop
[ "$(cat /proc/sys/net/netfilter/nf_conntrack_acct)" = 0 ]
if ip link show tun-jiyu 2>/dev/null; then exit 1; fi
export SETTINGS='{"enable-tun":true,"chain-status":"unblocker","unblocker":{"mode":"invalid"}}'
if "$probe" start; then exit 1; fi
INNER
