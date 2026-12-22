#!/usr/bin/env bash
# Exercise OpenVPN 3 against the reference OpenVPN server in a private namespace.
set -euo pipefail
cd "$(dirname "$0")/../.."
export PATH="$HOME/.cargo/bin:/usr/sbin:$PATH"
binary=$(cargo test --offline --locked -j 4 -p jiyu-net --lib --no-run --message-format=json |
    python3 -c 'import json, sys; print(*(e["executable"] for e in map(json.loads, sys.stdin) if e.get("executable") and e["profile"]["test"]))')
if [[ -n ${SERVICE_BIN:-} ]]; then
    export SERVICE_BIN="$(realpath "$SERVICE_BIN")" PROBE="$PWD/target/debug/examples/probe"
    cargo build --offline --locked -j 4 -p jiyu-service --example probe
fi
unshare -rn bash -eu -s -- "$binary" <<'INNER'
binary=$1
ip link set lo up
work=$(mktemp -d /tmp/jiyu-openvpn.XXXXXXXX)
trap 'jobs -pr | xargs -r kill; wait || true; if [[ -f "$work/server.log" ]]; then tail -15 "$work/server.log"; fi; rm -rf "$work"' EXIT
cd "$work"

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -subj /CN=Jiyu-test-CA -addext basicConstraints=critical,CA:TRUE -keyout ca.key -out ca.crt
for role in server client; do
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
        -subj "/CN=Jiyu-test-$role" -keyout "$role.key" -out "$role.csr"
    echo "extendedKeyUsage=${role}Auth" > "$role.ext"
    openssl x509 -req -in "$role.csr" -CA ca.crt -CAkey ca.key -CAcreateserial \
        -days 2 -extfile "$role.ext" -out "$role.crt"
done
openvpn --genkey secret tls.key

for protocol in udp tcp; do
    server_protocol=$protocol
    if [[ $protocol == tcp ]]; then server_protocol=tcp-server; fi
    openvpn --dev tun --topology subnet --server 10.8.0.0 255.255.255.0 \
        --proto "$server_protocol" --local 127.0.0.1 --port 1194 --disable-dco --dh none \
        --ca ca.crt --cert server.crt --key server.key --tls-crypt tls.key \
        --data-ciphers AES-256-GCM --verb 3 >server.log 2>&1 &
    server=$!
    for attempt in {1..50}; do
        if grep -q 'Initialization Sequence Completed' server.log; then break; fi
        kill -0 "$server"
        sleep 0.1
    done
    grep -q 'Initialization Sequence Completed' server.log
    python3 - <<'PY' &
import socket
import threading

with socket.create_server(("10.8.0.1", 8080)) as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
    udp.bind(("10.8.0.1", 8080))
    def echo_tcp():
        with tcp.accept()[0] as stream:
            assert stream.recv(4, socket.MSG_WAITALL) == b"ping"
            stream.sendall(b"pong")
    thread = threading.Thread(target=echo_tcp)
    thread.start()
    data, peer = udp.recvfrom(4)
    assert data == b"ping"
    udp.sendto(b"pong", peer)
    thread.join()
PY
    echo_peer=$!
    {
        printf 'client\ndev tun\nproto %s\nremote 127.0.0.1 1194\nremote-cert-tls server\nverify-x509-name Jiyu-test-server name\n' "$protocol"
        for pair in ca:ca.crt cert:client.crt key:client.key tls-crypt:tls.key; do
            tag=${pair%:*}
            printf '<%s>\n' "$tag"
            cat "${pair#*:}"
            printf '</%s>\n' "$tag"
        done
    } >client.ovpn
    echo "Testing OpenVPN over $protocol"
    JIYU_OPENVPN_PROFILE="$work/client.ovpn" timeout 60 "$binary" openvpn_interop --ignored --nocapture
    wait "$echo_peer"
    if [[ -n ${SERVICE_BIN:-} ]]; then
        export JIYU_SERVICE_LISTEN=127.0.0.1:18030 JIYU_SERVICE_RUN="$work/run" JIYU_SERVICE_DATA="$work/data"
        export OWNER_PID=$$
        mkdir -p -m 700 "$JIYU_SERVICE_DATA"
        head -c 48 /dev/urandom | base64 >"$JIYU_SERVICE_DATA/control.secret"
        "$SERVICE_BIN" run >service.log 2>&1 &
        service=$!
        for attempt in {1..50}; do
            if grep -q 'listening on' service.log; then break; fi
            kill -0 "$service"
            sleep 0.1
        done
        export SETTINGS='{"mixed-port":12334,"remote-dns-address":"127.0.0.1","direct-dns-address":"127.0.0.1"}'
        CONFIG=$(python3 -c '
import json, pathlib, sys
load = lambda name: pathlib.Path(name).read_text().splitlines()
print(json.dumps({"endpoints": [{
    "type": "openvpn-client", "tag": "interop", "server": "127.0.0.1", "server_port": 1194,
    "network": sys.argv[1], "tls": {
        "certificate": load("ca.crt"), "client_certificate": load("client.crt"), "client_key": load("client.key"),
        "control_wrap": {"type": "tls_crypt", "key": load("tls.key")},
    },
}]}))
' "$protocol")
        export CONFIG
        "$PROBE" start
        python3 - <<'PY'
import socket

with socket.create_server(("10.8.0.1", 8080)) as listener, socket.create_connection(("127.0.0.1", 12334), timeout=8) as proxy:
    proxy.sendall(bytes([5, 1, 0]))
    assert proxy.recv(2, socket.MSG_WAITALL) == bytes([5, 0])
    proxy.sendall(bytes([5, 1, 0, 1, 10, 8, 0, 1, 31, 144]))
    assert proxy.recv(10, socket.MSG_WAITALL)[:2] == bytes([5, 0])
    with listener.accept()[0] as peer:
        peer.settimeout(8)
        source = peer.getpeername()[0]
        assert source.startswith("10.8.0.") and source != "10.8.0.1", source
        proxy.sendall(b"ping")
        assert peer.recv(4, socket.MSG_WAITALL) == b"ping"
        peer.sendall(b"pong")
        assert proxy.recv(4, socket.MSG_WAITALL) == b"pong"
print("Jiyu service SOCKS round trip with Go unavailable")
PY
        "$PROBE" stop
        kill "$service"
        wait "$service" || true
    fi
    kill "$server"
    wait "$server" || true
done
INNER
