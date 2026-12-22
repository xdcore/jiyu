#!/bin/sh
# The SNI spoof's five ways (net/src/spoof.rs) through a filter that resets every TLS connection whose first name is not
# let-through.example.com, three routers before the server: namespaces of its own, no password. DELAY=20: ms on each of two links.
set -eu
if [ "${SPOOF_INNER:-}" != 1 ]; then
  cd "$(dirname "$0")/../.."
  export PATH="$HOME/.cargo/bin:$PATH" work="$(mktemp -d)"
  trap 'rm -rf "$work"' EXIT
  export test="$(cargo test --offline -p jiyu-net --no-run --message-format=json 2>/dev/null | sed -n 's/.*"executable":"\([^"]*jiyu_net[^"]*\)".*/\1/p' | tail -1)"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=server -days 1 -keyout "$work/key" -out "$work/crt" 2>/dev/null
  cat >"$work/server.py" <<'P'
import socket, ssl, sys, threading
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
c.load_cert_chain(sys.argv[1] + "/crt", sys.argv[1] + "/key")
names = threading.local()
def named(sock, name, ctx): names.now = name
c.sni_callback = named
def serve(s):
    try:
        t = c.wrap_socket(s, server_side=True)
        t.recv(5)
        t.sendall(names.now.encode())
        t.recv(1)
    except Exception as e: print(e, file=sys.stderr)
s = socket.create_server(("10.77.4.2", 443), backlog=64)
while True: threading.Thread(target=serve, args=(s.accept()[0],), daemon=True).start()
P
  # what a filter past the first router sees of each connection: every packet has to follow the one before as a kernel's does
  cat >"$work/watch.py" <<'P'
import collections, signal, socket, struct, sys
s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3))
s.setsockopt(socket.SOL_SOCKET, 8, 1 << 25)
s.bind((sys.argv[1], 0))
flows = collections.defaultdict(list)
def packet(p):
    h = (p[0] & 15) * 4
    if p[0] >> 4 != 4 or p[9] != 6: return
    t = p[h:]; size = (t[12] >> 4) * 4; val = ecr = None; i = 20
    a, b, seq, ack = struct.unpack_from("!HHII", t)
    while i < size and t[i]:
        if t[i] == 8: val, ecr = struct.unpack_from("!II", t, i + 2)
        i += 1 if t[i] == 1 else t[i + 1]
    out = b == 443
    flows[a if out else b].append((out, t[13], struct.unpack_from("!H", p, 4)[0], p[8], seq, ack, struct.unpack_from("!H", t, 14)[0], val, ecr, struct.unpack_from("!H", p, 2)[0] - h - size, p[6]))
def over(*_):
    wrong, seen, fakes = collections.Counter(), 0, 0
    for flow in flows.values():
        data = [f for f in flow if f[0] and f[9]]
        if not data: continue
        seen += 1; last = start = None; echoes = set(); answered = False
        ttl = max(f[3] for f in flow if f[0])
        for out, flags, ident, hops, seq, ack, window, val, ecr, size, fragment in flow:
            if not out:
                echoes.add(val); answered |= size > 0; continue
            if flags & 4: break  # its end
            if flags & 2: start = seq
            if fragment != 0x40: wrong["no DF"] += 1
            # the IP ID is the kernel's own, so near the flow's others; from scratch it was 0 or far off (no filter can
            # demand exactly +1, as other connections take from the same counter)
            near = last is None or min((ident - last[0]) % 65536, (last[0] - ident) % 65536) <= 64
            if ident == 0 or not near: wrong["ID far from the flow"] += 1
            if last and not answered and not last[2] & 2 and window != last[1]: wrong["window"] += 1
            if not flags & 2 and seq == start: wrong["a sample passed the first router"] += 1
            if flags & 16 and ecr not in echoes: wrong["echo"] += 1
            if not flags & 16 and not flags & 2 and ecr: wrong["echo with no ACK"] += 1
            fakes += not flags & 2 and size > 0 and (not flags & 16 or (seq - start - 1) % 2**32 > 2**31 or last is not None and last[3] - val > 0 or not answered and ack != min(f[5] for f in flow if f[0] and f[5]) )
            last = ident, window, flags, val
    print(seen, "connections watched,", fakes, "fake packets told by what they must differ in; anything else:", dict(wrong) or "nothing")
    sys.exit(bool(wrong) or not fakes)
signal.signal(signal.SIGINT, over)
while True: packet(s.recv(2048))
P
  SPOOF_INNER=1 unshare -rn sh -eu "$0"
  exit
fi
bg=
trap 'kill $bg 2>/dev/null || true' EXIT
for n in m r2 r3 s; do
  unshare -n sleep 100 &
  eval "$n=$!"
  bg="$bg $!"
done
sleep 0.3
at() { n=$1; shift; eval "p=\$$n"; nsenter -t "$p" -n "$@"; }
c=$$
link() { # $1's 10.77.$3.2 to $2's 10.77.$3.1
  eval "ip link add x$3 netns \$$1 type veth peer name y$3 netns \$$2"
  at "$1" ip addr add "10.77.$3.2/24" dev "x$3"
  at "$2" ip addr add "10.77.$3.1/24" dev "y$3"
  at "$1" ip link set "x$3" up
  at "$2" ip link set "y$3" up
}
link c m 1
link m r2 2
link r2 r3 3
link s r3 4
ip route add default via 10.77.1.1
at m ip route add default via 10.77.2.1
at r2 ip route add 10.77.1.0/24 via 10.77.2.2
at r2 ip route add default via 10.77.3.1
at r3 ip route add default via 10.77.3.2
at s ip route add default via 10.77.4.1
for n in m r2 r3; do at $n sh -c 'echo 1 >/proc/sys/net/ipv4/ip_forward'; done
# by address and port, not by the kernel's connection tracking: that one does not count a packet with no ACK flag as the connection's
at m iptables -t mangle -A FORWARD -p tcp --dport 443 -m string --string let-through.example.com --algo bm -j MARK --set-mark 1
at m nft -f - <<'N'
table ip seen {
	set ok { type ipv4_addr . inet_service; flags dynamic, timeout; timeout 1m; }
	chain forward {
		type filter hook forward priority -10
		meta mark 1 add @ok { ip saddr . tcp sport }
		ip saddr . tcp sport @ok meta mark set 2
	}
}
N
at m iptables -A FORWARD -p tcp --dport 443 -m mark ! --mark 2 -m string --string example --algo bm -j REJECT --reject-with tcp-reset
if [ "${DELAY:-0}" != 0 ]; then
  at m tc qdisc add dev x2 root netem delay "${DELAY}ms"
  at r2 tc qdisc add dev y2 root netem delay "${DELAY}ms"
fi
(exec nsenter -t "$s" -n python3 -I "$work/server.py" "$work") >/dev/null 2>"$work/server.log" &
bg="$bg $!"
sleep 0.5
nsenter -t "$m" -n python3 -I "$work/watch.py" x2 &
watcher=$!
bg="$bg $watcher"
sleep 0.5
"$test" --ignored --nocapture --exact spoof::tests::past_a_filter || { tail -5 "$work/server.log"; at m iptables -nvxL FORWARD; exit 1; }
kill -INT $watcher
wait $watcher || { echo "the filter could tell the fake packets by the above"; exit 1; }
