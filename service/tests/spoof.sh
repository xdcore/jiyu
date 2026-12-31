#!/bin/sh
# The SNI spoof's eight ways and the disorder (net/src/spoof.rs, fragment.rs) through a filter that resets every TLS connection whose
# first name is not let-through.example.com, three routers before the server: namespaces of its own, no password. DELAY=20: ms on each
# of two links; LOSS=2: percent lost on each of them. TEST=: some of its tests, past_a_filter:chrome (every packet of that browser's is looked at), ends_no_connection (servers that no spoof gets on
# with, and many at once), before_every_tls (MASQUE, Stealth, WARP's
# API; NO_ROOT=1: as the app's process, by ttl alone), through_chains, on_a_line_that_loses,
# each_mode_is_itself (each one's packets on the wire have its own change and no other's).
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
def listen(at):
    s = socket.create_server((at, 443), backlog=1024, family=socket.AF_INET6 if ":" in at else socket.AF_INET)
    while True: threading.Thread(target=serve, args=(s.accept()[0],), daemon=True).start()
for at in sys.argv[2:]: threading.Thread(target=listen, args=(at,)).start()
P
  # what a filter past the first router sees of each connection: every packet has to follow the one before as a kernel's does
  cat >"$work/watch.py" <<'P'
import collections, signal, socket, struct, sys
s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3))
s.setsockopt(socket.SOL_SOCKET, 8, 1 << 25)
s.bind((sys.argv[1], 0))
flows, now = collections.defaultdict(list), {}
def packet(p):
    h = (p[0] & 15) * 4
    if p[0] >> 4 != 4 or p[9] != 6: return
    t = p[h:]; size = (t[12] >> 4) * 4; val = ecr = None; i = 20
    a, b, seq, ack = struct.unpack_from("!HHII", t)
    while i < size and t[i]:
        if t[i] == 8: val, ecr = struct.unpack_from("!II", t, i + 2)
        i += 1 if t[i] == 1 else t[i + 1]
    out = b == 443
    port = a if out else b
    if out and t[13] & 2: now[port] = seq  # a port comes again for another connection
    flows[port, now.get(port)].append((out, t[13], struct.unpack_from("!H", p, 4)[0], p[8], seq, ack, struct.unpack_from("!H", t, 14)[0], val, ecr, struct.unpack_from("!H", p, 2)[0] - h - size, p[6]))
def over(*_):
    wrong, seen, fakes, turned = collections.Counter(), 0, 0, 0
    for flow in flows.values():
        data = [f for f in flow if f[0] and f[9]]
        if not data: continue
        seen += 1; last = start = None; echoes = set(); answered = False
        # disorder: some of the rest before the beginning's last. By the ttl way it is so with no trick, and by a fake hello of two
        # packets in the place of the real one's
        begins = [(f[4] + 1) % 2**32 for f in flow if f[0] and f[1] & 2]
        if begins and all(f[3] > 9 for f in data):
            once = max([i for i, f in enumerate(data) if f[4] == begins[0]], default=0)
            turned += any(0 < (f[4] - begins[0]) % 2**32 < 2**31 for f in data[:once])
        for out, flags, ident, hops, seq, ack, window, val, ecr, size, fragment in flow:
            if not out:
                echoes.add(val); answered |= size > 0; continue
            if flags & 4 and not size: break  # its end
            if last and size and not window: window = last[1]  # ghost's change
            if flags & 2: start = seq
            if fragment != 0x40: wrong["no DF"] += 1
            # the IP ID is the kernel's own, so near the flow's others; from scratch it was 0 or far off (no filter can
            # demand exactly +1, as other connections take from the same counter)
            near = last is None or min((ident - last[0]) % 65536, (last[0] - ident) % 65536) <= 64
            if ident == 0 or not near:
                wrong["ID far from the flow"] += 1
                print("ID", ident, "after", last and last[0], "flags", flags, "size", size, "answered", answered)
            if last and not answered and not last[2] & 2 and window != last[1]: wrong["window"] += 1
            if not flags & 2 and seq == start: wrong["a sample passed the first router"] += 1
            if flags & 16 and ecr not in echoes: wrong["echo"] += 1
            if not flags & 16 and not flags & 2 and ecr: wrong["echo with no ACK"] += 1
            fakes += not flags & 2 and size > 0 and (not flags & 16 or (seq - start - 1) % 2**32 > 2**31 or last is not None and last[3] - val > 0 or not answered and ack != min(f[5] for f in flow if f[0] and f[5]) )
            last = ident, window, flags, val
    print(seen, "connections watched,", turned, "with the second half first,", fakes, "fake packets told by what they must differ in; anything else:", dict(wrong) or "nothing")
    sys.exit(bool(wrong) or not fakes or turned != int(sys.argv[2]))
signal.signal(signal.SIGINT, over)
while True: packet(s.recv(2048))
P
  # each_mode_is_itself: every packet, before the filter and before the server; then what sets each fake one apart from its connection
  cat >"$work/record.py" <<'P'
import socket, sys
s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3))
s.bind((sys.argv[1], 0))
with open(sys.argv[2], "w", 1) as to:
    while True: print(s.recv(2048).hex(), file=to)
P
  cat >"$work/judge.py" <<'P'
import re, struct, sys
IS = {"seq": {"old number"}, "ttl": {"dies on the way"}, "timestamp": {"old timestamp"}, "ack": {"old ACK"}, "no-ack": {"no ACK flag"}, "ghost": {"old number", "RST", "no window"}, "md5sig": {"MD5 signature"}, "badsum": {"wrong checksum"}}
def read(path):
    for line in open(path):
        p = bytes.fromhex(line)
        if p[0] != 0x45 or p[9] != 6 or p[22:24] != b"\x01\xbb": continue
        t = p[20:struct.unpack_from("!H", p, 2)[0]]; size = (t[12] >> 4) * 4
        port, _, seq, ack = struct.unpack_from("!HHII", t)
        at = t.find(b"\x08\x0a", 20, size)
        def fold(b):
            n = sum(struct.unpack(f"!{len(b) // 2}H", b))
            while n >> 16: n = (n & 0xffff) + (n >> 16)
            return n
        pseudo = p[12:20] + struct.pack("!HH", 6, len(t))
        # of the kernel's own the card would make it: till then it is the pseudo header's
        right = fold(pseudo + t + bytes(len(t) % 2)) == 0xffff or fold(pseudo) == struct.unpack_from("!H", t, 16)[0]
        yield {"MD5 signature": b"\x13\x12" in t[20:24], "wrong checksum": not right}, port, seq, ack, t[13], struct.unpack_from("!H", t, 14)[0], struct.unpack_from("!I", t, at + 2)[0], t[size:]
def older(a, b): return (b - a) % 2**32 if 0 < (b - a) % 2**32 < 2**31 else 0
def words(so): return {word for word, yes in so.items() if yes}
there = {(p[1], p[2], p[4], p[7]) for p in read(sys.argv[2])}
first, last, found, over = {}, {}, {}, {}
for more, port, seq, ack, flags, window, stamp, data in read(sys.argv[1]):
    if flags & 2: first[port] = (seq + 1) % 2**32
    if port not in first: continue
    name = re.search(rb"([a-z0-9-]+)-(hello|http)\.let-through", data)
    common = more | {"old number": older(seq, first[port]), "RST": flags & 4, "no window": not window, "dies on the way": (port, seq, flags, data) not in there}
    if name:
        way, content = over[port] = name[1].decode(), name[2].decode()
        found.setdefault((way, content), []).append(words(common | {
            "no ACK flag": not flags & 16, "old ACK": flags & 16 and older(ack, last[port][0]) >= 66000, "old timestamp": older(stamp, last[port][1]) >= 500,
            "a number ahead": older(first[port], seq), "not a " + content: (data[:1] == b"\x16") != (content == "hello"),
            "ends past the beginning": way == "ghost" and (seq + len(data) - first[port]) % 2**32}))
    elif data == bytes([21, 3, 3, 0, 2, 1, 0]):
        found.setdefault((over.get(port), "close_notify"), []).append(words(common))
    elif flags & 16 and not flags & 4: last[port] = ack, stamp
def judge(what, seen, right):
    ok = bool(seen) and all(one == right for one in seen)
    print("ok  " if ok else "FAIL", f"{what:24}", len(seen), "seen:", "; ".join(sorted({", ".join(sorted(one)) for one in seen})) or "nothing")
    return ok
good = [judge(f"{way}, {content}", found.pop((way, content), []), IS[way]) for way in IS for content in ("hello", "http")]
good.append(judge("ghost's close_notify", found.pop((("ghost", "hello"), "close_notify"), []), {"old number", "no window"}))
if found: print("FAIL what nobody should send:", found)
sys.exit(not all(good) or bool(found))
P
  # side by side, each in a network of its own
  all=${TEST:-past_a_filter:chrome past_a_filter:firefox past_a_filter:hellochrome_120 ends_no_connection before_every_tls through_chains on_a_line_that_loses each_mode_is_itself} pids= failed=0
  for one in $all; do
    TEST=${one%:*} HELLO=${one#*:} SPOOF_INNER=1 unshare -rn sh -eu "$0" >"$work/$one" 2>&1 & pids="$pids $!"
  done
  for p in $pids; do wait $p || failed=1; done
  for one in $all; do echo "--- $one"; cat "$work/$one"; done
  exit $failed
fi
bg=
trap 'kill $bg 2>/dev/null || true' EXIT
for n in m r2 r3 s h; do
  unshare -n sleep 200 &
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
# a home router, which translates addresses: the way to 10.77.9.2
link c h 11
link h m 12
ip route add default via 10.77.1.1
at m ip route add default via 10.77.2.1
ip route add 10.77.9.0/24 via 10.77.11.1
at h ip route add default via 10.77.12.1
at h iptables -t nat -A POSTROUTING -o x12 -j MASQUERADE
at r2 ip route add 10.77.12.0/24 via 10.77.2.2
at r2 ip route add 10.77.1.0/24 via 10.77.2.2
at r2 ip route add default via 10.77.3.1
at r3 ip route add default via 10.77.3.2
at s ip route add default via 10.77.4.1
for n in m r2 r3 h; do at $n sh -c 'echo 1 >/proc/sys/net/ipv4/ip_forward'; done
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
# servers of another kind, on the same machine: one says nothing to a fake packet, one resets for it (the filter lets that one's own
# name by, so that it works with no spoof), one has no timestamps, to one the filter lets every name by but the fake one's, one knows nothing of signatures (every name by there too); and one next to us, on IPv6 too
for net in 5 6 7 8 9 10; do
  at s ip addr add "10.77.$net.2/24" dev lo
  at r3 ip route add "10.77.$net.0/24" via 10.77.4.2
done
at s ip link set lo up
at m ip link set lo up
at m ip addr add fd77::1/64 dev y1 nodad
ip addr add fd77::2/64 dev x1 nodad
at r3 iptables -A FORWARD -d 10.77.5.2 -p tcp -m string --string let-through.example.com --algo bm -j DROP
at r3 iptables -A FORWARD -d 10.77.6.2 -p tcp -m string --string let-through.example.com --algo bm -j REJECT --reject-with tcp-reset
at r3 iptables -t mangle -A FORWARD -d 10.77.7.2 -p tcp --syn -j TCPOPTSTRIP --strip-options timestamp
at m iptables -A FORWARD -d 10.77.8.2 -p tcp -m string --string let-through.example.com --algo bm -j REJECT --reject-with tcp-reset
at m iptables -A FORWARD -d 10.77.8.2 -j ACCEPT
at m iptables -A FORWARD -d 10.77.10.2 -j ACCEPT
at r3 iptables -t mangle -A FORWARD -d 10.77.10.2 -p tcp -j TCPOPTSTRIP --strip-options 19
at m iptables -A FORWARD -d 10.77.6.2 -j ACCEPT
at m iptables -A FORWARD -p tcp --dport 443 -m mark ! --mark 2 -m string --string example --algo bm -j REJECT --reject-with tcp-reset
if [ "${DELAY:-0}" != 0 ] || [ "${LOSS:-0}" != 0 ]; then
  at m tc qdisc add dev x2 root netem delay "${DELAY:-0}ms" loss "${LOSS:-0}%"
  at r2 tc qdisc add dev y2 root netem delay "${DELAY:-0}ms" loss "${LOSS:-0}%"
fi
(exec nsenter -t "$s" -n python3 -I "$work/server.py" "$work" 10.77.4.2 10.77.5.2 10.77.6.2 10.77.7.2 10.77.8.2 10.77.9.2 10.77.10.2) >/dev/null 2>"$work/server.log" &
bg="$bg $!"
(exec nsenter -t "$m" -n python3 -I "$work/server.py" "$work" 10.77.1.1 fd77::1) >/dev/null 2>&1 &
bg="$bg $!"
sleep 0.5
if [ "$TEST" = each_mode_is_itself ]; then
  for place in "$m x2" "$s x4"; do
    (exec nsenter -t "${place% *}" -n python3 -I "$work/record.py" "${place#* }" "$work/${place#* }") &
    bg="$bg $!"
  done
  sleep 0.5
  "$test" --ignored --nocapture --exact "spoof::tests::$TEST" || { tail -5 "$work/server.log"; exit 1; }
  sleep 0.5
  python3 -I "$work/judge.py" "$work/x2" "$work/x4"
  exit
fi
if [ "$TEST" != past_a_filter ]; then
  ${NO_ROOT:+unshare -U --map-user=1000} "$test" --ignored --nocapture --exact "spoof::tests::$TEST" || { tail -5 "$work/server.log"; exit 1; }
  exit
fi
nsenter -t "$m" -n python3 -I "$work/watch.py" x2 $([ "$HELLO" = hellochrome_120 ] && echo 15 || echo 35) &
watcher=$!
bg="$bg $watcher"
sleep 0.5
"$test" --ignored --nocapture --exact spoof::tests::past_a_filter || { tail -5 "$work/server.log"; at m iptables -nvxL FORWARD; exit 1; }
kill -INT $watcher
wait $watcher || { echo "the filter could tell the fake packets by the above"; exit 1; }
