"""The server side of service/tests/wg.sh, in the server's namespace:
  dns ADDRESS name=ip ...       a DNS server on ADDRESS:53, UDP and TCP, that knows these names (A only)
  relay ADDRESS PORT WG_PORT [CERT KEY]
                                TunSafe's WireGuard over TCP on ADDRESS:PORT, to WireGuard's UDP port;
                                with CERT and KEY in TLS (Proton's Stealth), the client's SNI logged
  sink ADDRESS PORT             an HTTP server that takes uploads and answers how many bytes came and
                                their CRC-32
  oneport ADDRESS WEB SINK      a client: two connections at once from the same port, to the web server and
                                to the sink, each answered by its own
  hold ADDRESS PORT             sends 1 MB to each client and takes what it sends, until it hangs up
  held ADDRESS PORT COUNT PID   a client of hold's: COUNT connections at once, 1 MB down and 300 KB up on
                                each, then all quiet and open, then closed; PID's memory (MB) at each step
"""
import socket
import ssl
import struct
import sys
import threading
import time
import zlib


def read(conn, size):
    """size bytes, fewer at the end (TLS sockets take no MSG_WAITALL)"""
    data = b""
    while len(data) < size:
        chunk = conn.recv(size - len(data))
        if not chunk:
            break
        data += chunk
    return data


def dns(address, entries):
    names = dict(e.split("=", 1) for e in entries)

    def answer_to(query):
        i, labels = 12, []
        while i < len(query) and query[i]:
            labels.append(query[i + 1:i + 1 + query[i]].decode("ascii", "replace"))
            i += 1 + query[i]
        qtype = struct.unpack(">H", query[i + 1:i + 3])[0]
        name, end = ".".join(labels).lower(), i + 5
        ip = names.get(name)
        answer = b""
        if ip and qtype == 1:
            answer = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton(ip)
        rcode = 0 if ip else 3
        header = query[:2] + struct.pack(">HHHHH", 0x8180 | rcode, 1, 1 if answer else 0, 0, 0)
        return header + query[12:end] + answer

    def stream(conn):
        while True:
            size = read(conn, 2)
            if len(size) < 2:
                return
            answer = answer_to(read(conn, int.from_bytes(size, "big")))
            conn.sendall(len(answer).to_bytes(2, "big") + answer)

    def streams():
        server = socket.create_server((address, 53))
        while True:
            threading.Thread(target=stream, args=(server.accept()[0],), daemon=True).start()

    threading.Thread(target=streams, daemon=True).start()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((address, 53))
    while True:
        query, peer = s.recvfrom(512)
        if len(query) >= 17:
            s.sendto(answer_to(query), peer)


def stun(address, port):
    """tells each who asks where it came from (RFC 5389)"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((address, int(port)))
    while True:
        ask, (ip, at) = s.recvfrom(1500)
        if ask[:2] == b"\x00\x01" and len(ask) >= 20:
            hidden = struct.pack(">HI", at ^ 0x2112, int.from_bytes(socket.inet_aton(ip), "big") ^ 0x2112A442)
            s.sendto(b"\x01\x01\x00\x0c" + ask[4:20] + b"\x00\x20\x00\x08\x00\x01" + hidden, (ip, at))


DATA = b"\x04\x00\x00\x00"


def tunsafe(conn, wg_port):
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    # room for 1024 packets, as Proton's server (QueueOutboundSize), which the kernel doubles
    udp.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024 * 1152)
    udp.connect(("127.0.0.1", wg_port))

    def down():
        # as Proton's server: a data packet whose header the client can tell (the last one's, the
        # counter one higher) goes as type 2, without it; the client counts every frame
        prefix, count = None, 0
        while True:
            p = udp.recv(65535)
            if len(p) >= 16 and p[:4] == DATA and p[:8] == prefix and int.from_bytes(p[8:16], "little") == count:
                body = p[16:]
                frame = bytes([0x80 | len(body) >> 8, len(body) & 0xFF]) + body
            else:
                frame = len(p).to_bytes(2, "big") + p
                if len(p) >= 16 and p[:4] == DATA:
                    prefix, count = p[:8], int.from_bytes(p[8:16], "little")
            count += 1
            try:
                conn.sendall(frame)
            except OSError:
                return  # the client hung up

    threading.Thread(target=down, daemon=True).start()
    prefix, count, said = None, 0, False
    try:
        while True:
            header = read(conn, 2)
            if len(header) < 2:
                return
            kind, size = header[0] >> 6, (header[0] & 0x3F) << 8 | header[1]
            body = read(conn, size) if size else b""
            if kind not in (0, 2) or len(body) < size or (kind == 2 and prefix is None):
                return
            if kind == 2:
                body = prefix + count.to_bytes(8, "little") + body
                if not said:
                    print("type 2 from the client", file=sys.stderr, flush=True)
                    said = True
            elif len(body) >= 16 and body[:4] == DATA:
                prefix, count = body[:8], int.from_bytes(body[8:16], "little")
            count += 1  # every frame, as Proton's server
            udp.send(body)
    finally:
        conn.close()


def relay(address, port, wg_port, cert=None, key=None):
    server = socket.create_server((address, int(port)))
    tls = None
    if cert:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        tls.sni_callback = lambda conn, name, _: print("sni", name, file=sys.stderr, flush=True)
    while True:
        conn, _ = server.accept()
        if tls:
            try:
                conn = tls.wrap_socket(conn, server_side=True)
                print("tls", conn.version(), file=sys.stderr, flush=True)
            except (ssl.SSLError, OSError) as e:
                print("TLS refused:", e, file=sys.stderr, flush=True)
                continue
        threading.Thread(target=tunsafe, args=(conn, int(wg_port)), daemon=True).start()


def sink(address, port):
    def take(conn):
        data, buf = b"", bytearray(1 << 20)
        while b"\r\n\r\n" not in data:
            data += conn.recv(65536)
        head, body = data.split(b"\r\n\r\n", 1)
        size = int(head.lower().split(b"content-length:")[1].split()[0])
        # a speed test's zeros are only counted
        check = b"/check" in head.split(b"\r\n")[0]
        got, crc = len(body), zlib.crc32(body)
        while got < size:
            n = conn.recv_into(buf)
            if not n:
                return
            got += n
            if check:
                crc = zlib.crc32(memoryview(buf)[:n], crc)
        answer = b"%d %d" % (got, crc)
        conn.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: %d\r\n\r\n" % len(answer) + answer)
        conn.close()

    server = socket.create_server((address, int(port)), family=socket.AF_INET6 if ":" in address else socket.AF_INET)
    while True:
        threading.Thread(target=take, args=(server.accept()[0],), daemon=True).start()


def one_port(address, web_port, sink_port):
    web, other = (socket.socket(socket.AF_INET, socket.SOCK_STREAM) for _ in range(2))
    for s in (web, other):
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.settimeout(8)
    ports = (int(web_port), int(sink_port))
    web.bind(("0.0.0.0", 0))
    other.bind(web.getsockname())
    web.connect((address, ports[0]))
    other.connect((address, ports[1]))
    other.sendall(b"PUT /check HTTP/1.1\r\nContent-Length: 2\r\n\r\nhi")
    web.sendall(b"GET /hello HTTP/1.0\r\n\r\n")
    # not their ends: sing-box's gRPC server does not tell a site's close
    for s, answer in (web, b"\r\n\r\nhello\n"), (other, b"\r\n\r\n2 %d" % zlib.crc32(b"hi")):
        got = b""
        while not got.endswith(answer):
            part = s.recv(65536)
            assert part, got
            got += part


def hold(address, port):
    def serve(conn):
        with conn:
            try:
                conn.sendall(bytes(1 << 20))
                while conn.recv(1 << 16):
                    pass
            except OSError:
                pass

    server = socket.create_server((address, int(port)), backlog=1024)
    while True:
        threading.Thread(target=serve, args=(server.accept()[0],), daemon=True).start()


def held(address, port, count, pid):
    def rss():
        with open(f"/proc/{pid}/status") as status:
            return "%.1f" % (int(next(line for line in status if line.startswith("VmRSS:")).split()[1]) / 1024)

    def use(conns):
        conn = socket.create_connection((address, int(port)), timeout=30)
        assert len(read(conn, 1 << 20)) == 1 << 20
        conn.sendall(bytes(300000))
        conns.append(conn)

    before, conns = rss(), []
    threads = [threading.Thread(target=use, args=(conns,)) for _ in range(int(count))]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(conns) == int(count), len(conns)
    time.sleep(3)
    quiet = rss()
    for conn in conns:
        conn.close()
    time.sleep(12)
    print(before, "before,", quiet, "with", count, "open and quiet,", rss(), "12 s after they closed")


if __name__ == "__main__":
    {"dns": lambda a: dns(a[0], a[1:]), "stun": lambda a: stun(*a), "relay": lambda a: relay(*a), "sink": lambda a: sink(*a), "oneport": lambda a: one_port(*a), "hold": lambda a: hold(*a), "held": lambda a: held(*a)}[sys.argv[1]](sys.argv[2:])
