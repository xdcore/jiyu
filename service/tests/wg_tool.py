"""What service/tests/wg.sh needs of WireGuard's `wg`, where that is not installed: genkey, pubkey,
`set DEV private-key FILE listen-port N peer KEY allowed-ips A,B` and `show DEV latest-handshakes`
(the kernel's WireGuard over generic netlink)."""
import base64
import os
import socket
import struct
import sys


def public(secret):
    """X25519 of the base point (RFC 7748)"""
    p, k = 2**255 - 19, int.from_bytes(secret, "little") & ~7 & 2**255 - 1 | 2**254
    x2, z2, x3, z3, swap = 1, 0, 9, 1, 0
    for t in reversed(range(255)):
        bit = k >> t & 1
        if swap ^ bit:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a, b, c, d = x2 + z2, x2 - z2, x3 + z3, x3 - z3
        da, cb, aa, bb = d * a % p, c * b % p, a * a % p, b * b % p
        x3, z3 = (da + cb) ** 2 % p, 9 * (da - cb) ** 2 % p
        x2, z2 = aa * bb % p, (aa - bb) * (aa + 121665 * (aa - bb)) % p
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, p - 2, p) % p).to_bytes(32, "little")


def attr(kind, data):
    return struct.pack("=HH", 4 + len(data), kind) + data + bytes(-len(data) % 4)


def attrs(data):
    found = []
    while len(data) >= 4:
        size, kind = struct.unpack("=HH", data[:4])
        found.append((kind & 0x3FFF, data[4:size]))
        data = data[size + 3 & ~3:]
    return found


def call(family, command, body, flags):
    """the attributes of each answer"""
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 16)
    s.bind((0, 0))
    message = struct.pack("=BBH", command, 1, 0) + body
    s.send(struct.pack("=IHHII", 16 + len(message), family, 1 | flags, 1, 0) + message)
    answers = []
    while True:
        data = s.recv(1 << 16)
        while data:
            size, kind = struct.unpack("=IH", data[:6])
            if kind == 2:
                code = struct.unpack("=i", data[16:20])[0]
                if code:
                    raise OSError(-code, os.strerror(-code))
            if kind in (2, 3):
                return answers
            answers.append(attrs(data[20:size]))
            data = data[size + 3 & ~3:]


ACK, DUMP, NESTED = 4, 0x300, 0x8000


def wireguard():
    return struct.unpack("=H", dict(call(16, 3, attr(2, b"wireguard\0"), ACK)[0])[1])[0]


def configure(device, options):
    given = dict(zip(options[::2], options[1::2]))
    allowed = b""
    for network in given["allowed-ips"].split(","):
        ip, bits = network.split("/")
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        allowed += attr(NESTED, attr(1, struct.pack("=H", family)) + attr(2, socket.inet_pton(family, ip)) + attr(3, bytes([int(bits)])))
    peer = attr(1, base64.b64decode(given["peer"])) + attr(NESTED | 9, allowed)
    with open(given["private-key"]) as f:
        key = base64.b64decode(f.read())
    body = attr(2, device.encode() + b"\0") + attr(3, key) + attr(6, struct.pack("=H", int(given["listen-port"])))
    call(wireguard(), 1, body + attr(NESTED | 8, attr(NESTED, peer)), ACK)


def handshakes(device):
    for answer in call(wireguard(), 0, attr(2, device.encode() + b"\0"), DUMP):
        for _, peer in attrs(dict(answer).get(8, b"")):
            peer = dict(attrs(peer))
            print(base64.b64encode(peer[1]).decode(), struct.unpack("=q", peer[6][:8])[0], sep="\t")


command, arguments = sys.argv[1], sys.argv[2:]
if command == "genkey":
    print(base64.b64encode(os.urandom(32)).decode())
elif command == "pubkey":
    print(base64.b64encode(public(base64.b64decode(sys.stdin.read()))).decode())
elif command == "set":
    configure(arguments[0], arguments[1:])
else:
    handshakes(arguments[0])
