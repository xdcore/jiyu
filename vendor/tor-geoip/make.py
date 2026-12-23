"""make.py GEOIP: src/countries of Tor's table of the countries of IPv4 addresses, `geoip` of its Expert Bundle (from the IPFire
Location database, CC BY-SA 4.0): the countries' codes, then the ranges, each from its first /24 on: how far that is from the last
one's, and which country."""
import struct, sys, zlib
from pathlib import Path

rows = [line.strip().split(",") for line in open(sys.argv[1]) if not line.startswith("#")]
ranges, end = [], 0
for first, last, code in rows:
    first, last = int(first) + 255 >> 8, int(last) >> 8
    if first > last:
        continue
    if first > end and (not ranges or ranges[-1][1] != "??"):
        ranges.append((end, "??"))
    if not ranges or ranges[-1][1] != code:
        ranges.append((first, code))
    end = last + 1
ranges.append((end, "??"))
names = sorted({code for _, code in ranges} - {"??"})
assert len(names) < 255
starts, codes, before = bytearray(), bytearray(), 0
for first, code in ranges:
    step, before = first - before, first
    while step >= 128:
        starts.append(step & 127 | 128)
        step >>= 7
    starts.append(step)
    codes.append(255 if code == "??" else names.index(code))
packed = zlib.compress(bytes(codes) + bytes(starts), 9)
to = Path(__file__).parent / "src/countries"
to.write_bytes(bytes([len(names)]) + "".join(names).encode() + struct.pack("<I", len(codes)) + packed)
print(len(ranges), "ranges of", len(names), "countries in", to.stat().st_size, "bytes")
