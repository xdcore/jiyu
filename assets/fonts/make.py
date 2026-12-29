#!/usr/bin/env python3
"""Emoji.ttf: Mozilla's Twemoji (github.com/mozilla/twemoji-colr, v0.7.0, CC BY 4.0) whose flag of Iran is the lion and sun
(commons.wikimedia.org, "State flag of Iran (1964–1980).svg", public domain), and without the names of its glyphs.
Usage: python3 -I make.py Twemoji.Mozilla.ttf flag.svg Emoji.ttf"""
import re
import struct
import sys
import xml.etree.ElementTree as ElementTree

font, flag, out = sys.argv[1:]
data = open(font, "rb").read()
tables = {}
for i in range(struct.unpack(">H", data[4:6])[0]):
    tag, _, at, size = struct.unpack(">4sIII", data[12 + 16 * i : 28 + 16 * i])
    tables[tag.decode()] = data[at : at + size]


def u16(b, at, n=1):
    return struct.unpack(f">{n}H", b[at : at + 2 * n]) if n > 1 else struct.unpack(">H", b[at : at + 2])[0]


def u32(b, at):
    return struct.unpack(">I", b[at : at + 4])[0]


def glyph_of(char):
    cmap = tables["cmap"]
    for i in range(u16(cmap, 2)):
        at = u32(cmap, 8 + 8 * i)
        if u16(cmap, at) == 12:
            for g in range(u32(cmap, at + 12)):
                first, last, glyph = struct.unpack(">III", cmap[at + 16 + 12 * g : at + 28 + 12 * g])
                if first <= char <= last:
                    return glyph + char - first
    raise SystemExit("no such character")


def ligature(first, second):
    """The one glyph for two, of the only lookup there is."""
    gsub = tables["GSUB"]
    lookups = u16(gsub, 8)
    lookup = lookups + u16(gsub, lookups + 2)
    table = lookup + u16(gsub, lookup + 6)
    covered, kind = table + u16(gsub, table + 2), None
    kind = u16(gsub, covered)
    if kind == 1:
        place = list(u16(gsub, covered + 4, u16(gsub, covered + 2))).index(first)
    else:
        place = next(start + first - a for a, z, start in (u16(gsub, covered + 4 + 6 * i, 3) for i in range(u16(gsub, covered + 2))) if a <= first <= z)
    these = table + u16(gsub, table + 6 + 2 * place)
    for i in range(u16(gsub, these)):
        one = these + u16(gsub, these + 2 + 2 * i)
        if u16(gsub, one + 2) == 2 and u16(gsub, one + 4) == second:
            return u16(gsub, one)
    raise SystemExit("no such flag")


# the flag's glyph, and what it is drawn of: a glyph and a colour each, one on another
iran = ligature(glyph_of(0x1F1EE), glyph_of(0x1F1F7))
colr, cpal = tables["COLR"], tables["CPAL"]
bases, base_at, layer_at, layers = u16(colr, 2), u32(colr, 4), u32(colr, 8), u16(colr, 12)
record = next(base_at + 6 * i for i in range(bases) if u16(colr, base_at + 6 * i) == iran)
_, first, count = u16(colr, record, 3)
own = [u16(colr, layer_at + 4 * (first + i), 2) for i in range(count)]
colours = u32(cpal, 8)
loca = [u32(tables["loca"], 4 * i) for i in range(len(tables["loca"]) // 4)]


def box(glyph):
    return struct.unpack(">4h", tables["glyf"][loca[glyph] + 2 : loca[glyph] + 10])


def colour(i):
    blue, green, red, alpha = cpal[colours + 4 * i : colours + 4 * i + 4]
    return red, green, blue, alpha


if out == "-":
    for glyph, i in own:
        print(glyph, box(glyph), "#%02x%02x%02x %d" % colour(i))
    sys.exit()

# the three stripes stay as they are; the writing and the emblem on them go
stripes = own[:3]
left, low, right, high = box(stripes[1][0])
assert (left, right) == (0, 512) and colour(stripes[1][1])[:3] == (0xEE, 0xEE, 0xEE), "not the white one"

# the lion and sun fill the drawing's middle stripe, from 200 to 400 of its 600
drawing = ElementTree.parse(flag).getroot()
scale = (high - low) / 200
shift = ((left + right) / 2 - 1050 / 2 * scale, high + 200 * scale)


def outline(d):
    """A path's contours, each its points on the curve and off it (quadratic)."""
    parts = re.findall(r"[MmLlHhVvCcSsZz]|-?(?:\d+\.\d*|\.\d+|\d+)(?:e-?\d+)?", d)
    contours, here, start, last, i, command = [], (0, 0), (0, 0), None, 0, None

    def take(n):
        nonlocal i
        i += n
        return [float(p) for p in parts[i - n : i]]

    def curve(a, b, c, z, steps=4):
        # each quarter of a cubic as a quadratic with the same tangents' middle
        def at(t):
            return tuple((1 - t) ** 3 * p + 3 * (1 - t) ** 2 * t * q + 3 * (1 - t) * t * t * r + t**3 * s for p, q, r, s in zip(a, b, c, z))

        def slope(t):
            return tuple(3 * (1 - t) ** 2 * (q - p) + 6 * (1 - t) * t * (r - q) + 3 * t * t * (s - r) for p, q, r, s in zip(a, b, c, z))

        for k in range(steps):
            t0, t1 = k / steps, (k + 1) / steps
            p0, p1, s0, s1 = at(t0), at(t1), slope(t0), slope(t1)
            middle = tuple((p + q) / 2 + (u - v) / (4 * steps) for p, q, u, v in zip(p0, p1, s0, s1))
            contours[-1] += [(middle, False), (p1, True)]

    while i < len(parts):
        if parts[i].isalpha():
            command, i = parts[i], i + 1
        relative = command.islower()

        def to(x, y):
            return (here[0] + x, here[1] + y) if relative else (x, y)

        kind, control = command.upper(), None
        if kind == "Z":
            here = start
            command = None
            last = None
            continue
        if kind == "M":
            here = start = to(*take(2))
            contours.append([(here, True)])
            command = "l" if relative else "L"
        elif kind == "L":
            here = to(*take(2))
            contours[-1].append((here, True))
        elif kind in "HV":
            (v,) = take(1)
            here = ((here[0] + v if relative else v), here[1]) if kind == "H" else (here[0], (here[1] + v if relative else v))
            contours[-1].append((here, True))
        else:
            b = to(*take(2)) if kind == "C" else (tuple(2 * h - l for h, l in zip(here, last)) if last else here)
            c, z = to(*take(2)), to(*take(2))
            curve(here, b, c, z)
            here, control = z, c
        last = control
    return contours


def glyph(contours):
    """TrueType's bytes of them, in the font's units."""
    made = []
    for contour in contours:
        points = []
        for (x, y), on in contour:
            point = (round(shift[0] + x * scale), round(shift[1] - y * scale), on)
            if not points or points[-1][:2] != point[:2]:
                points.append(point)
        while len(points) > 1 and points[0][:2] == points[-1][:2]:
            points.pop()
        if len(points) > 2:
            made.append(points)
    every = [p for c in made for p in c]
    xs, ys = [p[0] for p in every], [p[1] for p in every]
    b = struct.pack(">5h", len(made), min(xs), min(ys), max(xs), max(ys))
    end = -1
    for contour in made:
        end += len(contour)
        b += struct.pack(">H", end)
    b += struct.pack(">H", 0) + bytes(int(p[2]) for p in every)
    for axis in 0, 1:
        before = 0
        for p in every:
            b += struct.pack(">h", p[axis] - before)
            before = p[axis]
    return b + bytes(-len(b) % 4)


gold, black = (0xFF, 0xBB, 0x26, 255), (0, 0, 0, 255)
new = []
for path in (e for e in drawing.iter() if "d" in e.attrib):
    paint = gold if path.attrib.get("class") == "cls-2" else black
    contours = outline(path.attrib["d"])
    if new and new[-1][0] == paint:
        new[-1][1].extend(contours)
    else:
        new.append((paint, contours))

# the new glyphs and colours, after those there are
glyphs, entries = u16(tables["maxp"], 4), u16(cpal, 2)
glyf = tables["glyf"]
metrics = u16(tables["hhea"], 34)
hmtx = tables["hmtx"][: 4 * metrics + 2 * (glyphs - metrics)]
drawn = list(stripes)
for i, (paint, contours) in enumerate(new):
    glyf += glyph(contours)
    loca.append(len(glyf))
    hmtx += struct.pack(">h", struct.unpack(">h", glyf[loca[-2] + 2 : loca[-2] + 4])[0])
    drawn.append((glyphs + i, entries + (0 if paint == gold else 1)))
tables["glyf"], tables["hmtx"] = glyf, hmtx
tables["loca"] = struct.pack(f">{len(loca)}I", *loca)
tables["maxp"] = tables["maxp"][:4] + struct.pack(">H", glyphs + len(new)) + tables["maxp"][6:]
points = [sum(len(c) for c in contours) for _, contours in new]
most, most_contours = u16(tables["maxp"], 6, 2)
tables["maxp"] = tables["maxp"][:6] + struct.pack(">2H", max([most, *points]), max([most_contours, *(len(c) for _, c in new)])) + tables["maxp"][10:]
bgra = b"".join(bytes((c[2], c[1], c[0], c[3])) for c in (gold, black))
assert u16(cpal, 4) == 1 and colours + 4 * entries == len(cpal)
tables["CPAL"] = struct.pack(">4H", 0, entries + 2, 1, entries + 2) + cpal[8:] + bgra
assert base_at == 14 and layer_at == 14 + 6 * bases
colr = colr[:12] + struct.pack(">H", layers + len(drawn)) + colr[14 : layer_at + 4 * layers] + b"".join(struct.pack(">2H", *one) for one in drawn)
tables["COLR"] = colr[:record] + struct.pack(">3H", iran, layers, len(drawn)) + colr[record + 6 :]
# no names of glyphs, which nothing here asks for
tables["post"] = struct.pack(">I", 0x30000) + tables["post"][4:32]
del tables["FFTM"]


def checksum(b):
    b += bytes(-len(b) % 4)
    return sum(struct.unpack(f">{len(b) // 4}I", b)) & 0xFFFFFFFF


tables["head"] = tables["head"][:8] + bytes(4) + tables["head"][12:]
power = len(tables).bit_length() - 1
head = struct.pack(">I4H", 0x10000, len(tables), 16 << power, power, 16 * len(tables) - (16 << power))
at, body = 12 + 16 * len(tables), b""
for tag in sorted(tables):
    head += struct.pack(">4s3I", tag.encode(), checksum(tables[tag]), at + len(body), len(tables[tag]))
    body += tables[tag] + bytes(-len(tables[tag]) % 4)
whole = bytearray(head + body)
place = next(u32(head, 12 + 16 * i + 8) for i in range(len(tables)) if head[12 + 16 * i : 16 + 16 * i] == b"head")
whole[place + 8 : place + 12] = struct.pack(">I", (0xB1B0AFBA - checksum(bytes(whole))) & 0xFFFFFFFF)
open(out, "wb").write(whole)
print(len(new), "layers,", sum(points), "points,", len(whole), "bytes")
