"""Regenerate sluice/tv_installer/icon.png from the Sluice mark (stdlib only).

The PNG carries no metadata chunks. Run: python tools/make_tv_icon.py
"""
import math
from pathlib import Path
import struct
import zlib

SIZE = 128
SCALE = SIZE / 24 * 0.78          # mark drawn in a 24-unit box, with margin
OFFSET = (SIZE - 24 * SCALE) / 2
STROKE = 1.9                      # in mark units
BACKGROUND = (0x12, 0x3b, 0x2c)
FOREGROUND = (0xb1, 0xec, 0xd0)


def segments():
    # Gate: rounded rectangle approximated by its outline, plus the stem.
    x0, y0, x1, y1 = 9.5, 3.0, 14.5, 12.5
    outline = [(x0, y0), (x1, y0), (x1, y1), (x0, y1), (x0, y0)]
    yield from zip(outline, outline[1:])
    yield (12.0, 12.5), (12.0, 14.5)
    for base in (16.5, 20.5):
        points = [(2.5 + step * 0.1, base - 0.6 * math.sin((step * 0.1) / 4.8 * math.pi)) for step in range(0, 193)]
        yield from zip(points, points[1:])


SEGMENTS = list(segments())


def distance(px, py, a, b):
    (ax, ay), (bx, by) = a, b
    dx, dy = bx - ax, by - ay
    t = max(0.0, min(1.0, ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy or 1)))
    return math.hypot(px - (ax + t * dx), py - (ay + t * dy))


def coverage(x, y):
    hits = 0
    for sx in (0.25, 0.75):
        for sy in (0.25, 0.75):
            mx, my = (x + sx - OFFSET) / SCALE, (y + sy - OFFSET) / SCALE
            if any(distance(mx, my, a, b) <= STROKE / 2 for a, b in SEGMENTS):
                hits += 1
    return hits / 4


def main():
    rows = []
    for y in range(SIZE):
        row = bytearray([0])
        for x in range(SIZE):
            c = coverage(x, y)
            row += bytes(round(bg + (fg - bg) * c) for bg, fg in zip(BACKGROUND, FOREGROUND))
        rows.append(bytes(row))

    def chunk(kind, data):
        return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data) & 0xffffffff)

    png = (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', SIZE, SIZE, 8, 2, 0, 0, 0))
           + chunk(b'IDAT', zlib.compress(b''.join(rows), 9)) + chunk(b'IEND', b''))
    target = Path(__file__).resolve().parent.parent / 'sluice' / 'tv_installer' / 'icon.png'
    target.write_bytes(png)
    print(f'wrote {target.name}: {len(png)} bytes')


if __name__ == '__main__':
    main()
