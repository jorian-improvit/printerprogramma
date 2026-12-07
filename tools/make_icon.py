"""Tekent het app-icoon (zelfde ontwerp als op de pagina) en schrijft icon.ico.
Alleen standaardbibliotheek. Gebruik: python3 tools/make_icon.py"""
import os
import struct
import zlib

ACCENT = (29, 92, 77)
WHITE = (255, 255, 255)
RECEIPT = [(10, 7), (22, 7), (22, 25), (20, 23.5), (18, 25), (16, 23.5), (14, 25), (12, 23.5), (10, 25)]
LINES = [((13, 12), (19, 12)), ((13, 15.5), (19, 15.5)), ((13, 19), (17, 19))]


def in_rounded_rect(x, y, size=32, r=7):
    cx = min(max(x, r), size - r)
    cy = min(max(y, r), size - r)
    return (x - cx) ** 2 + (y - cy) ** 2 <= r * r and 0 <= x <= size and 0 <= y <= size


def in_polygon(x, y, pts):
    inside = False
    j = len(pts) - 1
    for i in range(len(pts)):
        xi, yi = pts[i]
        xj, yj = pts[j]
        if (yi > y) != (yj > y) and x < (xj - xi) * (y - yi) / (yj - yi) + xi:
            inside = not inside
        j = i
    return inside


def near_segment(x, y, a, b, w=0.8):
    (ax, ay), (bx, by) = a, b
    dx, dy = bx - ax, by - ay
    t = max(0, min(1, ((x - ax) * dx + (y - ay) * dy) / (dx * dx + dy * dy)))
    px, py = ax + t * dx, ay + t * dy
    return (x - px) ** 2 + (y - py) ** 2 <= w * w


def color_at(x, y):
    if not in_rounded_rect(x, y):
        return None
    if in_polygon(x, y, RECEIPT) and not any(near_segment(x, y, a, b) for a, b in LINES):
        return WHITE
    return ACCENT


def render(size, ss=4):
    rows = []
    for py in range(size):
        row = bytearray()
        for px in range(size):
            r = g = b = a = 0
            for sy in range(ss):
                for sx in range(ss):
                    x = (px + (sx + 0.5) / ss) * 32 / size
                    y = (py + (sy + 0.5) / ss) * 32 / size
                    c = color_at(x, y)
                    if c:
                        r += c[0]; g += c[1]; b += c[2]; a += 255
            n = ss * ss
            alpha = a // n
            if alpha:
                k = a / 255
                row += bytes((int(r / k), int(g / k), int(b / k), alpha))
            else:
                row += b"\0\0\0\0"
        rows.append(bytes(row))
    return rows


def png(size):
    raw = b"".join(b"\0" + r for r in render(size))
    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def main():
    sizes = [16, 24, 32, 48, 64, 128, 256]
    images = [png(s) for s in sizes]
    out = struct.pack("<HHH", 0, 1, len(sizes))
    offset = 6 + 16 * len(sizes)
    for s, img in zip(sizes, images):
        out += struct.pack("<BBBBHHII", s % 256, s % 256, 0, 0, 1, 32, len(img), offset)
        offset += len(img)
    out += b"".join(images)
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, "icon.ico"), "wb") as f:
        f.write(out)


if __name__ == "__main__":
    main()
