"""Turn SNAP lines from the c6-wids screenshot mode into PNG files.

usage: python -I snap2png.py <log> <out_dir>

Each screenshot starts with "SNAPSTART n"; each pixel row is
"SNAP y x0 run run ..." where a run is RRGG (big-endian RGB565), optionally
followed by "xN" for N repeats. Output is scaled 2x for easier viewing.
"""
import os
import struct
import sys
import zlib

W, H, SCALE = 240, 320, 2


def png(path, rows):
    raw = b"".join(b"\x00" + bytes(r) for r in rows)
    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
    w, h = len(rows[0]) // 3, len(rows)
    with open(path, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n")
        f.write(chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)))
        f.write(chunk(b"IDAT", zlib.compress(raw, 9)))
        f.write(chunk(b"IEND", b""))


def save(out_dir, n, img, seen):
    missing = [y for y in range(H) if y not in seen]
    for y in missing:  # a row cut by a log line: repeat the row above it
        if y > 0:
            img[y] = list(img[y - 1])
    rows = []
    for y in range(H):
        r = bytearray()
        for x in range(W):
            v = img[y][x]
            rgb = (((v >> 11) & 31) * 255 // 31, ((v >> 5) & 63) * 255 // 63, (v & 31) * 255 // 31)
            r += bytes(rgb) * SCALE
        rows += [r] * SCALE
    path = os.path.join(out_dir, f"snap{n}.png")
    png(path, rows)
    print(f"{path}: {len(seen)} of {H} rows" + (f" (filled {missing})" if missing else ""))


def main():
    log, out_dir = sys.argv[1], sys.argv[2]
    img, n, seen = None, None, set()
    for line in open(log, encoding="utf-8", errors="replace"):
        line = line.strip()
        if line.startswith("SNAPSTART"):
            if img is not None:
                save(out_dir, n, img, seen)
            n, img, seen = line.split()[1], [[0] * W for _ in range(H)], set()
        elif line.startswith("SNAP ") and img is not None:
            parts = line.split()
            try:
                y, x = int(parts[1]), int(parts[2])
                for tok in parts[3:]:
                    v, _, rep = tok.partition("x")
                    v, rep = int(v, 16), int(rep) if rep else 1
                    for _ in range(rep):
                        if x < W and 0 <= y < H:
                            img[y][x] = v
                        x += 1
                seen.add(y)
            except ValueError:
                continue  # a row cut by another log line
        elif line.startswith("SNAPEND") and img is not None:
            save(out_dir, n, img, seen)
            img = None
    if img is not None:
        save(out_dir, n, img, seen)


main()
