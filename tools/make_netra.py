"""Draw Netra, the shukrabits companion, and write main/netra_img.c.

Netra is an eye badge: a cream disc with an inked eye, a pixel-mosaic iris
and a few sparkles. Each mood changes the iris colours, where it looks, or
closes the eye. The disc, lids and sparkles are drawn on a 120 x 120 design
grid at 10x size and shrunk so their edges are smooth; the iris is then laid
on pixel by pixel so its little squares stay sharp. Everything is baked onto
the card colour it sits on, so the device needs no transparency.

Run from anywhere:  python -I tools/make_netra.py
"""
from pathlib import Path

from PIL import Image, ImageDraw

SIZE = 56                 # pixels on the device
K = SIZE * 10 / 120       # design units -> drawing pixels
CARD = "#131B26"          # C_CARD in ui.c
INK, PAPER = "#222633", "#FCFBF5"
GOLD, VIOLET, SIGNAL, RED, GREEN = "#F5B43C", "#7C5CF0", "#22D3EE", "#F43F5E", "#34D399"
MOODS = ["calm", "wary", "alarm", "card", "stars", "proud"]  # order of NETRA_* in ui.c
BLINKS = ("calm", "wary", "stars")  # moods with an open eye that blinks; alarm keeps staring

# Iris mosaic: a diamond of 1, 3, 5, 7, 5, 3, 1 squares. Letters pick a colour
# from the mood's palette; P is the pupil.
IRIS = ["a",
        "aba",
        "wabaa",
        "aaaPava",
        "vbbab",
        "ccu",
        "c"]
PALETTE = {
    "blue":  {"a": "#CFE0FB", "b": "#BCD4F9", "c": "#A9C6F6", "w": "#EEF4FE", "v": "#B6A6F7", "u": "#D6CCFB"},
    "amber": {"a": "#FDE7A6", "b": "#FBD36B", "c": "#F8C04A", "w": "#FFF6DA", "v": "#F59E0B", "u": "#FCD9A0"},
    "red":   {"a": "#FBC4CC", "b": "#F79AA8", "c": "#F4687D", "w": "#FFE4E8", "v": "#E11D48", "u": "#FDA4AF"},
}


def quad(p0, p1, p2, n=16):
    return [((1 - t) ** 2 * p0[0] + 2 * (1 - t) * t * p1[0] + t * t * p2[0],
             (1 - t) ** 2 * p0[1] + 2 * (1 - t) * t * p1[1] + t * t * p2[1])
            for t in (i / n for i in range(n + 1))]


class Pen:
    def __init__(self, d):
        self.d = d

    def s(self, pts):
        return [(x * K, y * K) for x, y in pts]

    def circle(self, cx, cy, r, fill, outline=None, w=0):
        self.d.ellipse([(cx - r) * K, (cy - r) * K, (cx + r) * K, (cy + r) * K],
                       fill=fill, outline=outline, width=round(w * K))

    def poly(self, pts, fill, outline=None, w=0):
        self.d.polygon(self.s(pts), fill=fill)
        if outline:
            self.stroke(pts + pts[:1], outline, w)

    def stroke(self, pts, color, w):
        pts = self.s(pts)
        self.d.line(pts, fill=color, width=round(w * K), joint="curve")
        r = w * K / 2
        for x, y in (pts[0], pts[-1]):  # round caps
            self.d.ellipse([x - r, y - r, x + r, y + r], fill=color)


def sparkle(p, cx, cy, r, fill):
    s = r * 0.28
    p.poly([(cx, cy - r), (cx + s, cy - s), (cx + r, cy), (cx + s, cy + s),
            (cx, cy + r), (cx - s, cy + s), (cx - r, cy), (cx - s, cy - s)], fill, INK, 1.6)


def open_eye(p):
    p.stroke(quad((20, 62), (60, 14), (100, 62)), INK, 5)   # top lid
    p.stroke(quad((20, 62), (60, 110), (100, 62)), INK, 5)  # bottom lid
    for a, b in (((40, 44), (35, 34)), ((60, 38), (60, 27)), ((80, 44), (85, 34))):
        p.stroke([a, b], INK, 4.5)


def closed_eye(p):
    """A happy closed eye: one arch with its lashes."""
    p.stroke(quad((24, 66), (60, 30), (96, 66)), INK, 5)
    for a, b in (((42, 52.5), (37, 43)), ((60, 48), (60, 37)), ((78, 52.5), (83, 43))):
        p.stroke([a, b], INK, 4.5)


def iris(img, palette, pupil_dx=0, pupil_dy=0):
    """Lay the mosaic on the small image: 2 x 2 squares with 1-pixel ink seams."""
    d = ImageDraw.Draw(img)
    cx, cy = SIZE // 2, round(62 * SIZE / 120)
    for r, row in enumerate(IRIS):
        for k, ch in enumerate(row):
            col = (7 - len(row)) // 2 + k
            x0, y0 = cx - 10 + col * 3, cy - 10 + r * 3
            d.rectangle([x0 - 1, y0 - 1, x0 + 2, y0 + 2], fill=INK)
            if ch != "P":
                d.rectangle([x0, y0, x0 + 1, y0 + 1], fill=palette[ch])
    # the pupil, moved by whole squares, with one white glint
    x0, y0 = cx - 1 + pupil_dx * 3, cy - 1 + pupil_dy * 3
    d.rectangle([x0 - 1, y0 - 1, x0 + 2, y0 + 2], fill=INK)
    d.point((x0, y0), fill="#FFFFFF")


def draw(mood, blink=False):
    big = round(120 * K)
    img = Image.new("RGB", (big, big), CARD)
    p = Pen(ImageDraw.Draw(img))
    p.circle(60, 60, 56, PAPER, RED if mood == "alarm" else INK, 4.5 if mood == "alarm" else 3.5)
    if mood in ("card", "proud") or blink:
        closed_eye(p)
    else:
        open_eye(p)
    if mood == "calm":
        sparkle(p, 88, 40, 8, GOLD)
        sparkle(p, 30, 84, 5, VIOLET)
    elif mood == "wary":
        sparkle(p, 88, 40, 8, GOLD)
    elif mood == "alarm":
        sparkle(p, 90, 38, 8, RED)
        sparkle(p, 28, 86, 6, RED)
    elif mood == "card":
        p.d.rounded_rectangle([82 * K, 80 * K, 110 * K, 100 * K], radius=3 * K, fill=SIGNAL, outline=INK, width=round(2 * K))
        p.stroke(quad((89, 85), (92, 90), (89, 95)), INK, 2)
        p.stroke(quad((94, 83), (99, 90), (94, 97)), INK, 2)
    elif mood == "stars":
        sparkle(p, 88, 40, 8, GOLD)
        sparkle(p, 26, 38, 6, GOLD)
        sparkle(p, 34, 86, 5, GOLD)
    elif mood == "proud":
        p.circle(94, 90, 13, GREEN, INK, 2)
        p.stroke([(88, 90), (92.5, 94.5), (100, 85.5)], INK, 3)
        sparkle(p, 30, 84, 5, VIOLET)
    small = img.resize((SIZE, SIZE), Image.LANCZOS)
    if blink:
        return small  # eye shut: no iris
    if mood == "calm":
        iris(small, PALETTE["blue"])
    elif mood == "wary":
        iris(small, PALETTE["amber"], pupil_dx=1)
    elif mood == "alarm":
        iris(small, PALETTE["red"])
    elif mood == "stars":
        iris(small, PALETTE["blue"], pupil_dy=-1)
    return small


def rgb565_bytes(img):
    out = []
    for r, g, b in img.getdata():
        v = ((r >> 3) << 11) | ((g >> 2) << 5) | (b >> 3)
        out += [v & 0xFF, v >> 8]  # little-endian, as LVGL keeps RGB565 in memory
    return out


def main():
    root = Path(__file__).resolve().parent.parent
    lines = ["/* Netra, the shukrabits companion (an eye badge): one %dx%d RGB565 face per" % (SIZE, SIZE),
             " * mood, baked onto the card colour. Generated by tools/make_netra.py; do not edit by hand. */",
             '#include "lvgl.h"', ""]
    faces = [(m, draw(m)) for m in MOODS] + [(m + "_blink", draw(m, blink=True)) for m in BLINKS]
    for name, img in faces:
        img.resize((SIZE * 4, SIZE * 4), Image.NEAREST).save(root / "build" / ("netra_%s.png" % name))
        data = rgb565_bytes(img)
        lines.append("static const uint8_t px_%s[%d] = {" % (name, len(data)))
        for i in range(0, len(data), 24):
            lines.append("    " + ", ".join("0x%02x" % b for b in data[i:i + 24]) + ",")
        lines += ["};", ""]
    lines.append("/* In the order of NETRA_* in ui.c: %s. */" % ", ".join(MOODS))
    lines.append("const lv_image_dsc_t netra_mood[%d] = {" % len(MOODS))
    for mood in MOODS:
        lines.append("    {.header = {.magic = LV_IMAGE_HEADER_MAGIC, .cf = LV_COLOR_FORMAT_RGB565, .w = %d, .h = %d,"
                     " .stride = %d}, .data_size = sizeof px_%s, .data = px_%s}," % (SIZE, SIZE, SIZE * 2, mood, mood))
    lines += ["};", ""]
    lines.append("/* Mid-blink faces, same order. A mood that does not blink repeats its own face. */")
    lines.append("const lv_image_dsc_t netra_blink[%d] = {" % len(MOODS))
    for mood in MOODS:
        name = mood + "_blink" if mood in BLINKS else mood
        lines.append("    {.header = {.magic = LV_IMAGE_HEADER_MAGIC, .cf = LV_COLOR_FORMAT_RGB565, .w = %d, .h = %d,"
                     " .stride = %d}, .data_size = sizeof px_%s, .data = px_%s}," % (SIZE, SIZE, SIZE * 2, name, name))
    lines += ["};", ""]
    (root / "main" / "netra_img.c").write_text("\n".join(lines), encoding="utf-8", newline="\n")
    print("wrote main/netra_img.c and build/netra_*.png previews")


if __name__ == "__main__":
    main()
