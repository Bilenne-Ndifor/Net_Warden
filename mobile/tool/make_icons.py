"""Generates NetWarden's Android icons (launcher, adaptive, monochrome, status bar) from the shield logo.

    python mobile/tool/make_icons.py          (needs Pillow)
"""
from pathlib import Path

from PIL import Image, ImageDraw

RES = Path(__file__).resolve().parents[1] / "android" / "app" / "src" / "main" / "res"
BG = (11, 15, 20, 255)          # #0B0F14
BLUE = (56, 189, 248, 255)      # #38BDF8
SS = 16                         # supersampling factor
DENS = {"mdpi": 1, "hdpi": 1.5, "xhdpi": 2, "xxhdpi": 3, "xxxhdpi": 4}


def cubic(p0, p1, p2, p3, n=40):
    return [tuple((1 - t) ** 3 * a + 3 * (1 - t) ** 2 * t * b + 3 * (1 - t) * t ** 2 * c + t ** 3 * d
                  for a, b, c, d in zip(p0, p1, p2, p3)) for t in (i / n for i in range(n + 1))]


# logo in a 32x32 box (same path as the window's favicon)
SHIELD = [(16, 2), (4, 7), (4, 15)] + cubic((4, 15), (4, 22.5), (9.1, 28.1), (16, 30))[1:] \
    + cubic((16, 30), (22.9, 28.1), (28, 22.5), (28, 15))[1:] + [(28, 7)]
PULSE = [(10, 17), (13, 17), (15, 12), (18, 21), (20, 17), (22, 17)]


def logo(size, box, shield_color, pulse_color, bg=None, radius=0.0):
    """Draw the logo scaled so its 32-unit box spans `box` px, centred in a size x size image."""
    S = size * SS
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    if bg:
        d.rounded_rectangle((0, 0, S - 1, S - 1), radius=int(S * radius), fill=bg)
    k = box * SS / 32
    off = (S - box * SS) / 2
    pt = lambda p: (off + p[0] * k, off + p[1] * k)
    d.polygon([pt(p) for p in SHIELD], fill=shield_color)
    w = max(1, int(2.6 * k))
    pts = [pt(p) for p in PULSE]
    d.line(pts, fill=pulse_color, width=w, joint="curve")
    r = w / 2
    for x, y in (pts[0], pts[-1]):
        d.ellipse((x - r, y - r, x + r, y + r), fill=pulse_color)
    return img.resize((size, size), Image.LANCZOS)


def save(img, folder, name):
    p = RES / folder
    p.mkdir(parents=True, exist_ok=True)
    img.save(p / name, optimize=True)


CLEAR = (0, 0, 0, 0)
WHITE = (255, 255, 255, 255)
for dens, f in DENS.items():
    # legacy launcher icon (pre-Android 8): dark rounded tile with the blue shield
    n = round(48 * f)
    save(logo(n, n * 0.78, BLUE, BG, bg=BG, radius=0.22), f"mipmap-{dens}", "ic_launcher.png")
    # adaptive icon foreground: 108dp canvas, logo inside the 66dp safe zone
    n = round(108 * f)
    save(logo(n, n * 0.56, BLUE, BG), f"mipmap-{dens}", "ic_launcher_foreground.png")
    # monochrome layer (Android 13 themed icons): alpha only, pulse cut out
    save(logo(n, n * 0.56, WHITE, CLEAR), f"mipmap-{dens}", "ic_launcher_monochrome.png")
    # status bar / notification icon: 24dp, white, pulse cut out
    n = round(24 * f)
    save(logo(n, n * 0.92, WHITE, CLEAR), f"drawable-{dens}", "ic_stat_shield.png")

(RES / "mipmap-anydpi-v26").mkdir(exist_ok=True)
(RES / "mipmap-anydpi-v26" / "ic_launcher.xml").write_text(
    '<?xml version="1.0" encoding="utf-8"?>\n'
    '<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">\n'
    '    <background android:drawable="@color/ic_launcher_background" />\n'
    '    <foreground android:drawable="@mipmap/ic_launcher_foreground" />\n'
    '    <monochrome android:drawable="@mipmap/ic_launcher_monochrome" />\n'
    '</adaptive-icon>\n', encoding="utf-8")
(RES / "values").mkdir(exist_ok=True)
(RES / "values" / "ic_launcher_background.xml").write_text(
    '<?xml version="1.0" encoding="utf-8"?>\n<resources>\n'
    '    <color name="ic_launcher_background">#0B0F14</color>\n</resources>\n', encoding="utf-8")
old = RES / "drawable" / "ic_stat_shield.xml"
if old.exists():
    old.unlink()
# 512 px preview (also handy for a store listing)
logo(512, 400, BLUE, BG, bg=BG, radius=0.22).save(Path(__file__).resolve().parent / "icon-512.png")
print("icons written to", RES)
