# Renders quickstart.cast to quickstart.gif: python3 render.py quickstart.cast quickstart.gif   (needs pyte and Pillow)
# A small terminal emulator pass (pyte) over the asciinema v2 events, one image per visible change.
import json, sys
import pyte
from PIL import Image, ImageDraw, ImageFont

src, dst = sys.argv[1], sys.argv[2]
rows = [json.loads(l) for l in open(src)]
hdr, events = rows[0], rows[1:]
W, H = hdr["width"], hdr["height"]
font = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", 15)
bold = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf", 15)
cw, ch, pad = round(font.getlength("M")), 21, 14
BG, FG = (30, 30, 30), (212, 212, 212)
COLORS = {"default": FG, "green": (106, 194, 106), "red": (230, 100, 100), "brown": (220, 180, 90), "cyan": (100, 200, 210)}

screen = pyte.Screen(W, H)
stream = pyte.Stream(screen)

def draw():
    img = Image.new("RGB", (W * cw + 2 * pad, H * ch + 2 * pad), BG)
    d = ImageDraw.Draw(img)
    for y in range(H):
        for x in range(W):
            c = screen.buffer[y][x]
            if c.data.strip():
                d.text((pad + x * cw, pad + y * ch), c.data, font=bold if c.bold else font, fill=COLORS.get(c.fg, FG))
    return img

frames, durs, i, t, step = [], [], 0, 0.0, 0.1
end = events[-1][0] + 3.0
while t <= end:
    while i < len(events) and events[i][0] <= t:
        stream.feed(events[i][2]); i += 1
    img = draw()
    if frames and list(img.getdata()) == list(frames[-1].getdata()):
        durs[-1] += int(step * 1000)
    else:
        frames.append(img); durs.append(int(step * 1000))
    t += step
durs[-1] += 2000  # hold the last frame before looping
frames[0].save(dst, save_all=True, append_images=frames[1:], duration=durs, loop=0, optimize=True)
print(f"{len(frames)} frames, {sum(durs)/1000:.1f}s, {W*cw+2*pad}x{H*ch+2*pad}")
