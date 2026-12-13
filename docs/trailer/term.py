"""Draws an animated terminal (typing + output) as an MP4, frame by frame.

Usage: python3 -I term.py <scene.json> <out.mp4>
A scene is a list of steps: {"type": "...", "cps": 30} types after the prompt,
{"out": ["line", ...], "color": "#hex"} prints, {"wait": s} waits.
"""
import json
import subprocess
import sys

from PIL import Image, ImageDraw, ImageFont

W, H, FPS = 1280, 720, 30
BG, FG, DIM, GREEN = "#0d1117", "#e6edf3", "#8b949e", "#3fb950"
FONT = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", 24)
BOLD = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf", 24)
PAD, LH = 36, 34
CW = FONT.getlength("M")
COLS = int((W - 2 * PAD) // CW)


def wrap(text):
    out = []
    while len(text) > COLS:
        out.append(text[:COLS])
        text = text[COLS:]
    out.append(text)
    return out


def render(lines, cursor):
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    rows = []
    for kind, text, color in lines:
        for i, part in enumerate(wrap(text)):
            rows.append((kind if i == 0 else "cont", part, color))
    rows = rows[-((H - 2 * PAD) // LH):]
    for n, (kind, text, color) in enumerate(rows):
        y = PAD + n * LH
        x = PAD
        if kind == "cmd":
            d.text((x, y), "$ ", font=BOLD, fill=GREEN)
            x += 2 * CW
            d.text((x, y), text, font=FONT, fill=FG)
        else:
            d.text((x, y), text, font=FONT, fill=color or FG)
        if cursor and n == len(rows) - 1 and kind in ("cmd", "cont"):
            cx = x + FONT.getlength(text)
            d.rectangle([cx + 2, y + 4, cx + CW, y + LH - 6], fill=FG)
    return img


def main():
    steps = json.load(open(sys.argv[1]))
    ff = subprocess.Popen(
        ["ffmpeg", "-loglevel", "error", "-y", "-f", "rawvideo", "-pix_fmt", "rgb24",
         "-s", f"{W}x{H}", "-r", str(FPS), "-i", "-", "-c:v", "libx264", "-crf", "16",
         "-pix_fmt", "yuv420p", sys.argv[2]],
        stdin=subprocess.PIPE,
    )
    lines = [("cmd", "", None)]
    frame = 0

    def emit(n, cursor=True):
        nonlocal frame
        for _ in range(n):
            blink = (frame // 15) % 2 == 0
            ff.stdin.write(render(lines, cursor and blink).tobytes())
            frame += 1

    for s in steps:
        if "type" in s:
            per = max(1, round(FPS / s.get("cps", 30)))
            for ch in s["type"]:
                kind, text, color = lines[-1]
                lines[-1] = (kind, text + ch, color)
                emit(per)
            emit(6)
        elif "out" in s:
            for text in s["out"]:
                lines.append(("out", text, s.get("color")))
                emit(2, cursor=False)
            if s.get("prompt", True):
                lines.append(("cmd", "", None))
        elif "wait" in s:
            emit(round(s["wait"] * FPS))
    ff.stdin.close()
    if ff.wait() != 0:
        sys.exit(f"ffmpeg exited with {ff.returncode}")


main()
