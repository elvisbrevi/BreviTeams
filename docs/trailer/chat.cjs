// Captures chat.html frame by frame (render(t) for each frame) into an MP4.
// Usage: node chat.cjs <from_s> <to_s> <out.mp4>   (needs `playwright` and ffmpeg)
const { chromium } = require("playwright");
const { spawn } = require("child_process");
const path = require("path");

const [from, to, out] = [Number(process.argv[2]), Number(process.argv[3]), process.argv[4]];
const FPS = 30;
if (!(to > from) || !out) {
  console.error("usage: node chat.cjs <from_s> <to_s> <out.mp4>");
  process.exit(2);
}

(async () => {
  const browser = await chromium.launch({ executablePath: process.env.CHROME || undefined });
  const page = await browser.newPage({ viewport: { width: 1280, height: 720 }, deviceScaleFactor: 1.5 });
  await page.goto("file://" + path.join(__dirname, "chat.html"));
  const ff = spawn("ffmpeg", ["-loglevel", "error", "-y", "-f", "image2pipe", "-framerate", String(FPS),
    "-i", "-", "-c:v", "libx264", "-crf", "16", "-pix_fmt", "yuv420p", out], { stdio: ["pipe", "inherit", "inherit"] });
  // If ffmpeg dies mid-way, stop waiting for `drain` and fail.
  const closed = new Promise(r => ff.on("close", r));
  closed.then(code => { if (code !== 0) ff.stdin.emit("drain"); });
  for (let f = 0; f < Math.round((to - from) * FPS); f++) {
    await page.evaluate(t => window.render(t), from + f / FPS);
    const png = await page.screenshot({ type: "png" });
    if (!ff.stdin.write(png)) await new Promise(r => ff.stdin.once("drain", r));
  }
  ff.stdin.end();
  const code = await closed;
  await browser.close();
  if (code !== 0) throw new Error(`ffmpeg exited with ${code}`);
})().catch(e => { console.error(e); process.exit(1); });
