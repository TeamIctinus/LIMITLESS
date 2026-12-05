const puppeteer = require("puppeteer-core");
const path = require("path");
const fs = require("fs");

const CHROME = "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe";
const W = 1920, H = 1080, FPS = 30, DUR = 30;
const TOTAL = DUR * FPS;
const OUT = path.join(__dirname, "frames");
const URL = "file:///" + path.join(__dirname, "limitless-launch.html").replace(/\\/g, "/") + "?render";

(async () => {
  if (!fs.existsSync(OUT)) fs.mkdirSync(OUT, { recursive: true });

  const browser = await puppeteer.launch({
    executablePath: CHROME,
    headless: "shell",
    args: [
      "--hide-scrollbars",
      "--force-device-scale-factor=1",
      "--disable-lcd-text",
      "--font-render-hinting=none",
      "--disable-gpu",
      "--no-sandbox"
    ]
  });

  const page = await browser.newPage();
  await page.setViewport({ width: W, height: H, deviceScaleFactor: 1 });
  await page.goto(URL, { waitUntil: "networkidle0" });
  await page.evaluate(() => document.fonts.ready);

  const t0 = Date.now();
  for (let i = 0; i < TOTAL; i++) {
    await page.evaluate((t) => window.seek(t), i / FPS);
    await page.screenshot({
      type: "png",
      clip: { x: 0, y: 0, width: W, height: H },
      optimizeForSpeed: true
    }).then(buf => fs.writeFileSync(path.join(OUT, "f" + String(i).padStart(4, "0") + ".png"), buf));

    if (i % 90 === 0) {
      const el = ((Date.now() - t0) / 1000);
      console.log(`frame ${i}/${TOTAL}  ${el.toFixed(1)}s`);
    }
  }

  console.log("done in " + ((Date.now() - t0) / 1000).toFixed(1) + "s");
  await browser.close();
})().catch(e => { console.error(e); process.exit(1); });
