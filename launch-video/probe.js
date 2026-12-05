const puppeteer = require("puppeteer-core");
const path = require("path");
const fs = require("fs");

const CHROME = "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe";
const W = 1920, H = 1080;
const OUT = path.join(__dirname, "probe");
const URL = "file:///" + path.join(__dirname, "limitless-launch.html").replace(/\\/g, "/") + "?render";

const TIMES = process.argv.slice(2).map(Number);

(async () => {
  if (!fs.existsSync(OUT)) fs.mkdirSync(OUT, { recursive: true });
  const browser = await puppeteer.launch({
    executablePath: CHROME,
    headless: "shell",
    args: ["--hide-scrollbars","--force-device-scale-factor=1","--disable-lcd-text",
           "--font-render-hinting=none","--disable-gpu","--no-sandbox"]
  });
  const page = await browser.newPage();
  await page.setViewport({ width: W, height: H, deviceScaleFactor: 1 });
  await page.goto(URL, { waitUntil: "networkidle0" });
  await page.evaluate(() => document.fonts.ready);

  for (const t of TIMES) {
    await page.evaluate((tt) => window.seek(tt), t);
    const buf = await page.screenshot({ type: "png", clip: {x:0,y:0,width:W,height:H} });
    const name = "t" + t.toFixed(2).replace(".", "_") + ".png";
    fs.writeFileSync(path.join(OUT, name), buf);
    console.log("wrote " + name);
  }
  await browser.close();
})().catch(e => { console.error(e); process.exit(1); });
