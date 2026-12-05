const puppeteer = require("puppeteer-core");
const path = require("path");

const CHROME = "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe";
const W = 1920, H = 1080;
const URL = "file:///" + path.join(__dirname, "limitless-launch.html").replace(/\\/g, "/") + "?render";

const TIMES = [0.6, 3.0, 4.6, 6.6, 8.5, 9.9, 10.4, 11.5, 17.5, 19.6, 24.9, 25.6, 26.5, 27.5, 28.4, 29.9];

(async () => {
  const browser = await puppeteer.launch({
    executablePath: CHROME, headless: "shell",
    args: ["--hide-scrollbars","--force-device-scale-factor=1","--disable-lcd-text",
           "--font-render-hinting=none","--disable-gpu","--no-sandbox"]
  });
  const page = await browser.newPage();
  await page.setViewport({ width: W, height: H, deviceScaleFactor: 1 });
  await page.goto(URL, { waitUntil: "networkidle0" });
  await page.evaluate(() => document.fonts.ready);

  for (const t of TIMES) {
    const r = await page.evaluate((tt) => {
      window.seek(tt);
      const box = (sel) => {
        const n = document.querySelector(sel);
        if (!n) return null;
        const b = n.getBoundingClientRect();
        return { l: Math.round(b.left), t: Math.round(b.top), r: Math.round(b.right), b: Math.round(b.bottom) };
      };
      const term = box("#term");
      const kids = [...document.querySelectorAll("#term > *")].map(n => {
        const b = n.getBoundingClientRect();
        return { c: n.className, t: Math.round(b.top), b: Math.round(b.bottom), l: Math.round(b.left), r: Math.round(b.right) };
      });
      const last = kids.length ? kids[kids.length - 1] : null;
      const cap = document.querySelector("#cap .c");
      const capB = cap ? cap.getBoundingClientRect() : null;
      return {
        termBottom: term ? term.b : null,
        lastClass: last ? last.c : null,
        lastBottom: last ? last.b : null,
        maxRight: kids.reduce((m, k) => Math.max(m, k.r), 0),
        capTop: capB ? Math.round(capB.top) : null,
        capText: cap ? cap.textContent : null,
        sum: (() => { const n = document.querySelector(".sum"); if (!n) return null;
          const b = n.getBoundingClientRect();
          return { l: Math.round(b.left), r: Math.round(b.right), w: Math.round(b.width) }; })(),
        sbox: (() => { const n = document.querySelector(".sbox"); if (!n) return null;
          const b = n.getBoundingClientRect();
          return { l: Math.round(b.left), r: Math.round(b.right), w: Math.round(b.width) }; })(),
        acts: [...document.querySelectorAll(".act")].map(n => {
          const b = n.getBoundingClientRect();
          return Math.round(b.bottom);
        }),
        titleOp: getComputedStyle(document.getElementById("title")).opacity
      };
    }, t);

    const overlap = (r.capTop != null && r.lastBottom != null) ? (r.lastBottom > r.capTop) : false;
    console.log(
      `t=${String(t).padStart(5)}  termBot=${r.termBottom}  last=${r.lastClass || "-"} bot=${r.lastBottom}  ` +
      `maxR=${r.maxRight}  capTop=${r.capTop} ${r.capText ? JSON.stringify(r.capText.slice(0,40)) : ""}  ` +
      `${overlap ? "*** OVERLAP ***" : "ok"}  acts=${r.acts.length}${r.acts.length ? " lastAct=" + r.acts[r.acts.length-1] : ""}` +
      (r.sum ? `  sum=${JSON.stringify(r.sum)}` : "") +
      (r.sbox ? `  sbox=${JSON.stringify(r.sbox)}` : "") +
      (r.titleOp !== "0" ? `  titleOp=${r.titleOp}` : "")
    );
  }
  await browser.close();
})().catch(e => { console.error(e); process.exit(1); });
