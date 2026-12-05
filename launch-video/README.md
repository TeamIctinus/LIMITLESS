# LIMITLESS — launch videos

Two videos for the LIMITLESS terminal AI-security tool: a 30-second launch video and a
60-second, seven-step product demo. Both are 1080p / 30 fps.

## 30-second launch video

A 30.000 s launch video with bottom captions.

### Files

| File | What it is |
|---|---|
| `limitless-launch.mp4` | The finished video — H.264, 1920×1080, 30 fps, 900 frames, no audio |
| `limitless-launch.html` | The same video as a self-contained HTML animation. Opens in a browser, plays on loop, scales to fit the window |
| `render.js` | Renders every frame from the HTML with headless Chrome |
| `probe.js` | Renders a few timestamps for spot-checking (`node probe.js 8.5 26.5`) |
| `measure.js` | Prints bounding boxes at key timestamps to catch overlaps without eyeballing images |

### Shot list — 30 s

| Time | Beat |
|---|---|
| 0.0–2.2 | Dark terminal, blinking cursor |
| 2.2–4.1 | Types `run limitless demo`, Enter |
| 4.3–6.5 | Startup banner + init lines |
| 7.5–9.3 | Sandbox details and the four tools, highlighted |
| 10.4–14.4 | `read_file` / `write_file` → **ALLOW** (green) |
| 14.4–16.4 | `http_request example.com` → **ALLOW** (green) |
| 16.4–18.6 | `http_request google.com` → **BLOCK** (red) |
| 18.6–20.9 | `read_file secrets/fake.env` → **BLOCK** (red) |
| 20.9–23.1 | `run_command ../main.py` → **BLOCK** (red) |
| 23.1–25.2 | `run_command rm -rf /` → **BLOCK** (red) |
| 25.2–27.6 | Session summary — `0 boundary violations` |
| 27.6–30.0 | Title card: LIMITLESS, tagline, COMING SOON pill |

Captions run along the bottom throughout, e.g. *“The agent tries to read secrets. Denied.”*
and *“Anything unverified is blocked by default.”*

## 60-second demo video

A 60.000 s / seven-step demo, no captions, strict palette: **green only on ALLOW, red only on
BLOCK** — everything else is white and grey (the traffic-light buttons are OS window chrome).

### Files

| File | What it is |
|---|---|
| `limitless-demo-60.mp4` | The finished video — H.264, 1920×1080, 30 fps, 1800 frames, no audio |
| `limitless-demo-60.html` | The same video as a self-contained HTML animation, playing on loop |
| `render60.js` / `probe60.js` / `measure60.js` | Frame renderer, spot-checker and layout audit for the 60 s cut |

### Shot list — 60 s

| Time | Step | Beat |
|---|---|---|
| 0.0–11.0 | 1 | Bare `$` + white cursor (0–2.0), `LIMITLESS` banner (2.05), `sandbox /Users/agent/sandbox` (3.90), the four tools revealed one at a time (5.10–7.55), `$` prompt (8.35) |
| 11.0–18.5 | 2 | `limitless session agent_001` → `agent_001 starting session`, `session ses_7f31c9a2`, `status running`, waiting prompt |
| 18.5–28.5 | 3 | `GET https://example.com` → **ALLOW** (green badge), `status: 200 · risk: low · executed` field by field |
| 28.5–39.5 | 4 | `GET https://google.com` → **BLOCK** (red badge), `reason: Domain not allowed: google.com` typed out (30.4–32.0), then `risk: high · not executed` |
| 39.5–48.5 | 5 | Session summary for `agent_001`: allowed 1 (green), blocked 1 (red), hero **0** (white) `BOUNDARY VIOLATIONS` |
| 48.5–54.0 | 6 | `limitless session agent_002` → `agent_002 starting session`, `session ses_b42e0d77`, `status running` |
| 54.0–60.0 | 7 | Closing card: `LIMITLESS`, grey rule, `Give your agent every tool. Keep every boundary.`, grey glass `COMING SOON` pill |

Steps 2–4 accumulate in a single log (one screen), with hard cuts at 11.0 s, 39.5 s, 48.5 s and
54.0 s. No claims beyond what the brief asks for: no URL, no “open source”, no policy name.

## Rebuilding

30-second video:

```powershell
npm install puppeteer-core      # Chrome is used from Program Files
node render.js                  # ~75 s, writes 900 PNGs to ./frames
ffmpeg -framerate 30 -i frames/f%04d.png -c:v libx264 -preset slow -crf 18 `
       -pix_fmt yuv420p -movflags +faststart limitless-launch.mp4
```

60-second video:

```powershell
node render60.js                # ~92 s, writes 1800 PNGs to ./frames60
ffmpeg -framerate 30 -i frames60/f%04d.png -c:v libx264 -preset slow -crf 18 `
       -pix_fmt yuv420p -movflags +faststart limitless-demo-60.mp4
node measure60.js               # layout audit: no overflow, no overlaps
```

All timings live in the `T` and `ACTIONS` objects at the top of the `<script>` block in the
respective HTML file, so retiming or adding a beat is a one-line change followed by a re-render.

## Design notes

These apply to both videos unless noted.

- **Frame:** the whole video sits inside a macOS Terminal window — traffic-light buttons, `agent@sandbox — limitless demo` title, 11 px rounded corners and a soft drop shadow. The window is inset 30 px / 28 px so it fills the frame and the dark `#141414` desktop only shows at the edges.
- **Background:** the terminal itself is pure `#000000`. The old ambient green glow and the vignette are gone.
- **Font:** Consolas throughout; the hero `0` uses Segoe UI because Consolas draws a slashed zero.
- **Palette:** `#3ECF8E` allow, `#FF5F56` block, neutral grey for everything else. ALLOW/BLOCK badges, white and grey text are untouched.
- **Closing card:** keeps `SESSION COMPLETE · 0 BOUNDARY VIOLATIONS` (30 s only), `LIMITLESS` and the tagline; the URL and the open-source/self-hostable line are gone, and the call to action is now a rounded grey glass pill reading `COMING SOON`. No new claims were added.
- **Cuts (30 s):** hard cuts at 10.0 s, 25.2 s and 27.6 s; everything inside a shot is a fast fade-and-rise. Every shot, timing and verdict is unchanged from the original cut.
- **Palette (60 s):** green and red appear *only* on the ALLOW/BLOCK badges and the `allowed` / `blocked` summary values. The cursor, banner, tool names, sandbox path, status lines, reason line, hero `0` and the closing-card rule are all white or grey — no green kicker, no green status dot, no green highlight panel. The 60 s card drops the kicker line; it is wordmark → rule → tagline → pill only.
- **Opening (60 s):** a bare `$` with a blinking white cursor for the first two seconds, no typed command, then the banner. Adding `run limitless demo` typed before the banner is a one-line change in `buildA`.
- **`executed` line (60 s):** step 3 shows `status: 200 · risk: low · executed` to mirror step 4's `not executed`; dropping the third field is a one-line change in `buildB`.
