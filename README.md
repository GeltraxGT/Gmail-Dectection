# MailGuard AI — Hodda-Project

AI-powered email threat detection and digital forensics, as a Chrome
Extension for Gmail, with a full investigation dashboard.

Spec: [`hodda.md`](hodda.md) (1,042 lines — read it first).
Architecture + analysis: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## What is in this repo

| Piece | Where | Status |
|---|---|---|
| Chrome Extension (Manifest V3) | `extension/` | **Milestone 1 — working** |
| Detector engine (local, no network) | `extension/src/detector.js` | Working, tested |
| IOC extractor | `extension/src/ioc.js` | Working, tested |
| Gmail panel + banners + link guard | `extension/src/content.js` | Working, untested in live Gmail |
| Popup | `extension/popup/` | Working |
| Investigation dashboard | `extension/dashboard/` | Working, sample + real scans |
| Options page | `extension/options/` | Working |
| Tests | `tests/` | `npm test` — no dependencies |

## Install the extension (unpacked, for testing)

1. Open `chrome://extensions`, turn on **Developer mode**.
2. **Load unpacked** → pick the `extension/` folder in this repo.
3. Open Gmail. Open an email — MailGuard scans it automatically and
   shows its security panel above the message, plus a banner if it is
   suspicious. Click the extension icon for the popup, or **Open
   Dashboard** to see malicious mails, IOCs and forensic detail.

## Gmail API (Milestone 2, optional): real SPF / DKIM / DMARC

Gmail's page hides raw headers, so without this, authentication shows
UNVERIFIED. To read real headers:

1. Load the extension unpacked and copy its **ID** from `chrome://extensions`.
2. Google Cloud Console → enable **Gmail API** → OAuth consent screen
   (add yourself as a test user) → Credentials → **OAuth client ID** →
   type **Chrome Extension**, item ID = the extension ID.
3. Put the client ID in `extension/manifest.json` → `oauth2.client_id`, reload.
4. MailGuard **Settings → Connect Gmail**.

Scope is `gmail.metadata` (headers + labels only, no bodies, no
attachments). On each opened email the background worker fetches
Authentication-Results, Return-Path, Reply-To and Received headers;
SPF/DKIM/DMARC failures add to the risk score and the panel says
the result came from the header. Not connected → UNVERIFIED, as before.

## Dashboard

Open it from the popup (**Open Dashboard**) or load
`extension/dashboard/dashboard.html` in the extension. It lists
malicious mails (real scans the extension has saved, plus clearly
labelled **sample data** so the UI is demonstrable before any mail is
scanned), with risk, sender, subject, score, IOCs, headers, timeline
and evidence hashes. Click a mail for the full forensic detail.

Design: clean white professional UI in the style of the Google Arts &
Culture reference (top nav, Highlights carousel, category grids,
filterable lists) — navy ink, cyan/blue accents, red/orange/yellow
risk colours, green for verified checks.

## Honest limits (read before trusting it)

- **Heuristic, not proof.** A HIGH score means "treat as phishing
  until proven otherwise". Never label an email safe just because
  nothing was found — the dashboard says UNVERIFIED, not SAFE, when
  there is too little to judge.
- **Headers are visible-page only.** Gmail's rendered page does not
  expose full SPF/DKIM/DMARC or raw MIME. The panel never claims an
  authentication check passed unless it actually saw the header.
  Connect the optional Gmail API (above) for real header results.
- **No threat-intel APIs wired yet.** VirusTotal / AbuseIPDB /
  URLhaus are listed as *not connected* in the dashboard. The
  detector, IOC extraction and scoring all run locally; no email
  content leaves the browser.
- **No backend yet.** The FastAPI backend, PostgreSQL, React/WXT
  build and LLM assistant from `hodda.md` are Milestones 2–8, not
  this one. This Milestone 1 is a working extension in plain JS
  (no build step), so it can be tested here — see
  `docs/ARCHITECTURE.md` for why, and what changes next.
- **Live Gmail not verified in this sandbox** (no signed-in Chrome
  here). The manual checks are in `docs/ARCHITECTURE.md`.

## Tests

```sh
npm test            # unit + packaging: 14/14 green, Node ≥ 18, no dependencies
npm run test:browser  # real-browser checks: 33/33 green (see below)
```

Unit tests cover the detector (CEO fraud, BEC, PayPal spoof, legit
mail), IOC extraction, auth-header handling, and the manifest.

**Browser verification (2026-11-29, real Chromium via Playwright):**
`tests/browser-verify.js` drives the actual dashboard and a simulated
Gmail page in a real DOM — 33/33 checks green, zero console/page
errors. It verified: dashboard stats/highlights/categories/list,
HIGH + source + search + category filters, forensic detail with a
64-hex SHA-256 evidence hash, infrastructure graph, AI assistant
answers, raw-email analyzer (HIGH 95, real `spf=fail` verdict),
Gmail panel injection (HIGH 100/100, auth unverified), inbox flag,
link-guard modal with safe default, popup render — and the unpacked
extension itself loading in Chromium (background service worker
running, popup + dashboard under `chrome-extension://`, no errors).
Needs `playwright-core` + a Chromium binary
(`MAILGUARD_CHROME` env, defaults to the VM's Playwright Chromium);
run it from a scratch install, it is not part of `npm test`.

**Still not verified:** live Gmail with a signed-in Google account
(no such session exists in this sandbox). The 4 manual checks are in
`docs/ARCHITECTURE.md` — do them once on a real machine.

## Pushes

Remote: `https://github.com/GeltraxGT/Gmail-Dectection.git`
(GeltraxGT, public). Commits are feature-grouped, never one dump.
Local git author is the noreply address, as always.
Push method: plain `git push` cannot work here (the GT token is only
swapped for api.github.com, and the SSH key is Geltrax69's, which is
pull-only on this repo) — use `python3 scripts/push-to-github.py`,
which replays unpushed local commits through the GitHub API.
