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

## Gmail API (optional): real SPF / DKIM / DMARC headers

Gmail's rendered page hides original headers. The extension already has
an OAuth flow and Gmail API header request, but you must configure your
own Google Cloud OAuth client before **Connect Gmail** can work:

1. Load `extension/` unpacked in Chrome (`chrome://extensions`) and copy
   the extension **ID** shown on its card.
2. In Google Cloud Console, create/select a project and enable the
   **Gmail API**.
3. Configure the OAuth consent screen. For personal testing, choose the
   appropriate user type and add the Google account you will use as a
   test user if the app is in Testing mode.
4. Create an **OAuth client ID** with application type **Chrome Extension**
   and enter the extension ID from step 1 as its item ID.
5. Copy the resulting client ID (it ends in
   `.apps.googleusercontent.com`) into `extension/manifest.json` at
   `oauth2.client_id`, replacing `REPLACE_WITH_YOUR_CLIENT_ID...`.
6. Save the manifest, reload the extension in `chrome://extensions`, then
   open the extension's **Settings → Connect Gmail** and approve access.
7. Open an email in Gmail. MailGuard requests metadata for that message
   and displays the actual Authentication-Results, Return-Path, Reply-To
   and Received headers when Gmail returns them. Otherwise the result
   remains UNVERIFIED.

The requested OAuth scope is only `gmail.metadata` (message headers and
labels; no message bodies or attachments). The Gmail API request is made
by the extension's background worker for the message currently open in
Gmail. Disconnect in Settings to revoke the cached authorization. Keep
the extension ID registered in Google Cloud in sync with the ID Chrome
shows; use a stable extension ID for ongoing development. Google may
require OAuth verification before distributing an app broadly.

The OAuth client ID is public extension configuration, not a password,
but it is specific to your extension ID. Do not paste OAuth access
tokens or other credentials into source files. Until you complete the
steps above, clicking Connect Gmail will report that OAuth is not
configured, and header checks stay UNVERIFIED.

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
