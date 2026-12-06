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

## Install MailGuard AI in Chrome

MailGuard AI is currently an unpacked development extension. It does not
need a build step or `npm install`.

1. Download or clone this repository.
2. Open Chrome and go to `chrome://extensions`.
3. Turn on **Developer mode** in the top-right corner.
4. Click **Load unpacked**.
5. Select the repository's `extension/` folder:
   `Gmail-Dectection/extension`
   Select the folder itself—not `README.md`, `manifest.json`, or the
   top-level repository folder.
6. Confirm that **MailGuard AI** appears in the extensions list and copy
   its 32-character **ID** if you plan to enable Gmail API headers.

After changing extension files, return to `chrome://extensions` and click
**Reload** on MailGuard AI. Reloading is required for changes to the
background worker, manifest, popup, and content script to take effect.

## Use MailGuard AI

1. Open `https://mail.google.com/` in the same Chrome profile.
2. Open an email. MailGuard automatically scans the visible message and
   adds a security panel above it.
3. Read the verdict and evidence:
   - **LOW RISK** means no strong threat signals were found in the
     available scan; it is not a guarantee of safety.
   - **REVIEW NEEDED** means unusual signals deserve investigation.
   - **HIGH RISK** means treat the message as phishing until verified
     through a trusted channel.
4. Use the extension icon to open the popup. The popup shows protection
   status, Gmail header connection status, scan counts, recent threats,
   and a local URL checker.
5. Use **Scan current email** in the popup to manually rescan the message
   currently open in Gmail. Automatic scanning remains enabled separately.
6. Use **Open dashboard** to inspect scans, sample records, categories,
   IOCs, authentication headers, timelines, evidence hashes, and case
   status.
7. In Gmail, risky links are intercepted by a warning dialog. **Go back**
   is the safe default; do not open suspicious links unless you have
   independently verified them.

The dashboard includes fictional records so its UI can be previewed before
real mail is scanned. These records are visibly marked **SAMPLE** and are
separate from real Gmail scans. Disable them in **Settings** if you want a
real-scans-only view.

## Extension settings

Open the popup → **Open settings**, or open the extension details page and
choose **Extension options**. Settings provide:

- Automatic scanning on/off.
- High-risk notification preference.
- Sample-data visibility.
- Saved scan-history clearing.
- Gmail API connection and disconnection.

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
Gmail. Disconnect in Settings to revoke the cached authorization. If
Google displays an "app hasn't been verified" warning while the project
is in Testing mode, add your account under **Google Cloud → Audience →
Test users**, then use **Advanced → Go to MailGuard AI** only when you
recognize the project. Keep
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

## Troubleshooting

- **MailGuard does not appear in Gmail:** confirm the extension is enabled,
  reload it at `chrome://extensions`, refresh Gmail, and open a message.
- **Popup says Gmail is not connected:** complete the OAuth setup above,
  reload the extension, then use Settings → Connect Gmail.
- **Headers show UNVERIFIED:** the Gmail API is not connected, the message
  has no usable Gmail message ID, or Google did not return that header.
  The detector will not invent an authentication result.
- **Google shows an unverified-app warning:** this is expected for an app
  in Testing mode. Add yourself as a test user. Public distribution
  requires Google's OAuth verification.
- **Old extension errors remain visible:** Chrome can retain old service
  worker errors in the extension page. Reload the extension and reproduce
  the action before treating the old entry as current.

## Tests

```sh
npm test             # unit + packaging: 15/15 green, Node ≥ 18, no dependencies
npm run test:browser # optional real-browser checks; requires Playwright Chromium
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
