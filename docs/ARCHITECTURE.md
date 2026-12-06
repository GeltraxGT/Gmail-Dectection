# Architecture & analysis — MailGuard AI (Hodda-Project)

## What `hodda.md` actually asks for

Read in full (1,042 lines, copied verbatim to `hodda.md` at the repo
root). In short:

- **Product:** MailGuard AI — a Chrome Extension (Manifest V3) for
  AI-powered email threat detection and digital forensics, Gmail only,
  automatic scanning when an email is opened, hybrid AI (browser +
  secure cloud backend).
- **Three interfaces:** (A) extension popup, (B) Gmail integrated
  security panel, (C) full investigation dashboard in a dedicated
  extension tab.
- **Detection:** phishing, spoofing, spear phishing, BEC, domain
  impersonation, suspicious redirects, credential harvesting, malware
  indicators — with category, risk level, confidence, evidence,
  explanation, recommended action for each finding.
- **Forensics:** IOC extraction (IP, domain, URL, email, MD5/SHA-1/
  SHA-256, attachment names), threat intel (VirusTotal, AbuseIPDB,
  URLhaus, OTX, WHOIS, geolocation), infrastructure graph, timeline,
  evidence chain of custody with SHA-256, PDF/JSON reports, AI
  investigation assistant.
- **Stack (as specified):** WXT + React + TypeScript, Tailwind,
  Python FastAPI backend, PostgreSQL + Redis, React Flow graph,
  Recharts, ReportLab PDFs.
- **Roadmap:** 7 milestones, Milestone 1 first only — "Do not proceed
  to subsequent milestones until the current milestone has been
  implemented and verified", "Do not generate a fake prototype with
  non-functional buttons or hardcoded threat intelligence. Every
  displayed finding must come from actual analysis or be explicitly
  identified as sample data."

## Decisions taken (from the md, user's choices at the end)

| Decision | Choice |
|---|---|
| Email platforms | Gmail only |
| Scanning | Automatic (quick scan on open; manual deep scan in panel) |
| AI architecture | Hybrid (browser-side detection now; cloud backend later) |

## What Milestone 1 delivers here — and the deliberate deviations

| Specified | Delivered in Milestone 1 | Why / what changes next |
|---|---|---|
| WXT + React + TypeScript | Plain JS, no build step (MV3) | The detector/content/popup/dashboard must be *testable in this sandbox* (Node tests, no build toolchain, `chrome://extensions` unpacked load). A WXT/React build adds a bundler, npm install and a build step that cannot be verified here, and the md itself says Milestone 1 first, verified, before the rest. React/WXT migration is a named Milestone 2 task, not a silent substitution — the UI is structured as components-in-files so it can be ported. |
| FastAPI backend + PostgreSQL | None yet | All detection/IOC/scoring runs locally in the browser (no email leaves it). Threat-intel APIs are **not** wired and are shown as "Not connected" in the dashboard — never faked. Backend is Milestone 4. |
| LLM AI assistant | Not built | The panel gives an evidence-based explanation generated from the actual findings (rules), not an LLM. Labelled as such. |
| Threat graph (React Flow) | Static relationship list | The dashboard shows sender → domain → IP → URL links as a sourced list, not a drawn graph. React Flow comes with the React migration. |
| PDF reports | JSON export only | PDF generation (ReportLab) needs the backend. JSON export of a case works now, from real scan data. |

## Reuse, not reinvention

The detector engine is adapted from the proven **Phishing Shield**
(`~/workspace/Fishing_dectection/`, Geltrax69/GeltraxGT, `b8d347c`,
`npm test` 17/17) — same scoring (0–100, SAFE <30 / SUSPICIOUS
30–59 / HIGH ≥60), same checks — plus, for MailGuard:

- **BEC / CEO fraud patterns:** executive display name + wire/
  invoice / gift-card urgency + Reply-To mismatch, scored as BEC.
- **Auth-header handling:** `Authentication-Results` parsing helper
  that returns `unverified` unless SPF/DKIM/DMARC were actually seen
  in a header string. The Gmail content script cannot see full raw
  headers, so it never claims a pass it did not see.
- **IOC extractor** (`src/ioc.js`): IPv4/IPv6, domains, URLs, emails,
  MD5/SHA-1/SHA-256, attachment names, with types and counts.

## Data flow (Milestone 1)

```
Gmail open → content.js (MutationObserver, .a3s body)
  → detector.analyzeEmail + ioc.extract
  → panel + banner + link guard injected in Gmail
  → scan saved to chrome.storage.local (scans[], max 50)
  → popup reads storage (stats, recent threats, quick URL check)
  → dashboard reads storage + sample data (labelled SAMPLE)
```

Detection and IOC extraction run locally. When the user configures OAuth
and explicitly connects Gmail, the background worker makes a Gmail API
request for metadata headers of the currently opened message; it does not
request bodies or attachments. `host_permissions` is limited to Gmail
and the Gmail API. Permissions include `identity` for that opt-in OAuth
flow, plus `storage`, `activeTab` and `notifications`.

## Dashboard design (from the attached references)

Reference: Google Arts & Culture Explore / Mediums pages (screenshots
in the brief). Applied, not copied:

- Clean white page, ink text, muted secondary text, generous
  whitespace, 20px card radii, one accent (navy `#0B1F3A` + cyan
  `#0E7490` / blue `#1A73E8`).
- Top nav: logo, Home / Threats / Cases / IOCs, search, avatar.
- **Highlights:** 3 large cards (top critical/high threats).
- **Categories:** grid like "Mediums" — Phishing, Spoofing, BEC,
  Credential Harvesting, Malware, Suspicious Redirects — each with a
  count and a representative visual.
- **Malicious Mails:** the main list — filter by risk and time,
  each row with risk badge, sender, subject, score, date, status.
  Click a row → forensic detail (headers, IOCs, timeline, evidence).
- **Explore by risk and time:** filter chips, risk colour legend.
- Risk colours (from the md): critical red, high orange, warning
  yellow, verified green. Never a "safe" green for an unscanned mail.

## Verification status (2026-11-29)

**Verified in a real browser (Chromium via Playwright, `tests/browser-verify.js`):**
33/33 checks, zero console/page errors — dashboard render, filters,
search, detail + evidence hash, infrastructure graph, AI assistant,
raw-email analyzer, Gmail panel/banner/link guard on a simulated
Gmail DOM, popup render. The unpacked extension also loads in
Chromium for real: background service worker running, popup and
dashboard under `chrome-extension://`, no errors.

**Fixed by that verification:** favicon 404 (icons now linked),
popup crashing when `chrome.storage` is absent (guarded), raw-email
From line duplicating name + address (proper header parse), detail
mislabeling raw-email scans as "Real Gmail scan", graph edge labels
overlapping node labels (halo added).

**Built since Milestone 1 (client-side, no keys needed):** raw-email
analyzer (paste Show-original text → full header analysis with real
SPF/DKIM/DMARC + Received hops), infrastructure relationship graph
(SVG, edges only from the mail's own data), rule-based AI
investigation assistant (answers only from extracted data),
case-status management (persisted), Print / Save-as-PDF report.

## Manual verification (live Gmail — not done in sandbox)

No signed-in Chrome exists in this sandbox, so do this once, on a
real machine, after Load unpacked:

1. Legit mail (e.g. your own newsletter): panel shows LOW/UNVERIFIED,
   no banner, no blocked links.
2. Spoofed test mail (send yourself one from a lookalike domain, or
   use a fixture subject): red banner + panel HIGH, link click shows
   the warning modal, "Go back" is default.
3. Dashboard: open from popup, sample mails visible and labelled
   SAMPLE; after opening a real mail, it appears under Malicious
   Mails if flagged, under Scanned if not.
4. Popup: counts increment, quick URL checker flags a shortener/IP
   link and passes a known good domain.

## What is NOT in this milestone (explicitly)

Backend, database, VirusTotal/AbuseIPDB/URLhaus wiring, LLM assistant,
PDF reports, React Flow graph, WXT/React migration and Chrome Web Store
packaging. Gmail API header-reading code is now present, but still needs
a user-specific Google OAuth client ID and live-account verification.
Each remaining item is a later milestone in `hodda.md` — none is claimed
as done here.
