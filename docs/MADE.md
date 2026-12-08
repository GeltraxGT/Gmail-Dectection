# MailGuard AI — Implementation Guide

**Project:** MailGuard AI Chrome Extension  
**Repository:** Gmail-Dectection  
**Version:** 1.0.0  
**Document purpose:** Explain what the project uses, how it was built, how scanning works, how detection works, how to operate it, current limitations, and the next features that can be added.

---

## 1. What MailGuard AI is

MailGuard AI is a Manifest V3 Chrome extension for Gmail. It analyzes an email when the user opens it, displays a security assessment inside Gmail, saves the scan locally, and provides a popup plus an investigation dashboard.

The current implementation is browser-first and privacy-conscious:

- Email-body detection runs locally inside Chrome.
- IOC extraction runs locally inside Chrome.
- Scan history is stored in `chrome.storage.local`.
- The optional Gmail API reads metadata headers for the currently opened message.
- No backend, LLM, VirusTotal, AbuseIPDB, or URLhaus service is connected yet.
- Sample records are fictional and visibly labelled `SAMPLE`.

A detection is a heuristic signal, not proof. A HIGH result means the user should treat the email as phishing until it is verified through a trusted channel.

## 2. Technologies used

### Chrome extension platform

- Chrome Manifest V3.
- Background service worker: `extension/src/background.js`.
- Gmail content scripts: `extension/src/content.js` and `extension/src/content.css`.
- Extension popup: `extension/popup/`.
- Options/settings page: `extension/options/`.
- Investigation dashboard: `extension/dashboard/`.
- Chrome Storage API for local scan history and preferences.
- Chrome Runtime Messaging API for communication between popup, content script, and service worker.
- Chrome Identity API for optional Google OAuth.
- Chrome Notifications API for HIGH-risk notifications.

### Language and implementation style

- Plain JavaScript, HTML, and CSS.
- No build step.
- No runtime framework dependency.
- Node.js tests use the built-in `node:test` module.
- The detector and IOC extractor are written as browser-compatible modules that also export APIs for Node tests.

### Gmail API

The optional Gmail API integration uses:

- OAuth 2.0 through `chrome.identity`.
- Scope: `https://www.googleapis.com/auth/gmail.metadata`.
- Gmail API endpoint for one message in metadata format.
- Requested headers: `Authentication-Results`, `Received-SPF`, `Return-Path`, `Reply-To`, `From`, `Received`, `Message-ID`, and `Date`.

This scope is intentionally limited. The extension does not request message bodies or attachments from the Gmail API.

## 3. Extension permissions

The manifest uses these permissions:

- `storage`: save scans, settings, case status, and local counters.
- `activeTab`: communicate with the currently active Gmail tab for the manual scan action.
- `notifications`: notify the user about HIGH-risk messages.
- `identity`: authorize the optional Gmail API connection.

Host permissions are limited to:

- `https://mail.google.com/*`
- `https://gmail.googleapis.com/*`

The content script only runs on Gmail pages.

## 4. Main components

### A. Gmail content script

`extension/src/content.js` is responsible for the Gmail experience.

It:

1. Watches Gmail with a `MutationObserver` because Gmail is a single-page application.
2. Detects opened message bodies using resilient selectors.
3. Extracts the visible sender, display name, subject, body text, links, and attachment names.
4. Requests metadata headers from the background worker when Gmail API OAuth is connected.
5. Runs the detector and IOC extractor locally.
6. Injects the security panel above the message.
7. Adds an alert banner for suspicious or HIGH-risk mail.
8. Adds a link guard before risky links are opened.
9. Saves the resulting scan through the background worker.
10. Supports the popup's **Scan current email** manual rescan action.

Gmail's DOM can change over time, so selectors are treated as fallbacks rather than permanent API contracts.

### B. Background service worker

`extension/src/background.js` is the extension coordinator.

It:

- Receives completed scan messages.
- Saves a maximum of 50 scans in `chrome.storage.local`.
- Updates the extension badge.
- Creates a HIGH-risk notification.
- Resolves the notification icon with `chrome.runtime.getURL()`.
- Handles Gmail OAuth token acquisition.
- Fetches metadata headers from Gmail API.
- Retries once after an expired token.
- Revokes the cached token on disconnect.
- Opens the dashboard.

Service workers can stop and restart. Persistent state is therefore stored in Chrome Storage rather than in memory.

### C. Popup

The popup is the quick control surface. It shows:

- Protection on/off state.
- Gmail header connection state.
- Emails scanned, flagged messages, and HIGH-risk count.
- **Scan current email** button.
- Local quick URL checker.
- Recent threats.
- Link to Settings.
- Link to the investigation dashboard.

The popup's URL checker never opens the URL. It analyzes the string locally.

### D. Options page

The settings page controls:

- Automatic scanning.
- HIGH-risk notifications.
- Sample-data visibility.
- Scan-history clearing.
- Gmail API connect/disconnect.

The page clearly distinguishes connected, disconnected, checking, and OAuth configuration-error states. Google's testing-mode warning is explained as a Google consent-screen state, not as a MailGuard scan failure.

### E. Investigation dashboard

The dashboard reads real scans from Chrome Storage and optional fictional sample data.

It provides:

- Real scan and sample scan counts.
- HIGH-risk highlights.
- Detection categories.
- Search and risk/source/time filters.
- Forensic detail for a selected message.
- IOC table.
- Authentication and routing headers when available.
- Timeline and case status.
- Evidence SHA-256 hash.
- Relationship view based only on extracted data.
- Raw-email analyzer for pasted Gmail “Show original” text.
- Rule-based investigation assistant based only on the selected scan.
- Print/save-as-PDF browser report.

## 5. Complete scan flow

```text
User opens Gmail message
        ↓
MutationObserver notices Gmail message body
        ↓
Content script extracts visible sender, subject, body, links, attachments
        ↓
Optional background request retrieves Gmail metadata headers
        ↓
Local detector calculates score, level, confidence, categories, reasons
        ↓
Local IOC extractor finds URLs, domains, IPs, emails, hashes, attachments
        ↓
Gmail panel, warning banner, and link guard are rendered
        ↓
Scan is sent to background worker
        ↓
Scan is saved in chrome.storage.local
        ↓
Popup counters and dashboard update
```

The popup manual action follows the same flow, but first clears the current message's completed marker so the open message can be analyzed again.

## 6. How the detector works

The detector is implemented in `extension/src/detector.js`. It returns:

- `score`: 0–100.
- `level`: `SAFE`, `SUSPICIOUS`, or `HIGH`.
- `confidence`: heuristic confidence estimate.
- `categories`: threat categories derived from actual reasons.
- `reasons`: human-readable evidence.
- `riskyLinks`: links that crossed the risky threshold.
- `senderDomain`: parsed sender domain.

Risk bands:

- `0–29`: SAFE / low-risk available evidence.
- `30–59`: SUSPICIOUS / review needed.
- `60–100`: HIGH / treat as phishing until verified.

### Detection signals

#### Sender impersonation

The detector maintains a small brand/domain map for brands such as Google, PayPal, Microsoft, Apple, Amazon, GitHub, and banking brands. It compares the claimed brand with the sender domain and detects:

- Lookalike spellings such as `paypa1`.
- Unofficial domains claiming to represent a brand.
- Free-mail addresses posing as support or security teams.
- Brand text in the sender display name that conflicts with the address.

#### Reply-To mismatch

A different Reply-To domain can indicate that the visible sender and the destination for replies are controlled by different parties. This is especially important in BEC and invoice fraud.

#### Authentication failures

When a real `Authentication-Results` header is available, the detector adds evidence for:

- SPF failure.
- DKIM failure.
- DMARC failure.

If no header was actually read, the result is `unverified`. The detector never invents a passing authentication result.

#### Pressure language

The detector recognizes patterns such as:

- Urgent.
- Immediately.
- Within 24 hours.
- Account suspended or closed.
- Verify your account.
- Action required.
- Password expired.
- Security alert.

Pressure language alone is weak evidence. Official brand notifications are capped below the suspicious threshold when no stronger signal exists.

#### Credential harvesting

The detector looks for requests to:

- Enter a password.
- Confirm a password.
- Provide an OTP or PIN.
- Share a verification code.

#### Link analysis

Each link is checked for:

- Display-text versus destination mismatch.
- Known URL shorteners.
- Raw IP destinations.
- Punycode domains.
- Brand lookalike destinations.
- Login links served over plain HTTP.

Risky links are also protected by an in-page warning dialog before navigation.

#### Attachments

Filename metadata is checked for extensions commonly used to execute code or hide a fake login page, including `.exe`, `.scr`, `.bat`, `.cmd`, `.js`, `.vbs`, `.html`, `.iso`, `.zip`, and `.rar`.

The extension does not execute or upload attachments.

#### Business Email Compromise

BEC logic combines executive or finance display names with money movement language such as:

- Wire transfer.
- Pay this invoice.
- Gift cards.
- Bank transfer/details.
- Confidential instructions.
- Do not discuss.

A free mailbox or Reply-To mismatch strengthens the result.

## 7. IOC extraction

`extension/src/ioc.js` extracts and de-duplicates:

- IPv4 addresses, excluding private/reserved ranges.
- IPv6 addresses.
- Domains.
- URLs.
- Email addresses.
- MD5 hashes.
- SHA-1 hashes.
- SHA-256 hashes.
- Attachment names.

IOC extraction is not reputation checking. VirusTotal, AbuseIPDB, URLhaus, OTX, WHOIS, DNS, geolocation, and Safe Browsing enrichment are future integrations and are honestly shown as not connected.

## 8. Gmail OAuth and header retrieval

To enable real authentication and routing headers:

1. Load the `extension/` folder in Chrome.
2. Copy the extension ID from `chrome://extensions`.
3. Enable Gmail API in Google Cloud.
4. Configure the OAuth consent screen.
5. Add the Google account as a test user while the app is in Testing mode.
6. Create an OAuth client of type **Chrome Extension**.
7. Enter the exact extension ID as its Item ID.
8. Put only the client ID in `extension/manifest.json`.
9. Reload the extension.
10. Open Settings and click **Connect Gmail**.

The client ID is configuration, not an access token. Never place OAuth access tokens, passwords, or private credentials in the repository.

When connected, the background worker requests metadata for the currently open Gmail message. The panel can then show the source as Gmail API-backed and use actual Authentication-Results, Return-Path, Reply-To, Received, Message-ID, and Date values when returned.

## 9. Local data and privacy

The current extension stores scan history locally in `chrome.storage.local`.

Stored data can include:

- Sender and display name.
- Subject.
- Detector score and reasons.
- Extracted IOCs.
- Risky links.
- Selected header metadata.
- Case status.
- Scan timestamp.

The current local detector does not send email bodies to a backend. Gmail API access is opt-in and restricted to metadata headers and labels. The user can disconnect Gmail and clear scan history from Settings.

## 10. Testing and verification

Run unit and packaging tests with:

```sh
npm test
```

The test suite covers:

- CEO fraud and BEC.
- PayPal spoofing.
- Invoice fraud.
- Risky attachments.
- Legitimate mail.
- Official-brand false-positive handling.
- URL analysis.
- Authentication header parsing.
- IOC extraction.
- Manifest references and permissions.
- Sample-data labelling.
- Secret scanning.

Optional browser verification is run with:

```sh
npm run test:browser
```

It requires `playwright-core` and a Chromium binary. Live Gmail verification still requires a signed-in Chrome profile and a configured OAuth client.

## 11. Current limitations

- Detection is heuristic and not a malware sandbox.
- Gmail DOM selectors can change.
- Full raw MIME is not retrieved by the current narrow metadata scope.
- Threat-intelligence providers are not connected.
- No backend, database, queue, or cloud evidence store exists yet.
- No actual attachment execution or deep file analysis occurs.
- The rule-based assistant is not an LLM.
- Sample data is fictional and must not be treated as evidence.
- Public Chrome Web Store distribution requires packaging, privacy disclosures, and potentially Google OAuth verification.

## 12. What can be added next

### Near-term extension improvements

- Add a scan progress state while headers are being requested.
- Add a “Why this is low risk” explanation with visible evidence.
- Add a safe allowlist managed by the user.
- Add duplicate-message detection using Gmail message IDs.
- Add sender verification history.
- Add a header viewer with expandable raw values.
- Add export of a selected case as JSON.
- Add accessible live announcements for scan completion.
- Add more Gmail layout fallbacks and automated compatibility fixtures.

### Threat intelligence

A secure backend can proxy:

- VirusTotal.
- URLhaus.
- AbuseIPDB.
- AlienVault OTX.
- Google Safe Browsing.
- RDAP/WHOIS.
- DNS and ASN intelligence.
- IP geolocation.

API keys should remain on the backend, never in the extension.

### Backend and forensic platform

Future milestones can add:

- FastAPI service.
- PostgreSQL for users, scans, cases, findings, and audit logs.
- Redis/Celery for asynchronous analysis.
- Encrypted object storage for original evidence.
- Immutable evidence versions and chain-of-custody events.
- Multi-message campaign correlation.
- Analyst notes and case assignment.
- PDF generation on the backend.

### AI and machine learning

A future AI layer can summarize evidence, but it must receive structured extracted data and treat email content as untrusted input. It must not invent an IP, verdict, threat-intelligence result, or relationship not supported by evidence.

Possible additions:

- A calibrated phishing classifier.
- Organization-specific BEC learning.
- LLM investigation assistant grounded in scan evidence.
- Campaign clustering.
- Explainable model features.
- Analyst feedback loops.

### Distribution and enterprise readiness

- Migrate to TypeScript and WXT/React when the backend and component system justify it.
- Add a stable extension key for development IDs.
- Complete Chrome Web Store packaging.
- Complete OAuth verification for public distribution.
- Add privacy policy and retention controls.
- Add automated security and dependency scanning.
- Add enterprise policy configuration.

## 13. Summary

MailGuard AI currently provides a functional Gmail Chrome extension that automatically scans opened messages locally, extracts useful evidence, identifies common phishing/BEC signals, warns before risky links open, stores investigations locally, and presents the results in a popup and dashboard.

Its most important design principle is evidence honesty:

- Real scans are separated from sample data.
- Unread headers remain unverified.
- Missing threat-intelligence providers are shown as not connected.
- Heuristic scores are not presented as proof.
- Future AI and backend functionality is described as future work until it is actually implemented.
