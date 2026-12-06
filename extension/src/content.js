/**
 * MailGuard AI — Gmail content script.
 *
 * 1. Opened email: extracts sender/subject/body/links/attachments,
 *    runs the local detector + IOC extractor, injects the MailGuard
 *    security panel above the message (risk, confidence, sender
 *    verification, URL/attachment counts, AI explanation from the
 *    actual findings), a red banner for HIGH / amber for SUSPICIOUS,
 *    and saves the scan to storage via the background worker so the
 *    dashboard can list the malicious mail.
 * 2. Inbox list: conservative flags only (pressure language from a
 *    support-like sender) — the full check runs when opened.
 * 3. Link guard: clicks on risky links inside a flagged message show
 *    a warning modal first. "Go back" is the safe default.
 *
 * No email content leaves the browser. Gmail's DOM classes change
 * over time, so every selector has a fallback and failures are silent.
 * SPF/DKIM/DMARC are shown as UNVERIFIED unless an
 * Authentication-Results header was actually seen — Gmail's rendered
 * page does not expose raw headers. If the user connected Gmail in
 * Settings, real headers come from the Gmail API (gmail.metadata scope).
 */
(function () {
  'use strict';

  var Detector = window.PhishingDetector;
  var IOC = window.MailGuardIOC;
  if (!Detector) return;

  var URGENCY = /urgent|immediately|within 24 hours|suspended|will be closed|verify your account|action required|password expired|security alert/i;
  var SUPPORT_SENDER = /support|security|service|helpdesk|account|verify|bank/i;

  function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }

  function reportScan(scan) {
    try {
      if (chrome && chrome.runtime) chrome.runtime.sendMessage({ type: 'MAILGUARD_SCAN', scan: scan });
    } catch (e) { /* storage is best-effort */ }
  }

  function showLinkWarning(href, reasons) {
    var old = document.querySelector('.mailguard-modal-backdrop');
    if (old) old.remove();
    var backdrop = document.createElement('div');
    backdrop.className = 'mailguard-modal-backdrop';
    backdrop.innerHTML =
      '<div class="mailguard-modal" role="dialog" aria-modal="true">' +
      '<h2>⛔ Do not open this link</h2>' +
      '<p>This link was flagged as risky in a suspicious email:</p>' +
      '<p class="mailguard-url">' + escapeHtml(href) + '</p>' +
      '<p>' + escapeHtml(reasons.join(' ')) + '</p>' +
      '<p>Go to the official site or app directly instead — never through a link in a suspicious email.</p>' +
      '<div class="mailguard-actions">' +
      '<button class="mailguard-safe" type="button">Go back (safe)</button>' +
      '<button class="mailguard-risky" type="button">Open anyway (not recommended)</button>' +
      '</div></div>';
    backdrop.querySelector('.mailguard-safe').addEventListener('click', function () { backdrop.remove(); });
    backdrop.querySelector('.mailguard-risky').addEventListener('click', function () {
      backdrop.remove();
      window.open(href, '_blank', 'noopener');
    });
    backdrop.addEventListener('click', function (e) { if (e.target === backdrop) backdrop.remove(); });
    document.body.appendChild(backdrop);
  }

  function guardLinks(bodyEl, result) {
    var riskyHosts = result.riskyLinks.map(function (l) { return l.host; });
    bodyEl.querySelectorAll('a[href]').forEach(function (a) {
      if (a.dataset.mailguardGuarded) return;
      a.dataset.mailguardGuarded = '1';
      var host = '';
      try { host = new URL(a.href).hostname.replace(/^www\./, ''); } catch (e) { return; }
      if (riskyHosts.indexOf(host) === -1) return;
      a.addEventListener('click', function (e) {
        e.preventDefault();
        e.stopPropagation();
        var link = result.riskyLinks.find(function (l) { return l.host === host; });
        showLinkWarning(a.href, link ? link.reasons : ['This link was flagged as risky.']);
      }, true);
    });
  }

  function injectPanel(bodyEl, result, ioc, auth, scan) {
    if (bodyEl.parentElement.querySelector('.mailguard-panel')) return;
    var high = result.level === 'HIGH';
    var susp = result.level === 'SUSPICIOUS';
    var cls = high ? 'mailguard-panel high' : susp ? 'mailguard-panel suspicious' : 'mailguard-panel safe';
    var title = high ? 'HIGH RISK — treat this email as phishing until proven otherwise'
      : susp ? 'REVIEW NEEDED — unusual indicators deserve a closer look'
      : 'LOW RISK — no strong threat signals found in this scan';
    var panel = document.createElement('div');
    panel.className = cls;
    var rows = '<div class="mailguard-grid">' +
      '<div><span>Risk score</span><strong>' + result.score + '/100 · ' + result.level + '</strong></div>' +
      '<div><span>Confidence</span><strong>' + result.confidence + '% (heuristic)</strong></div>' +
      '<div><span>Sender domain</span><strong>' + escapeHtml(result.senderDomain || 'unknown') + '</strong></div>' +
      '<div><span>SPF / DKIM / DMARC</span><strong>' + auth.spf + ' / ' + auth.dkim + ' / ' + auth.dmarc + ' *</strong></div>' +
      '<div><span>Suspicious URLs</span><strong>' + result.riskyLinks.length + '</strong></div>' +
      '<div><span>IOCs found</span><strong>' + ioc.indicators.length + '</strong></div>' +
      '</div>';
    var reasons = result.reasons.length
      ? '<ul>' + result.reasons.map(function (r) { return '<li>' + escapeHtml(r) + '</li>'; }).join('') + '</ul>'
      : '<p>No findings. That does not prove the email is safe.</p>';
    panel.innerHTML =
      '<div class="mailguard-head"><div class="mailguard-brand"><span class="mailguard-shield" aria-hidden="true">✦</span><strong>MailGuard AI</strong><span class="mailguard-source">Gmail message scan</span></div><span class="mailguard-verdict">' + escapeHtml(title) + '</span></div>' +
      rows +
      '<details class="mailguard-why"><summary>Why this email was flagged</summary>' + reasons + '</details>' +
      '<div class="mailguard-actions">' +
      '<button type="button" class="mailguard-investigate">Investigate in dashboard</button>' +
      '<button type="button" class="mailguard-dismiss">Dismiss panel</button></div>' +
      '<p class="mailguard-fine">* ' + (scan.authSource === 'gmail-api'
        ? 'Read from the Authentication-Results header via the Gmail API.'
        : 'UNVERIFIED: header not read. Connect Gmail in MailGuard settings to check SPF/DKIM/DMARC.') + '</p>';
    panel.querySelector('.mailguard-investigate').addEventListener('click', function () {
      try { chrome.runtime.sendMessage({ type: 'MAILGUARD_OPEN_DASHBOARD' }); } catch (e) { /* ignore */ }
    });
    panel.querySelector('.mailguard-dismiss').addEventListener('click', function () { panel.remove(); });
    bodyEl.parentElement.insertBefore(panel, bodyEl);
  }

  function scanOpenedMessage() {
    document.querySelectorAll('div.a3s').forEach(function (bodyEl) {
      if (bodyEl.dataset.mailguardDone) return;
      bodyEl.dataset.mailguardDone = '1';
      var box = bodyEl.closest('.adn') || bodyEl.closest('[role="listitem"]') || document;
      var idEl = box.querySelector('[data-legacy-message-id]') || bodyEl.closest('[data-legacy-message-id]');
      requestHeaders(idEl && idEl.getAttribute('data-legacy-message-id'), function (hdr) { analyzeMessage(bodyEl, hdr); });
    });
  }

  // Ask the background worker for real headers via the Gmail API.
  // Falls back to {} (auth UNVERIFIED) when not connected or offline.
  function requestHeaders(messageId, done) {
    var finished = false;
    function finish(h) { if (!finished) { finished = true; done(h || {}); } }
    setTimeout(function () { finish({}); }, 4000); // ponytail: fixed timeout, never block the panel
    try {
      chrome.runtime.sendMessage({ type: 'MAILGUARD_HEADERS', messageId: messageId }, function (res) {
        void chrome.runtime.lastError;
        if (!res || !res.ok) return finish({});
        var map = {};
        res.headers.forEach(function (h) {
          var k = h.name.toLowerCase();
          (map[k] = map[k] || []).push(h.value);
        });
        finish(map);
      });
    } catch (e) { finish({}); }
  }

  function analyzeMessage(bodyEl, hdr) {
      var fromApi = !!hdr['authentication-results'];
      // Gmail adds its own Authentication-Results first; that is the one it trusts.
      var auth = Detector.parseAuthResults(fromApi ? hdr['authentication-results'][0] : '');
      var replyTo = hdr['reply-to'] ? hdr['reply-to'][0] : '';
      var container = bodyEl.closest('.adn') || bodyEl.closest('[role="listitem"]') || document;
      var senderEl = container.querySelector('[email]') || document.querySelector('.gD');
      var from = '';
      var displayName = '';
      if (senderEl) {
        from = senderEl.getAttribute('email') || senderEl.textContent.trim();
        displayName = senderEl.textContent.trim();
        if (from && displayName && from.indexOf('@') === -1) { displayName = from; from = ''; }
      }
      var subjectEl = document.querySelector('.hP');
      var subject = subjectEl ? subjectEl.textContent : '';
      var replyEl = container.querySelector('[email]') ? null : null;
      var links = Array.prototype.map.call(bodyEl.querySelectorAll('a[href]'), function (a) {
        return { text: a.textContent.trim(), href: a.href };
      });
      var attachments = Array.prototype.map.call(
        bodyEl.parentElement.querySelectorAll('[download], a[href*="attachments"]'), function (a) {
          return a.getAttribute('download') || a.textContent.trim();
        }).filter(Boolean);
      var bodyText = bodyEl.textContent || '';
      var result = Detector.analyzeEmail({ from: from, displayName: displayName, subject: subject, bodyText: bodyText, links: links, attachments: attachments, replyTo: replyTo, auth: auth });
      var ioc = IOC ? IOC.extract(subject + '\n' + bodyText, attachments) : { indicators: [], counts: {} };
      var scan = {
        id: 'scan-' + Date.now() + '-' + Math.floor(Math.random() * 1e6),
        at: new Date().toISOString(),
        from: from, displayName: displayName, subject: subject,
        score: result.score, level: result.level, confidence: result.confidence,
        categories: result.categories, reasons: result.reasons,
        riskyLinks: result.riskyLinks, iocs: ioc.indicators, iocCounts: ioc.counts,
        auth: auth, authSource: fromApi ? 'gmail-api' : 'none', source: 'gmail-scan',
        headers: fromApi ? {
          authenticationResults: hdr['authentication-results'][0],
          returnPath: (hdr['return-path'] || [''])[0], replyTo: replyTo,
          messageId: (hdr['message-id'] || [''])[0], date: (hdr['date'] || [''])[0],
          received: hdr['received'] || [],
        } : null,
      };
      reportScan(scan);
      if (result.level === 'SAFE') {
        injectPanel(bodyEl, result, ioc, auth, scan);
        return;
      }
      injectPanel(bodyEl, result, ioc, auth, scan);
      guardLinks(bodyEl, result);
  }

  function scanInboxList() {
    document.querySelectorAll('tr.zA').forEach(function (row) {
      if (row.dataset.mailguardDone) return;
      row.dataset.mailguardDone = '1';
      var text = row.textContent || '';
      var senderEl = row.querySelector('.zF, .yP') || row.querySelector('td:first-child');
      var sender = senderEl ? senderEl.textContent : '';
      var urgencyHits = (text.match(/urgent|immediately|within 24 hours|suspended|will be closed|verify your account|action required|password expired/gi) || []).length;
      if (urgencyHits >= 2 && SUPPORT_SENDER.test(sender)) {
        var subjectEl = row.querySelector('.bog');
        var anchor = subjectEl || row.querySelector('td');
        if (!anchor) return;
        var flag = document.createElement('span');
        flag.className = 'mailguard-list-flag';
        flag.textContent = '🚩 Suspicious — open with caution';
        flag.title = 'MailGuard AI: pressure language from a support-like sender. Full check runs when you open it.';
        anchor.appendChild(flag);
      }
    });
  }

  var timer = null;
  function scan() {
    if (timer) return;
    timer = setTimeout(function () {
      timer = null;
      try {
        if (chrome && chrome.storage) {
          chrome.storage.local.get({ enabled: true }, function (d) {
            if (d.enabled === false) return;
            scanOpenedMessage();
            scanInboxList();
          });
        } else {
          scanOpenedMessage();
          scanInboxList();
        }
      } catch (e) { /* never break Gmail */ }
    }, 400);
  }

  try {
    chrome.runtime.onMessage.addListener(function (msg, _sender, sendResponse) {
      if (!msg || msg.type !== 'MAILGUARD_SCAN_CURRENT') return false;
      document.querySelectorAll('div.a3s').forEach(function (bodyEl) {
        delete bodyEl.dataset.mailguardDone;
        var panel = bodyEl.parentElement && bodyEl.parentElement.querySelector('.mailguard-panel');
        if (panel) panel.remove();
      });
      scanOpenedMessage();
      sendResponse({ ok: true });
      return true;
    });
  } catch (e) { /* preview pages do not expose runtime messaging */ }
  scan();
  try {
    new MutationObserver(scan).observe(document.body, { childList: true, subtree: true });
  } catch (e) { /* observer unavailable: initial scan already ran */ }
})();
