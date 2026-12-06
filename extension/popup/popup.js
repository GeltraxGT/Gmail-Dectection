/* MailGuard AI — popup logic. Reads stats + recent scans from storage,
   runs the quick URL checker locally via the detector. */
(function () {
  'use strict';
  var Detector = window.PhishingDetector;

  function el(id) { return document.getElementById(id); }

  function renderGmailStatus() {
    var status = el('gmailConnectionStatus');
    if (typeof chrome === 'undefined' || !chrome.runtime) {
      status.textContent = 'Preview mode. Open settings in the extension to connect Gmail.';
      return;
    }
    chrome.runtime.sendMessage({ type: 'MAILGUARD_GMAIL_STATUS' }, function (res) {
      if (chrome.runtime.lastError) {
        status.textContent = 'Connection status unavailable. Open settings to retry.';
      } else if (res && res.ok) {
        status.textContent = 'Connected. Authentication and routing headers can be checked when you open an email.';
      } else if (res && res.reason === 'client-not-configured') {
        status.textContent = 'Not configured. Add your Google OAuth client ID in the extension manifest.';
      } else {
        status.textContent = 'Not connected. Header checks will remain UNVERIFIED.';
      }
    });
  }

  function render() {
    // Outside the extension (plain-page preview) chrome.storage does
    // not exist — show zeros instead of throwing.
    if (typeof chrome === 'undefined' || !chrome.storage || !chrome.storage.local) return;
    chrome.storage.local.get(
      { enabled: true, scannedCount: 0, flaggedCount: 0, scans: [] },
      function (d) {
        el('enabled').checked = d.enabled !== false;
        el('status').textContent = d.enabled === false
          ? 'Protection is OFF. Opened emails will not be scanned.'
          : 'Protection is ON. Opened emails are scanned automatically.';
        el('status').className = d.enabled === false ? 'status off' : 'status on';
        el('scanned').textContent = d.scannedCount || 0;
        el('flagged').textContent = d.flaggedCount || 0;
        var high = (d.scans || []).filter(function (s) { return s.level === 'HIGH'; }).length;
        el('high').textContent = high;
        var recent = (d.scans || []).filter(function (s) { return s.level !== 'SAFE'; }).slice(0, 5);
        var list = el('recent');
        if (!recent.length) { list.innerHTML = '<li class="muted">No threats detected yet.</li>'; return; }
        list.innerHTML = recent.map(function (s) {
          return '<li><span class="badge ' + s.level + '">' + s.level + '</span>' +
            '<strong>' + s.score + '/100</strong> ' +
            (s.subject || 'Untitled email').replace(/[<>&]/g, '') + '</li>';
        }).join('');
      }
    );
  }

  el('enabled').addEventListener('change', function (e) {
    if (typeof chrome !== 'undefined' && chrome.storage) {
      chrome.storage.local.set({ enabled: e.target.checked }, render);
    } else { render(); }
  });

  el('checkUrl').addEventListener('click', function () {
    var url = el('url').value.trim();
    var out = el('urlResult');
    if (!url) { out.textContent = 'Paste a link first.'; out.className = 'url-result'; return; }
    var r = Detector.analyzeLink({ text: url, href: url });
    if (r.isRisky) {
      out.textContent = 'Risky — ' + r.reasons.join(' ');
      out.className = 'url-result bad';
    } else {
      out.textContent = 'No risk signals found in this link (heuristic check only — it is not a guarantee).';
      out.className = 'url-result ok';
    }
  });

  el('scanCurrent').addEventListener('click', function () {
    var button = el('scanCurrent');
    button.disabled = true;
    button.innerHTML = '<span aria-hidden="true">◌</span> Scanning current email…';
    if (typeof chrome === 'undefined' || !chrome.tabs || !chrome.tabs.query) {
      button.disabled = false;
      button.textContent = 'Open Gmail to scan an email';
      return;
    }
    chrome.tabs.query({ active: true, currentWindow: true }, function (tabs) {
      var tab = tabs && tabs[0];
      if (!tab || !tab.id || !/^https:\/\/mail\.google\.com\//.test(tab.url || '')) {
        button.disabled = false;
        button.innerHTML = '<span aria-hidden="true">✦</span> Open Gmail to scan';
        return;
      }
      chrome.tabs.sendMessage(tab.id, { type: 'MAILGUARD_SCAN_CURRENT' }, function (res) {
        void chrome.runtime.lastError;
        button.disabled = false;
        button.innerHTML = res && res.ok
          ? '<span aria-hidden="true">✓</span> Scan started'
          : '<span aria-hidden="true">✦</span> Scan current email';
        if (res && res.ok) setTimeout(render, 800);
      });
    });
  });

  el('openSettings').addEventListener('click', function () {
    if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.openOptionsPage) {
      chrome.runtime.openOptionsPage();
    }
  });

  el('openDashboard').addEventListener('click', function () {
    if (typeof chrome !== 'undefined' && chrome.runtime) {
      chrome.runtime.sendMessage({ type: 'MAILGUARD_OPEN_DASHBOARD' });
    } else {
      window.open('../dashboard/dashboard.html', '_blank');
    }
  });

  render();
  renderGmailStatus();
})();
