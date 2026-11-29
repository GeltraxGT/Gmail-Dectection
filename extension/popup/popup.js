/* MailGuard AI — popup logic. Reads stats + recent scans from storage,
   runs the quick URL checker locally via the detector. */
(function () {
  'use strict';
  var Detector = window.PhishingDetector;

  function el(id) { return document.getElementById(id); }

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

  el('openDashboard').addEventListener('click', function () {
    if (typeof chrome !== 'undefined' && chrome.runtime) {
      chrome.runtime.sendMessage({ type: 'MAILGUARD_OPEN_DASHBOARD' });
    } else {
      window.open('../dashboard/dashboard.html', '_blank');
    }
  });

  render();
})();
