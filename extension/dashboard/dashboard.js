/* MailGuard AI — investigation dashboard.
 *
 * Data: real Gmail scans saved by the content script (chrome.storage.local
 * `scans`) + fictional SAMPLE mails (sample-data.js, clearly labelled).
 * Sample data can be switched off in Options. When the page is opened
 * outside the extension (no chrome API), sample data alone is shown.
 * Evidence hashes are SHA-256 of the stored mail text, computed here —
 * never hardcoded.
 */
(function () {
  'use strict';

  var CATEGORIES = [
    { key: 'bec', label: 'Business Email Compromise', icon: '💼', color: '#7c2d12' },
    { key: 'spoofing', label: 'Spoofing', icon: '🎭', color: '#c5221f' },
    { key: 'credential-harvesting', label: 'Credential Harvesting', icon: '🔑', color: '#e8710a' },
    { key: 'malicious-url', label: 'Malicious URLs', icon: '🔗', color: '#0e7490' },
    { key: 'malware', label: 'Malware', icon: '🦠', color: '#5b21b6' },
    { key: 'urgency', label: 'Urgency / Pressure', icon: '⏰', color: '#b06000' },
  ];

  var state = { mails: [], risk: 'ALL', source: 'ALL', days: 'ALL', category: null, query: '' };

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function fmtDate(iso) {
    try { return new Date(iso).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }); }
    catch (e) { return iso || ''; }
  }
  function sha256Hex(text) {
    if (!window.crypto || !crypto.subtle) return Promise.resolve('hash unavailable in this browser');
    var buf = new TextEncoder().encode(text || '');
    return crypto.subtle.digest('SHA-256', buf).then(function (hash) {
      return Array.prototype.map.call(new Uint8Array(hash), function (b) {
        return ('0' + b.toString(16)).slice(-2);
      }).join('');
    });
  }

  function loadMails(done) {
    var samples = (window.MailGuardSamples ? window.MailGuardSamples.SAMPLE_MAILS : []).slice();
    function finish(real, showSamples) {
      var mails = (real || []).concat(showSamples === false ? [] : samples);
      mails.sort(function (a, b) { return new Date(b.at) - new Date(a.at); });
      done(mails, real ? real.length : 0, showSamples !== false ? samples.length : 0);
    }
    if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local) {
      chrome.storage.local.get({ scans: [], sampleData: true }, function (d) {
        finish(d.scans || [], d.sampleData !== false);
      });
    } else {
      finish([], true);
    }
  }

  function filtered() {
    var now = Date.now();
    return state.mails.filter(function (m) {
      if (state.risk !== 'ALL' && m.level !== state.risk) return false;
      if (state.source !== 'ALL' && m.source !== state.source) return false;
      if (state.category && (m.categories || []).indexOf(state.category) === -1) return false;
      if (state.days !== 'ALL') {
        var age = (now - new Date(m.at).getTime()) / 86400000;
        if (age > Number(state.days)) return false;
      }
      if (state.query) {
        var q = state.query.toLowerCase();
        var hay = [m.from, m.displayName, m.subject, (m.categories || []).join(' '),
          (m.iocs || []).map(function (i) { return i.value; }).join(' ')].join(' ').toLowerCase();
        if (hay.indexOf(q) === -1) return false;
      }
      return true;
    });
  }

  function renderStats(realCount, sampleCount) {
    var flagged = state.mails.filter(function (m) { return m.level !== 'SAFE'; }).length;
    var high = state.mails.filter(function (m) { return m.level === 'HIGH'; }).length;
    var iocs = state.mails.reduce(function (n, m) { return n + ((m.iocs || []).length); }, 0);
    document.getElementById('stats').innerHTML = [
      ['Mails scanned', state.mails.length],
      ['Flagged', flagged],
      ['High risk', high],
      ['IOCs extracted', iocs],
      ['Real Gmail scans', realCount],
      ['Sample mails', sampleCount],
    ].map(function (s) {
      return '<div class="stat"><span>' + s[0] + '</span><strong>' + s[1] + '</strong></div>';
    }).join('');
    document.getElementById('sampleNote').textContent =
      sampleCount ? 'Sample mails are labelled SAMPLE and can be switched off in Options.' : '';
  }

  function renderHighlights() {
    var top = state.mails.filter(function (m) { return m.level === 'HIGH'; }).slice(0, 3);
    document.getElementById('highlights').innerHTML = top.map(function (m) {
      var cls = m.score >= 90 ? 'critical' : m.score >= 70 ? 'high' : 'susp';
      return '<button class="hl ' + cls + '" data-id="' + esc(m.id) + '">' +
        '<span class="cat">' + esc((m.categories || ['phishing'])[0]) + (m.source === 'sample' ? ' · SAMPLE' : '') + '</span>' +
        '<h3>' + esc(m.subject) + '</h3>' +
        '<p>' + esc(m.displayName || m.from) + ' · ' + fmtDate(m.at) + '</p>' +
        '<span class="score">Risk ' + m.score + '/100 · ' + m.level + '</span></button>';
    }).join('') || '<p class="fine">No high-risk mails yet. Open a mail in Gmail and MailGuard will scan it.</p>';
  }

  function renderCategories() {
    document.getElementById('catGrid').innerHTML = CATEGORIES.map(function (c) {
      var n = state.mails.filter(function (m) { return (m.categories || []).indexOf(c.key) !== -1; }).length;
      return '<button class="cat-card" data-cat="' + c.key + '">' +
        '<span class="swatch" style="background:' + c.color + '">' + c.icon + '</span>' +
        '<h3>' + c.label + '</h3><p>' + n + (n === 1 ? ' mail' : ' mails') + '</p></button>';
    }).join('');
  }

  function renderList() {
    var list = filtered();
    var el = document.getElementById('mailList');
    document.getElementById('emptyState').hidden = list.length > 0;
    el.innerHTML = list.map(function (m) {
      return '<button class="mail-row" data-id="' + esc(m.id) + '">' +
        '<span><span class="badge ' + m.level + '">' + m.level + '</span>' +
        (m.source === 'sample' ? '<span class="sample-tag">SAMPLE</span>' : '') + '</span>' +
        '<span><span class="subj">' + esc(m.subject || 'Untitled email') + '</span><br>' +
        '<span class="meta">' + esc(m.displayName || '') + ' &lt;' + esc(m.from || 'unknown') + '&gt; · ' +
        esc((m.categories || []).join(', ')) + ' · ' + fmtDate(m.at) +
        (m.status ? ' · ' + esc(m.status) : '') + '</span></span>' +
        '<span class="score">' + m.score + '/100</span></button>';
    }).join('');
  }

  function showDetail(id) {
    var m = state.mails.find(function (x) { return x.id === id; });
    if (!m) return;
    document.getElementById('detail').hidden = false;
    document.getElementById('detailTitle').textContent = m.subject || 'Untitled email';
    var auth = m.auth || { spf: 'unverified', dkim: 'unverified', dmarc: 'unverified' };
    var iocRows = (m.iocs || []).map(function (i) {
      return '<tr><td>' + esc(i.type) + '</td><td><code>' + esc(i.value) + '</code></td><td>Not connected</td></tr>';
    }).join('') || '<tr><td colspan="3">No IOCs extracted from this mail.</td></tr>';
    var timeline = (m.timeline || [{ at: m.at, event: 'Email scanned by MailGuard' }]).map(function (t) {
      return '<li><strong>' + fmtDate(t.at) + '</strong> — ' + esc(t.event) + '</li>';
    }).join('');
    var body = '<p><span class="badge ' + m.level + '">' + m.level + '</span> ' +
      '<strong>' + m.score + '/100</strong> · confidence ' + (m.confidence || '—') + '% (heuristic) · ' +
      esc(m.caseId || m.id) + (m.source === 'sample' ? ' · <span class="sample-tag">SAMPLE</span>' : ' · Real Gmail scan') + '</p>' +
      '<h3>Why it was flagged</h3><ul>' + (m.reasons || []).map(function (r) { return '<li>' + esc(r) + '</li>'; }).join('') + '</ul>' +
      '<h3>Sender &amp; authentication</h3><table>' +
      '<tr><td>From</td><td>' + esc(m.displayName || '') + ' &lt;' + esc(m.from || 'unknown') + '&gt;</td></tr>' +
      (m.replyTo ? '<tr><td>Reply-To</td><td><code>' + esc(m.replyTo) + '</code></td></tr>' : '') +
      '<tr><td>SPF / DKIM / DMARC</td><td>' + esc(auth.spf) + ' / ' + esc(auth.dkim) + ' / ' + esc(auth.dmarc) +
      ' — unverified means the header was not seen, not that it failed.</td></tr>' +
      '<tr><td>Risky links</td><td>' + (m.riskyLinks || []).map(function (l) { return '<code>' + esc(l.href) + '</code>'; }).join('<br>') + '</td></tr>' +
      '</table>' +
      '<h3>Indicators of compromise</h3>' +
      '<table><tr><th>Type</th><th>Indicator</th><th>Threat intel</th></tr>' + iocRows + '</table>' +
      '<h3>Infrastructure</h3><p class="fine">Sender → domain → IP → URL links are listed from the extracted IOCs above. ' +
      'A drawn relationship graph (React Flow) is a later milestone; no connection is shown here without a source.</p>' +
      '<h3>Forensic timeline</h3><ul>' + timeline + '</ul>' +
      '<h3>Evidence</h3><p>Evidence hash (SHA-256 of the stored mail text, computed now):<br><code id="evidenceHash">computing…</code></p>' +
      '<div class="actions">' +
      '<button type="button" class="primary" id="exportJson">Export case as JSON</button>' +
      '<button type="button" id="copyHash">Copy evidence hash</button></div>';
    document.getElementById('detailBody').innerHTML = body;
    document.getElementById('detail').scrollIntoView({ behavior: 'smooth', block: 'start' });
    var evidenceText = [m.from, m.subject, m.bodyText || '', (m.reasons || []).join('\n')].join('\n');
    sha256Hex(evidenceText).then(function (h) {
      var e = document.getElementById('evidenceHash');
      if (e) e.textContent = h;
    });
    document.getElementById('exportJson').addEventListener('click', function () {
      var blob = new Blob([JSON.stringify(m, null, 2)], { type: 'application/json' });
      var a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = (m.caseId || m.id) + '.json';
      a.click();
      URL.revokeObjectURL(a.href);
    });
    document.getElementById('copyHash').addEventListener('click', function () {
      var h = document.getElementById('evidenceHash').textContent;
      if (navigator.clipboard) navigator.clipboard.writeText(h);
    });
  }

  function renderAll(realCount, sampleCount) {
    renderStats(realCount, sampleCount);
    renderHighlights();
    renderCategories();
    renderList();
  }

  // Events (delegation, so re-renders keep working).
  document.addEventListener('click', function (e) {
    var row = e.target.closest('[data-id]');
    if (row) { showDetail(row.getAttribute('data-id')); return; }
    var cat = e.target.closest('[data-cat]');
    if (cat) {
      state.category = state.category === cat.getAttribute('data-cat') ? null : cat.getAttribute('data-cat');
      document.querySelectorAll('[data-cat]').forEach(function (b) {
        b.style.outline = state.category === b.getAttribute('data-cat') ? '3px solid #1a73e8' : '';
      });
      renderList();
      document.getElementById('mails').scrollIntoView({ behavior: 'smooth' });
    }
  });
  document.getElementById('riskChips').addEventListener('click', function (e) {
    var b = e.target.closest('[data-risk]');
    if (!b) return;
    state.risk = b.getAttribute('data-risk');
    document.querySelectorAll('#riskChips .chip').forEach(function (c) { c.classList.toggle('active', c === b); });
    renderList();
  });
  document.getElementById('sourceChips').addEventListener('click', function (e) {
    var b = e.target.closest('[data-source]');
    if (!b) return;
    state.source = b.getAttribute('data-source');
    document.querySelectorAll('#sourceChips .chip').forEach(function (c) { c.classList.toggle('active', c === b); });
    renderList();
  });
  document.getElementById('timeFilter').addEventListener('change', function (e) {
    state.days = e.target.value;
    renderList();
  });
  document.getElementById('search').addEventListener('input', function (e) {
    state.query = e.target.value.trim();
    renderList();
  });

  loadMails(function (mails, realCount, sampleCount) {
    state.mails = mails;
    renderAll(realCount, sampleCount);
    // Live updates: when a new scan lands while the dashboard is open.
    if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.onChanged) {
      chrome.storage.onChanged.addListener(function (changes) {
        if (changes.scans) loadMails(function (m2, r2, s2) { state.mails = m2; renderAll(r2, s2); });
      });
    }
  });
})();
