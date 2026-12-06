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
    function finish(real, showSamples, statusMap) {
      var mails = (real || []).concat(showSamples === false ? [] : samples);
      mails.forEach(function (m) { if (statusMap && statusMap[m.id]) m.status = statusMap[m.id]; });
      mails.sort(function (a, b) { return new Date(b.at) - new Date(a.at); });
      done(mails, real ? real.length : 0, showSamples !== false ? samples.length : 0);
    }
    if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local) {
      chrome.storage.local.get({ scans: [], sampleData: true, caseStatus: {} }, function (d) {
        finish(d.scans || [], d.sampleData !== false, d.caseStatus || {});
      });
    } else {
      finish([], true, {});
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
    document.getElementById('sampleNote').textContent = '';
    var statusTitle = document.getElementById('dataStatusTitle');
    var statusText = document.getElementById('dataStatusText');
    var statusBadge = document.getElementById('dataStatusBadge');
    var status = document.querySelector('.data-status');
    if (realCount > 0) {
      status.classList.add('has-real');
      statusTitle.textContent = realCount + (realCount === 1 ? ' real Gmail scan' : ' real Gmail scans') + ' available';
      statusText.textContent = sampleCount
        ? 'Real scans are shown with SAMPLE data kept separate for reference.'
        : 'These investigations came from messages opened in Gmail.';
      statusBadge.textContent = 'Gmail connected';
    } else {
      status.classList.remove('has-real');
      statusTitle.textContent = 'No real Gmail scans yet';
      statusText.textContent = sampleCount
        ? 'The records below are fictional examples. Open an email in Gmail to see your own evidence here.'
        : 'Open an email in Gmail to create your first investigation.';
      statusBadge.textContent = sampleCount ? 'Examples only' : 'Waiting for Gmail';
    }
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
        '<span class="swatch" style="--category-color:' + c.color + '"><span aria-hidden="true">' + c.icon + '</span></span>' +
        '<h3>' + c.label + '</h3><p>' + n + (n === 1 ? ' message' : ' messages') + '</p></button>';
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
      esc(m.caseId || m.id) + (m.source === 'sample' ? ' · <span class="sample-tag">SAMPLE</span>' : m.source === 'raw-email' ? ' · Raw email analysis' : ' · Real Gmail scan') + '</p>' +
      '<p class="status-row"><label>Case status <select id="caseStatus">' +
      ['Investigating', 'Quarantined', 'Resolved', 'False positive'].map(function (s) {
        return '<option' + (m.status === s ? ' selected' : '') + '>' + s + '</option>';
      }).join('') + '</select></label></p>' +
      '<h3>Why it was flagged</h3><ul>' + (m.reasons || []).map(function (r) { return '<li>' + esc(r) + '</li>'; }).join('') + '</ul>' +
      '<h3>Sender &amp; authentication</h3><table>' +
      '<tr><td>From</td><td>' + esc(m.displayName || '') + ' &lt;' + esc(m.from || 'unknown') + '&gt;</td></tr>' +
      (m.headers ? '<tr><td>Return-Path</td><td><code>' + esc(m.headers.returnPath) + '</code></td></tr>' +
        '<tr><td>Received hops</td><td>' + (m.headers.received || []).map(function (r) { return '<code>' + esc(r) + '</code>'; }).join('<br>') + '</td></tr>' +
        '<tr><td>Authentication-Results</td><td><code>' + esc(m.headers.authenticationResults) + '</code></td></tr>' : '') +
      (m.replyTo || (m.headers && m.headers.replyTo) ? '<tr><td>Reply-To</td><td><code>' + esc(m.replyTo || m.headers.replyTo) + '</code></td></tr>' : '') +
      '<tr><td>SPF / DKIM / DMARC</td><td>' + esc(auth.spf) + ' / ' + esc(auth.dkim) + ' / ' + esc(auth.dmarc) +
      ' — unverified means the header was not seen, not that it failed.</td></tr>' +
      '<tr><td>Risky links</td><td>' + (m.riskyLinks || []).map(function (l) { return '<code>' + esc(l.href) + '</code>'; }).join('<br>') + '</td></tr>' +
      '</table>' +
      '<h3>Indicators of compromise</h3>' +
      '<table><tr><th>Type</th><th>Indicator</th><th>Threat intel</th></tr>' + iocRows + '</table>' +
      '<h3>Infrastructure relationship graph</h3><div class="graph">' + buildGraph(m) + '</div>' +
      '<p class="fine">Every edge comes from this mail’s own extracted data — sender, domain, URLs and IPs. No connection is drawn without a source.</p>' +
      '<h3>AI investigation assistant</h3><div class="qa-box">' +
      '<p class="fine">Rule-based answers from this mail’s actual extracted data and findings — not an LLM, and it never invents facts. Ask about this email:</p>' +
      '<div class="qa-suggest">' +
      ['Why is this email suspicious?', 'Is the sender impersonating someone?', 'What is the source IP?', 'Which links are suspicious?', 'What do the headers say?', 'What should I do next?', 'Summarize the evidence.'].map(function (q) {
        return '<button type="button" data-q="' + esc(q) + '">' + esc(q) + '</button>';
      }).join('') + '</div>' +
      '<div class="qa-row"><input id="qaInput" type="text" placeholder="Ask about this email…" aria-label="Ask about this email"><button type="button" class="btn-primary" id="qaAsk">Ask</button></div>' +
      '<div class="qa-answer" id="qaAnswer" aria-live="polite">Pick a question above, or ask your own.</div></div>' +
      '<h3>Forensic timeline</h3><ul>' + timeline + '</ul>' +
      '<h3>Evidence</h3><p>Evidence hash (SHA-256 of the stored mail text, computed now):<br><code id="evidenceHash">computing…</code></p>' +
      '<div class="actions">' +
      '<button type="button" class="primary" id="exportJson">Export case as JSON</button>' +
      '<button type="button" id="printReport">Print / Save as PDF</button>' +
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
    document.getElementById('printReport').addEventListener('click', function () { window.print(); });
    document.getElementById('caseStatus').addEventListener('change', function (e) {
      m.status = e.target.value;
      saveCaseStatus(m.id, m.status);
      renderList();
    });
    var qa = document.getElementById('qaAnswer');
    document.querySelectorAll('.qa-suggest button').forEach(function (b) {
      b.addEventListener('click', function () { qa.textContent = answerQuestion(m, b.getAttribute('data-q')); });
    });
    document.getElementById('qaAsk').addEventListener('click', function () {
      var q = document.getElementById('qaInput').value.trim();
      qa.textContent = q ? answerQuestion(m, q) : 'Type a question first.';
    });
    document.getElementById('qaInput').addEventListener('keydown', function (e) {
      if (e.key === 'Enter') document.getElementById('qaAsk').click();
    });
  }

  function saveCaseStatus(id, status) {
    if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local) {
      chrome.storage.local.get({ caseStatus: {} }, function (d) {
        var map = d.caseStatus || {};
        map[id] = status;
        chrome.storage.local.set({ caseStatus: map });
      });
    }
  }

  /* Infrastructure graph: layered SVG, edges only from this mail's data. */
  function buildGraph(m) {
    var nodes = [{ label: 'Email', sub: (m.subject || '').slice(0, 28), x: 90, y: 110, color: '#0b1f3a' }];
    var edges = [];
    var y = 30;
    function addNode(label, sub, x, color, fromIdx, edgeLabel) {
      var idx = nodes.length;
      nodes.push({ label: label, sub: sub, x: x, y: y, color: color });
      y += 70;
      if (y > 220) y = 30;
      if (fromIdx != null) edges.push([fromIdx, idx, edgeLabel || '']);
      return idx;
    }
    var senderIdx = addNode('Sender', m.from || 'unknown', 300, '#1a73e8', 0, 'sent by');
    var domain = (m.from || '').split('@')[1] || '';
    var domainIdx = domain ? addNode('Domain', domain, 520, '#0e7490', senderIdx, 'domain of') : senderIdx;
    (m.iocs || []).slice(0, 6).forEach(function (i) {
      if (i.type === 'url') addNode('URL', i.value.slice(0, 30), 760, '#c5221f', domainIdx, 'links to');
      else if (i.type === 'ipv4' || i.type === 'ipv6') addNode('IP', i.value, 760, '#e8710a', domainIdx, 'resolves to');
      else if (i.type === 'domain') addNode('Domain', i.value, 760, '#0e7490', senderIdx, 'mentions');
    });
    if (nodes.length === 3 && !domain) return '<p class="fine">Not enough extracted data to draw a graph for this mail.</p>';
    var w = 900, h = 240;
    var svg = '<svg width="' + w + '" height="' + h + '" role="img" aria-label="Infrastructure relationship graph">';
    edges.forEach(function (e) {
      var a = nodes[e[0]], b = nodes[e[1]];
      svg += '<line x1="' + a.x + '" y1="' + a.y + '" x2="' + b.x + '" y2="' + b.y + '" stroke="#94a3b8" stroke-width="1.5"/>';
      if (e[2]) svg += '<text x="' + ((a.x + b.x) / 2) + '" y="' + ((a.y + b.y) / 2 - 8) + '" font-size="10" fill="#5f6368" text-anchor="middle" style="paint-order:stroke;stroke:#f8f9fa;stroke-width:4px">' + esc(e[2]) + '</text>';
    });
    nodes.forEach(function (n) {
      svg += '<circle cx="' + n.x + '" cy="' + n.y + '" r="26" fill="' + n.color + '"/>' +
        '<text x="' + n.x + '" y="' + (n.y + 4) + '" font-size="11" fill="#fff" text-anchor="middle" font-weight="700">' + esc(n.label.slice(0, 6)) + '</text>' +
        '<text x="' + n.x + '" y="' + (n.y + 42) + '" font-size="11" fill="#202124" text-anchor="middle">' + esc(n.sub) + '</text>';
    });
    return svg + '</svg>';
  }

  /* Rule-based investigation assistant: answers only from this mail. */
  function answerQuestion(m, q) {
    var s = q.toLowerCase();
    var auth = m.auth || {};
    var ips = (m.iocs || []).filter(function (i) { return i.type === 'ipv4' || i.type === 'ipv6'; });
    var urls = (m.iocs || []).filter(function (i) { return i.type === 'url'; });
    if (/why|suspic/.test(s)) {
      return 'This email scored ' + m.score + '/100 (' + m.level + ', confidence ' + (m.confidence || '—') + '%).\n' +
        (m.reasons || []).map(function (r) { return '• ' + r; }).join('\n');
    }
    if (/impersonat|spoof|pretend|claim/.test(s)) {
      var imp = (m.reasons || []).filter(function (r) { return /Claims to be|lookalike/i.test(r); });
      return imp.length ? imp.join('\n') : 'No impersonation signal was found in this email — the sender name matches no known brand in the detector, or the domain is consistent with the display name.';
    }
    if (/source ip|ip address|where.*from|sender ip/.test(s)) {
      return ips.length ? 'Source IP(s) extracted from this email: ' + ips.map(function (i) { return i.value; }).join(', ') + '.\nThreat intel is not connected, so no reputation is available for these IPs yet.' :
        'No source IP was extracted from this email. Gmail’s rendered page does not expose Received headers — paste the raw email (Show original) into “Analyze a raw email” to get the full hop list.';
    }
    if (/link|url/.test(s)) {
      return (m.riskyLinks || []).length ? 'Suspicious links:\n' + m.riskyLinks.map(function (l) { return '• ' + l.href + ' — ' + l.reasons.join(' '); }).join('\n') :
        (urls.length ? 'URLs found, none flagged as risky: ' + urls.map(function (u) { return u.value; }).join(', ') : 'No links were found in this email.');
    }
    if (/header|spf|dkim|dmarc|auth/.test(s)) {
      return 'SPF: ' + auth.spf + ', DKIM: ' + auth.dkim + ', DMARC: ' + auth.dmarc + '.\n' +
        (auth.spf === 'unverified' ? '“Unverified” means the Authentication-Results header was not seen — Gmail’s rendered page does not expose it. Paste the raw email into “Analyze a raw email” for a real header verdict.' : 'These values came from the Authentication-Results header that was actually seen.');
    }
    if (/do next|should i|action|next step/.test(s)) {
      return m.level === 'HIGH' ? 'Do not click any link, do not reply, do not download attachments. Verify the request through a known channel (official site/app, or a phone number you already have). Mark the case Quarantined and, if it asked for money or credentials, tell your IT/security team.' :
        'No urgent action is needed, but stay cautious: do not trust links in the mail alone. If anything about it feels off, verify through the official site or app directly.';
    }
    if (/summar/.test(s)) {
      return 'Summary: "' + (m.subject || '') + '" from ' + (m.from || 'unknown') + ' scored ' + m.score + '/100 (' + m.level + '). Categories: ' + (m.categories || []).join(', ') + '. IOCs: ' + (m.iocs || []).length + ' (' + Object.keys(m.iocCounts || {}).map(function (k) { return k + ' ' + m.iocCounts[k]; }).join(', ') + '). Status: ' + (m.status || 'Investigating') + '.';
    }
    return 'I can answer from this email’s extracted data — try: why is it suspicious, is the sender impersonating someone, what is the source IP, which links are suspicious, what do the headers say, what should I do next, or summarize the evidence.';
  }

  /* Raw-email (.eml / Show-original) parser — Milestone 3 header analysis. */
  function parseRawEmail(text) {
    var head = text, body = '';
    var split = text.split(/\r?\n\r?\n/);
    if (split.length > 1) { head = split[0]; body = split.slice(1).join('\n\n'); }
    // Unfold continuation lines.
    head = head.replace(/\r?\n[ \t]+/g, ' ');
    function header(name) {
      var m = new RegExp('^' + name + ':\\s*(.*)$', 'im').exec(head);
      return m ? m[1].trim() : '';
    }
    var links = [];
    var linkRe = /https?:\/\/[^\s<>"')]+/gi, lm;
    while ((lm = linkRe.exec(body)) !== null) links.push({ text: lm[0], href: lm[0] });
    var attachments = [];
    var attRe = /filename="?([^"\r\n;]+)"?/gi, am;
    while ((am = attRe.exec(text)) !== null) attachments.push(am[1]);
    var authHeader = header('Authentication-Results');
    var auth = (window.PhishingDetector ? window.PhishingDetector.parseAuthResults(authHeader) : { spf: 'unverified', dkim: 'unverified', dmarc: 'unverified' });
    var fromRaw = header('From'), subject = header('Subject'), replyTo = header('Reply-To');
    // Split "Name <a@b.com>" into display name and address (was: whole
    // header used as both, which duplicated the From line in detail).
    var fromMatch = /^(.*?)\s*<([^>]+)>\s*$/.exec(fromRaw);
    var from = fromMatch ? fromMatch[2].trim() : fromRaw;
    var displayName = fromMatch ? fromMatch[1].replace(/["']/g, '').trim() : '';
    var result = window.PhishingDetector.analyzeEmail({ from: from, displayName: displayName, subject: subject, bodyText: body, links: links, attachments: attachments, replyTo: replyTo });
    var ioc = window.MailGuardIOC ? window.MailGuardIOC.extract(subject + '\n' + body, attachments) : { indicators: [], counts: {} };
    var received = (head.match(/^Received:.*$/gim) || []).length;
    return {
      id: 'scan-' + Date.now(), caseId: 'CASE-' + Date.now().toString(36).toUpperCase(),
      source: 'raw-email', at: new Date().toISOString(),
      from: from, displayName: displayName, subject: subject, replyTo: replyTo || undefined,
      score: result.score, level: result.level, confidence: result.confidence,
      categories: result.categories, reasons: result.reasons,
      riskyLinks: result.riskyLinks, iocs: ioc.indicators, iocCounts: ioc.counts,
      auth: auth, status: result.level === 'HIGH' ? 'Quarantined' : 'Investigating',
      bodyText: body,
      timeline: [
        { at: new Date().toISOString(), event: 'Raw email pasted and analyzed in the dashboard' },
        { at: new Date().toISOString(), event: 'Header analysis: ' + received + ' Received hop(s), SPF ' + auth.spf + ' / DKIM ' + auth.dkim + ' / DMARC ' + auth.dmarc },
        { at: new Date().toISOString(), event: 'MailGuard scan: ' + result.level + ' ' + result.score + '/100' },
      ],
    };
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

  document.getElementById('analyzeRaw').addEventListener('click', function () {
    var text = document.getElementById('rawEmail').value;
    var out = document.getElementById('rawResult');
    if (!text.trim()) { out.textContent = 'Paste an email first.'; out.className = 'raw-result'; return; }
    var scan = parseRawEmail(text);
    state.mails.unshift(scan);
    if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local) {
      chrome.storage.local.get({ scans: [] }, function (d) {
        var scans = d.scans || [];
        scans.unshift(scan);
        chrome.storage.local.set({ scans: scans.slice(0, 50) });
      });
    }
    out.textContent = 'Analyzed: ' + scan.level + ' ' + scan.score + '/100 — ' + scan.subject +
      ' (SPF ' + scan.auth.spf + ' / DKIM ' + scan.auth.dkim + ' / DMARC ' + scan.auth.dmarc + '). Added to Malicious Mails below.';
    out.className = 'raw-result ' + (scan.level === 'HIGH' ? 'bad' : scan.level === 'SUSPICIOUS' ? 'warn' : 'ok');
    renderAll(state.mails.filter(function (m) { return m.source !== 'sample'; }).length,
      state.mails.filter(function (m) { return m.source === 'sample'; }).length);
    showDetail(scan.id);
  });
  document.getElementById('loadSampleRaw').addEventListener('click', function () {
    document.getElementById('rawEmail').value =
      'From: PayPal Support <service@paypa1-secure.com>\n' +
      'Subject: Your account will be suspended — verify now\n' +
      'Reply-To: help@paypa1-secure.com\n' +
      'Authentication-Results: spf=fail dkim=none dmarc=fail\n' +
      'Received: from mail.paypa1-secure.com (45.148.10.12) by mx.google.com\n\n' +
      'Dear customer, your PayPal account will be suspended within 24 hours. Verify your account immediately — enter your password at paypal.com/verify.';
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
