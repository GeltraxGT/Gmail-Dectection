/**
 * MailGuard AI — IOC extractor.
 *
 * Pure JavaScript, no Chrome APIs, no network calls. Extracts
 * indicators of compromise from email text: IPv4/IPv6, domains, URLs,
 * email addresses, MD5 / SHA-1 / SHA-256 hashes, attachment names.
 * Every indicator is typed and de-duplicated; nothing is enriched
 * here — enrichment (VirusTotal etc.) is a later milestone and is
 * shown as "Not connected" until it exists.
 */
(function (root) {
  'use strict';

  function unique(arr) {
    return arr.filter(function (v, i, a) { return a.indexOf(v) === i; });
  }

  function extract(text, attachments) {
    text = text || '';
    var iocs = [];

    function push(type, value) {
      iocs.push({ type: type, value: value });
    }

    (text.match(/\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b/g) || []).forEach(function (v) {
      // Skip private/reserved ranges — they are never mapped as threats.
      if (/^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|127\.|0\.|255\.)/.test(v)) return;
      push('ipv4', v);
    });
    (text.match(/\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b/g) || []).forEach(function (v) { push('ipv6', v); });
    (text.match(/https?:\/\/[^\s<>"')]+/gi) || []).forEach(function (v) { push('url', v.replace(/[.,;]+$/, '')); });
    (text.match(/[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/gi) || []).forEach(function (v) { push('email', v.toLowerCase()); });
    (text.match(/\b[a-f0-9]{64}\b/gi) || []).forEach(function (v) { push('sha256', v.toLowerCase()); });
    (text.match(/\b[a-f0-9]{40}\b/gi) || []).forEach(function (v) { push('sha1', v.toLowerCase()); });
    (text.match(/\b[a-f0-9]{32}\b/gi) || []).forEach(function (v) { push('md5', v.toLowerCase()); });
    // Bare domains (not part of a URL/email already captured).
    (text.match(/\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|co|in|xyz|top|click|link|ru|cn|br)\b/gi) || []).forEach(function (v) {
      var d = v.toLowerCase();
      if (!iocs.some(function (i) { return i.value.toLowerCase().indexOf(d) !== -1; })) push('domain', d);
    });
    (attachments || []).forEach(function (name) { push('attachment', String(name)); });

    var seen = {};
    var out = iocs.filter(function (i) {
      var k = i.type + ':' + i.value.toLowerCase();
      if (seen[k]) return false;
      seen[k] = true;
      return true;
    });
    return { indicators: out, counts: countBy(out) };
  }

  function countBy(list) {
    var c = {};
    list.forEach(function (i) { c[i.type] = (c[i.type] || 0) + 1; });
    return c;
  }

  var api = { extract: extract };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.MailGuardIOC = api;
})(typeof window !== 'undefined' ? window : globalThis);
