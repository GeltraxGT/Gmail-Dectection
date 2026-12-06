const assert = require('node:assert');
const { test } = require('node:test');
const D = require('../extension/src/detector.js');
const IOC = require('../extension/src/ioc.js');
const samples = require('../extension/dashboard/sample-data.js').SAMPLE_MAILS;

test('CEO fraud (BEC) is HIGH with bec + reply-to categories', () => {
  const m = samples.find((s) => s.id === 'sample-ceo-fraud');
  const r = D.analyzeEmail({ from: m.from, displayName: m.displayName, subject: m.subject, bodyText: m.bodyText, links: m.links, replyTo: m.replyTo });
  assert.equal(r.level, 'HIGH');
  assert.ok(r.score >= 60);
  assert.ok(r.categories.includes('bec'));
  assert.ok(r.categories.includes('reply-to-mismatch'));
});

test('PayPal spoof is HIGH 100, lookalike + credential harvesting', () => {
  const m = samples.find((s) => s.id === 'sample-paypal-spoof');
  const r = D.analyzeEmail({ from: m.from, displayName: m.displayName, subject: m.subject, bodyText: m.bodyText, links: m.links });
  assert.equal(r.score, 100);
  assert.equal(r.level, 'HIGH');
  assert.ok(r.categories.includes('spoofing'));
  assert.ok(r.categories.includes('credential-harvesting'));
});

test('BEC invoice redirect is HIGH with reply-to mismatch', () => {
  const m = samples.find((s) => s.id === 'sample-bec-invoice');
  const r = D.analyzeEmail({ from: m.from, displayName: m.displayName, subject: m.subject, bodyText: m.bodyText, links: m.links, replyTo: m.replyTo });
  assert.equal(r.level, 'HIGH');
  assert.ok(r.categories.includes('bec'));
});

test('malware attachment is SUSPICIOUS, not HIGH — no invented severity', () => {
  const m = samples.find((s) => s.id === 'sample-malware-attach');
  const r = D.analyzeEmail({ from: m.from, displayName: m.displayName, subject: m.subject, bodyText: m.bodyText, attachments: m.attachments });
  assert.equal(r.level, 'SUSPICIOUS');
  assert.equal(r.score, 50);
});

test('legit mail stays SAFE', () => {
  const r = D.analyzeEmail({
    from: 'team@github.com', displayName: 'GitHub',
    subject: 'Your weekly digest',
    bodyText: 'Here is what happened in your repositories this week.',
    links: [{ text: 'github.com', href: 'https://github.com/notifications' }],
  });
  assert.equal(r.level, 'SAFE');
  assert.ok(r.score < 30);
});

test('official brand notification is not flagged by ordinary urgency language alone', () => {
  const r = D.analyzeEmail({
    from: 'noreply-accounts@google.com', displayName: 'Google',
    subject: 'You shared some Google Account data with Vultr',
    bodyText: 'Review this recent account activity and manage access. If you do not recognize this activity, review your account immediately. Unsubscribe.',
    links: [{ text: 'Review account activity', href: 'https://myaccount.google.com/permissions' }],
  });
  assert.equal(r.level, 'SAFE');
  assert.ok(r.score < 30);
});

test('shortener + lookalike link is risky', () => {
  const r = D.analyzeLink({ text: 'Claim your reward', href: 'https://bit.ly/3xAmzn' });
  assert.ok(r.isRisky);
  assert.ok(r.score >= 30);
});

test('parseAuthResults never claims pass it did not see', () => {
  assert.deepEqual(D.parseAuthResults(''), { spf: 'unverified', dkim: 'unverified', dmarc: 'unverified' });
  assert.deepEqual(D.parseAuthResults('spf=pass dkim=pass dmarc=pass'), { spf: 'pass', dkim: 'pass', dmarc: 'pass' });
  assert.deepEqual(D.parseAuthResults('spf=fail dkim=none dmarc=pass'), { spf: 'fail', dkim: 'unverified', dmarc: 'pass' });
});

test('IOC extractor finds IPs, domains, URLs, hashes; skips private IPs', () => {
  const out = IOC.extract(
    'Call 45.148.10.12 or visit evil.example.com, hash d41d8cd98f00b204e9800998ecf8427e and https://bit.ly/x',
    ['Invoice.zip']
  );
  const byType = (t) => out.indicators.filter((i) => i.type === t).map((i) => i.value);
  assert.ok(byType('ipv4').includes('45.148.10.12'));
  assert.ok(byType('url').some((u) => u.includes('bit.ly')));
  assert.ok(byType('md5').includes('d41d8cd98f00b204e9800998ecf8427e'));
  assert.ok(byType('attachment').includes('Invoice.zip'));
  const priv = IOC.extract('Internal host 192.168.1.5 is fine');
  assert.equal(priv.indicators.filter((i) => i.type === 'ipv4').length, 0);
});

test('every sample mail matches the detector exactly (score, level, confidence, categories, reasons)', () => {
  for (const m of samples) {
    const r = D.analyzeEmail({
      from: m.from, displayName: m.displayName, subject: m.subject,
      bodyText: m.bodyText, links: m.links, attachments: m.attachments, replyTo: m.replyTo,
    });
    assert.equal(r.score, m.score, m.id + ' score');
    assert.equal(r.level, m.level, m.id + ' level');
    assert.equal(r.confidence, m.confidence, m.id + ' confidence');
    assert.deepEqual(r.categories, m.categories, m.id + ' categories');
    assert.deepEqual(r.reasons, m.reasons, m.id + ' reasons');
  }
});

test('real auth failures from Gmail API headers raise the score; passes do not', () => {
  const base = { from: 'billing@acme-corp.com', displayName: 'Acme Billing', subject: 'Invoice', bodyText: 'See attached invoice.' };
  const auth = D.parseAuthResults('mx.google.com; spf=fail smtp.mailfrom=acme-corp.com; dkim=fail; dmarc=fail (p=REJECT)');
  const bad = D.analyzeEmail({ ...base, auth });
  assert.equal(bad.level, 'HIGH');
  assert.ok(bad.categories.includes('spoofing'));
  const good = D.analyzeEmail({ ...base, auth: D.parseAuthResults('spf=pass dkim=pass dmarc=pass') });
  assert.equal(good.score, D.analyzeEmail(base).score);
});
