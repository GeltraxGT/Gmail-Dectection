const assert = require('node:assert');
const { test } = require('node:test');
const fs = require('node:fs');
const path = require('node:path');

const EXT = path.join(__dirname, '..', 'extension');

test('manifest is MV3, Gmail-only, minimal permissions', () => {
  const m = JSON.parse(fs.readFileSync(path.join(EXT, 'manifest.json'), 'utf8'));
  assert.equal(m.manifest_version, 3);
  assert.equal(m.name, 'MailGuard AI');
  assert.deepEqual(m.permissions.sort(), ['activeTab', 'identity', 'notifications', 'storage']);
  assert.deepEqual(m.host_permissions, ['https://mail.google.com/*', 'https://gmail.googleapis.com/*']);
  // Gmail API: headers only, never full mailbox read.
  assert.deepEqual(m.oauth2.scopes, ['https://www.googleapis.com/auth/gmail.metadata']);
  assert.equal(m.background.service_worker, 'src/background.js');
  assert.equal(m.action.default_popup, 'popup/popup.html');
  assert.equal(m.options_page, 'options/options.html');
  assert.deepEqual(m.content_scripts[0].matches, ['https://mail.google.com/*']);
});

test('every file the manifest references exists', () => {
  const m = JSON.parse(fs.readFileSync(path.join(EXT, 'manifest.json'), 'utf8'));
  const refs = [
    m.background.service_worker,
    m.action.default_popup,
    m.options_page,
    ...m.content_scripts.flatMap((cs) => [...cs.js, ...cs.css]),
    ...Object.values(m.icons),
  ];
  for (const r of refs) assert.ok(fs.existsSync(path.join(EXT, r)), 'missing: ' + r);
});

test('dashboard files exist and sample data is labelled sample', () => {
  for (const f of ['dashboard/dashboard.html', 'dashboard/dashboard.css', 'dashboard/dashboard.js', 'dashboard/sample-data.js']) {
    assert.ok(fs.existsSync(path.join(EXT, f)), 'missing: ' + f);
  }
  const html = fs.readFileSync(path.join(EXT, 'dashboard/dashboard.html'), 'utf8');
  assert.match(html, /Malicious Mails/);
  assert.match(html, /Not connected/); // threat intel honesty
  const samples = require('../extension/dashboard/sample-data.js').SAMPLE_MAILS;
  assert.equal(samples.length, 6);
  assert.ok(samples.every((s) => s.source === 'sample'));
  assert.ok(samples.filter((s) => s.level === 'HIGH').length >= 4);
});

test('no threat-intel API keys or secrets in the extension', () => {
  const walk = (dir) => fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? walk(path.join(dir, e.name)) : [path.join(dir, e.name)]);
  const bad = /api[_-]?key\s*[:=]\s*['"][A-Za-z0-9]{16,}['"]|sk-[A-Za-z0-9]{16,}/i;
  for (const f of walk(EXT)) {
    if (!/\.(js|json|html)$/.test(f)) continue;
    const txt = fs.readFileSync(f, 'utf8');
    assert.ok(!bad.test(txt), 'possible secret in ' + f);
  }
});
