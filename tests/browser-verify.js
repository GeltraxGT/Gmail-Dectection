/* MailGuard verification harness (NOT part of the shipped extension).
 * Uses playwright-core + the VM's Chromium to drive the real dashboard
 * and a simulated Gmail page in a real DOM, collecting console errors.
 */
const { chromium } = require('playwright-core');
const http = require('http');
const fs = require('fs');
const path = require('path');

const EXT = require('path').join(__dirname, '..', 'extension');

const MIME = { '.html': 'text/html', '.css': 'text/css', '.js': 'text/javascript', '.png': 'image/png', '.json': 'application/json' };
function serve(root) {
  return new Promise((resolve) => {
    const s = http.createServer((req, res) => {
      const p = path.join(root, decodeURIComponent(req.url.split('?')[0]).replace(/^\/+/, '') || 'dashboard/dashboard.html');
      fs.readFile(p, (err, data) => {
        if (err) { res.writeHead(404); return res.end('nf'); }
        res.writeHead(200, { 'Content-Type': MIME[path.extname(p)] || 'application/octet-stream' });
        res.end(data);
      });
    });
    s.listen(0, '127.0.0.1', () => resolve({ server: s, port: s.address().port }));
  });
}

const results = [];
function check(name, ok, detail) {
  results.push({ name, ok: !!ok, detail: detail || '' });
  console.log((ok ? 'PASS' : 'FAIL') + '  ' + name + (detail ? ' — ' + detail : ''));
}

(async () => {
  const { server, port } = await serve(EXT);
  const base = `http://127.0.0.1:${port}`;
  const browser = await chromium.launch({ executablePath: process.env.MAILGUARD_CHROME || '/home/hatch/.cache/ms-playwright/chromium-1248/chrome-linux64/chrome', args: ['--no-sandbox'] });
  const errors = [];
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const page = await ctx.newPage();
  page.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });
  page.on('pageerror', (e) => errors.push('pageerror: ' + e.message));

  // ---- Dashboard ----
  await page.goto(base + '/dashboard/dashboard.html', { waitUntil: 'networkidle' });
  await page.waitForTimeout(800);
  const stats = await page.locator('.stat strong').allTextContents();
  check('dashboard stats render (6 values)', stats.length === 6, stats.join(','));
  check('dashboard scanned total = 6 sample mails', stats[0] === '6', stats[0]);
  check('dashboard flagged = 6', stats[1] === '6', stats[1]);
  check('dashboard high risk = 5', stats[2] === '5', stats[2]);
  check('dashboard IOCs = 14', stats[3] === '14', stats[3]);
  const hl = await page.locator('.hl').count();
  check('highlights render 3 cards', hl === 3, String(hl));
  const cats = await page.locator('.cat-card').count();
  check('category grid renders 6 cards', cats === 6, String(cats));
  const rows = await page.locator('.mail-row').count();
  check('malicious mails list renders 6 rows', rows === 6, String(rows));

  // HIGH filter -> 5 rows
  await page.click('[data-risk="HIGH"]');
  await page.waitForTimeout(200);
  check('HIGH filter shows 5 rows', (await page.locator('.mail-row').count()) === 5);
  // Sample filter
  await page.click('[data-risk="ALL"]');
  await page.click('[data-source="gmail-scan"]');
  await page.waitForTimeout(200);
  check('Real Gmail scans filter shows 0 rows + empty state', (await page.locator('.mail-row').count()) === 0 && (await page.locator('#emptyState').isVisible()));
  await page.click('[data-source="ALL"]');
  // Search
  await page.fill('#search', 'paypal');
  await page.waitForTimeout(200);
  check('search "paypal" narrows to 1 row', (await page.locator('.mail-row').count()) === 1);
  await page.fill('#search', '');
  // Category card filter
  await page.click('[data-cat="bec"]');
  await page.waitForTimeout(200);
  check('BEC category filter shows 2 rows', (await page.locator('.mail-row').count()) === 2);
  await page.click('[data-cat="bec"]'); // toggle off
  // Detail view
  await page.click('.mail-row >> nth=0');
  await page.waitForTimeout(1200);
  check('detail panel opens', await page.locator('#detail').isVisible());
  const hash = (await page.locator('#evidenceHash').textContent()).trim();
  check('evidence hash is 64 hex chars', /^[0-9a-f]{64}$/.test(hash), hash.slice(0, 16) + '…');
  check('detail shows IOC table', (await page.locator('#detailBody table').count()) >= 2);
  check('detail shows threat-intel Not connected', (await page.locator('#detailBody').textContent()).includes('Not connected') || (await page.locator('#intel').textContent()).includes('Not connected'));
  check('infrastructure graph SVG renders', (await page.locator('#detailBody .graph svg').count()) === 1 && (await page.locator('#detailBody .graph svg circle').count()) >= 3);
  check('print/PDF button present', (await page.locator('#printReport').count()) === 1);
  check('case status select present', (await page.locator('#caseStatus').count()) === 1);
  // AI assistant
  await page.click('.qa-suggest button >> nth=0');
  await page.waitForTimeout(200);
  check('AI assistant answers why-suspicious from data', (await page.locator('#qaAnswer').textContent()).includes('/100'));
  await page.fill('#qaInput', 'What is the source IP?');
  await page.click('#qaAsk');
  await page.waitForTimeout(200);
  check('AI assistant answers source IP honestly (no IP in sample)', (await page.locator('#qaAnswer').textContent()).includes('No source IP'));
  // Raw email analyzer
  await page.click('#loadSampleRaw');
  await page.click('#analyzeRaw');
  await page.waitForTimeout(800);
  check('raw analyzer adds a mail + shows HIGH', (await page.locator('#rawResult').textContent()).includes('HIGH') && (await page.locator('.mail-row').count()) === 7);
  check('raw analyzer detail shows real auth (spf fail)', (await page.locator('#detailBody').textContent()).includes('fail / unverified / fail'));
  await page.screenshot({ path: require('path').join(__dirname, 'dashboard-detail.png'), fullPage: false });
  await page.goto(base + '/dashboard/dashboard.html', { waitUntil: 'networkidle' });
  await page.waitForTimeout(600);
  await page.screenshot({ path: require('path').join(__dirname, 'dashboard-top.png') });

  // ---- Simulated Gmail ----
  const gmailHtml = `<!doctype html><html><body>
    <div class="hP">Your account will be suspended — verify now</div>
    <div class="adn"><span class="gD" email="service@paypa1-secure.com">PayPal Support</span>
    <div class="a3s">Dear customer, your PayPal account will be suspended within 24 hours. Verify your account immediately — enter your password at <a href="https://paypa1-secure.com/login">paypal.com/verify</a>.</div></div>
    <table><tr class="zA"><td class="zF">PayPal Support</td><td class="bog">Your account will be suspended — verify your account immediately, action required within 24 hours</td></tr></table>
    </body></html>`;
  fs.writeFileSync(require('path').join(__dirname, 'fake-gmail.html'), gmailHtml);
  const page2 = await ctx.newPage();
  page2.on('console', (m) => { if (m.type() === 'error') errors.push('gmail: ' + m.text()); });
  page2.on('pageerror', (e) => errors.push('gmail pageerror: ' + e.message));
  await page2.goto('file://' + require('path').join(__dirname, 'fake-gmail.html'), { waitUntil: 'load' });
  // Stub chrome.* before loading content scripts (content.js reads chrome.storage at scan time)
  await page2.evaluate(() => {
    window.__savedScans = [];
    window.chrome = {
      storage: { local: { get: (defs, cb) => cb({ enabled: true }), set: () => {} } },
      runtime: { sendMessage: (msg, cb) => { if (msg && msg.type === 'MAILGUARD_SCAN') window.__savedScans.push(msg.scan); if (msg && msg.type === 'MAILGUARD_HEADERS' && cb) cb({ ok: false, reason: 'not-connected' }); } },
    };
  });
  await page2.addStyleTag({ path: EXT + '/src/content.css' });
  await page2.addScriptTag({ path: EXT + '/src/detector.js' });
  await page2.addScriptTag({ path: EXT + '/src/ioc.js' });
  await page2.addScriptTag({ path: EXT + '/src/content.js' });
  await page2.waitForTimeout(1500);
  check('Gmail panel injected', (await page2.locator('.mailguard-panel').count()) === 1);
  const panelText = await page2.locator('.mailguard-panel').textContent();
  check('panel shows HIGH + score 100', /HIGH/.test(panelText) && /100\/100/.test(panelText), panelText.slice(0, 80));
  check('panel shows SPF/DKIM/DMARC unverified', /unverified \/ unverified \/ unverified/.test(panelText));
  check('panel lists why-flagged reasons', (await page2.locator('.mailguard-why li').count()) >= 3);
  check('scan saved via background message', await page2.evaluate(() => window.__savedScans.length === 1 && window.__savedScans[0].level === 'HIGH'));
  check('inbox row flagged', (await page2.locator('.mailguard-list-flag').count()) === 1);
  // Link guard: click the risky link, modal must appear and NOT navigate
  await page2.click('.a3s a');
  await page2.waitForTimeout(400);
  check('link guard modal appears on risky click', (await page2.locator('.mailguard-modal').count()) === 1);
  await page2.click('.mailguard-safe');
  await page2.waitForTimeout(200);
  check('Go back dismisses modal', (await page2.locator('.mailguard-modal').count()) === 0);
  await page2.screenshot({ path: require('path').join(__dirname, 'gmail-panel.png') });

  // ---- Popup page (static render, chrome APIs stubbed) ----
  const page3 = await ctx.newPage();
  page3.on('pageerror', (e) => errors.push('popup pageerror: ' + e.message));
  await page3.goto(base + '/popup/popup.html', { waitUntil: 'networkidle' });
  await page3.waitForTimeout(500);
  check('popup renders (title + URL checker)', (await page3.locator('h1').textContent()) === 'MailGuard AI' && (await page3.locator('#checkUrl').count()) === 1);

  check('no console/page errors anywhere', errors.length === 0, errors.slice(0, 3).join(' | '));

  await browser.close();
  server.close();
  const failed = results.filter((r) => !r.ok);
  console.log(`\n${results.length - failed.length}/${results.length} browser checks passed`);
  if (failed.length) process.exitCode = 1;
})().catch((e) => { console.error('HARNESS ERROR', e); process.exit(1); });
