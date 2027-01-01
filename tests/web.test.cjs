const { test } = require('node:test');
const assert = require('node:assert/strict');
const { JSDOM } = require('jsdom');
const fs = require('node:fs');
function app() {
  const dom = new JSDOM(fs.readFileSync('index.html', 'utf8'), {
    runScripts: 'outside-only',
    url: 'https://site.example/',
  });
  const w = dom.window;
  w.eval(
    ['theme.js', 'model.js', 'script.js', 'workspace.js']
      .map((f) => fs.readFileSync(f, 'utf8'))
      .join('\n') +
      '\nObject.assign(window,{analyzeURL,reviewEmail,trainModel,prediction,importURLs,reportRows,redactedBrief});',
  );
  w.document.dispatchEvent(new w.Event('DOMContentLoaded'));
  return w;
}
const sample = 'http://paypal-login-verify-account.example/urgent-password-reset';
test('risk rules and input validation', () => {
  const w = app();
  for (const [url, score] of [
    [sample, 70],
    ['https://github.com', 0],
    ['https://paypal.com/login', 0],
    ['https://github.example/login', 25],
    ['http://account-verify.example', 30],
  ])
    assert.equal(w.analyzeURL(url).riskScore, score);
  for (const value of ['', 'xyz', 'ftp://example.com', 'javascript:alert(1)', 'bad domain'])
    assert.ok(w.analyzeURL(value).error);
  w.close();
});
test('CSV, email and review states', () => {
  const w = app(),
    el = (id) => w.document.getElementById(id);
  assert.equal(w.importURLs('label,url\r\nx,"https://example.com/a,b"'), 'https://example.com/a,b');
  assert.match(
    w.reviewEmail('From: a@example.org\nReply-To: b@example.com\nUrgent ' + sample),
    /differ.*urgency[\s\S]*High/,
  );
  el('bulk').value = [sample, 'https://github.com', 'oops', sample].join('\n');
  el('batchGo').click();
  assert.match(el('batchOut').textContent, /2 saved · 1 high · 1 invalid/);
  assert.equal(el('caseCount').textContent, '1');
  el('timeline').querySelector('button').click();
  w.document.querySelector('[data-decision="False positive"]').click();
  assert.equal(el('caseCount').textContent, '0');
  assert.equal(w.reportRows().length, 2);
  w.close();
});
test('local classifier learns distinct synthetic labels', () => {
  const w = app();
  const csv =
    'url,label\n' +
    Array.from(
      { length: 10 },
      (_, i) => 'https://demo' + i + '.example,benign\nhttp://login-' + i + '.example,phishing',
    ).join('\n');
  const model = w.trainModel(csv);
  assert.equal(w.prediction(w.analyzeURL('http://login-extra.example'), model), 'phishing-like');
  assert.equal(w.prediction(w.analyzeURL('https://docs.example'), model), 'benign-like');
  w.close();
});
test('QR image roundtrip and safe text handling', async () => {
  const w = app();
  const png = await require('qrcode').toBuffer(sample);
  const pixels = require('pngjs').PNG.sync.read(png);
  const qr = require('jsqr')(new Uint8ClampedArray(pixels.data), pixels.width, pixels.height);
  assert.equal(w.analyzeURL(qr.data).riskScore, 70);
  w.close();
});
test('bundled model and online check boundaries', async () => {
  const w = app();
  assert.equal(w.analyzeURL(sample).ml, 'Phishing-like pattern');
  assert.equal(w.analyzeURL('https://github.com').ml, 'No strong ML signal');
  assert.equal(w.analyzeURL('https://amazon.in/login').riskScore, 0);
  const { digest, validHost, publicAddress } = await import('../backend/intelligence.mjs');
  assert.equal(digest('https://example.org/#part'), digest('https://example.org/'));
  for (const host of ['localhost', 'example.test', '127.0.0.1', 'example.org:444'])
    assert.equal(validHost(host), false);
  for (const ip of ['127.0.0.1', '192.168.1.2', '169.254.169.254', '10.1.1.1', '::1'])
    assert.equal(publicAddress(ip), false);
  w.close();
});
test('sample preserves drafts, reviews persist and brief omits sensitive fields', () => {
  const w = app(),
    d = w.document;
  w.HTMLElement.prototype.scrollIntoView = () => {};
  const draft = d.getElementById('overviewUrlInput');
  draft.value = 'example.org';
  d.getElementById('trySample').click();
  assert.equal(draft.value, 'example.org');
  d.querySelector('.queueRow').click();
  d.getElementById('caseNote').value = 'confidential text';
  d.getElementById('caseStar').checked = true;
  d.querySelector('[data-save-case]').click();
  const rows = w.reportRows();
  assert.equal(rows[0].note, 'confidential text');
  assert.equal(rows[0].source, 'Sample');
  const summary = w.redactedBrief(rows);
  assert.match(summary, /Starred.*High/);
  assert.doesNotMatch(summary, /confidential|paypal-login|urgent-password-reset/i);
  w.close();
});

test('studio filters, theme persistence and accessible review drawer', () => {
  const studio = new JSDOM(fs.readFileSync('index.html', 'utf8'), {
    url: 'https://site.example/',
    runScripts: 'outside-only',
  }).window;
  studio.matchMedia = () => ({ matches: true });
  studio.HTMLElement.prototype.scrollIntoView = () => {};
  studio.HTMLDialogElement.prototype.showModal = function () {
    this.open = true;
  };
  studio.HTMLDialogElement.prototype.close = function () {
    this.open = false;
  };
  studio.eval(
    ['theme.js', 'model.js', 'script.js', 'workspace.js', 'studio.js']
      .map((f) => fs.readFileSync(f, 'utf8'))
      .join('\n'),
  );
  studio.document.dispatchEvent(new studio.Event('DOMContentLoaded'));
  const get = (id) => studio.document.getElementById(id);
  get('widgets').click();
  get('palette').value = 'oled';
  get('palette').dispatchEvent(new studio.Event('change'));
  assert.equal(studio.document.documentElement.dataset.theme, 'oled');
  get('dismiss').click();
  get('trySample').click();
  assert.equal(get('statsGrid').children.length, 6);
  assert.equal(get('statsGrid').children[4].querySelector('h2').textContent, '30');
  get('filters').click();
  get('level').value = 'Low';
  get('sheetBody').querySelector('button').click();
  assert.equal(get('historyTableBody').querySelector('[data-more]'), null);
  get('priorityRows').querySelector('button').click();
  assert.equal(studio.document.activeElement, get('modalCloseBtn'));
  get('modalCloseBtn').click();
  assert.equal(studio.document.querySelector('.app-layout').inert, false);
  studio.close();
});

test('appearance applies before first paint, follows system changes and resets independently', () => {
  const w = app(),
    d = w.document,
    theme = w.shieldAppearance;
  assert.equal(d.documentElement.dataset.theme, 'original');
  for (const mode of ['dark', 'light', 'original']) {
    const card = d.querySelector('[data-mode="' + mode + '"]');
    card.click();
    assert.equal(card.getAttribute('aria-pressed'), 'true');
    assert.equal(d.documentElement.dataset.theme, mode);
    assert.equal(d.querySelectorAll('[data-mode][aria-pressed=true]').length, 1);
  }
  theme.update({
    density: 'compact',
    glass: false,
    collapsed: true,
    motion: false,
    glow: 12,
    size: 'large',
    accent: '#00aaff',
    system: true,
  });
  const copy = new JSDOM('<html><head></head><body></body></html>', {
    url: 'https://site.example/',
    runScripts: 'outside-only',
  }).window;
  const key = 'phishshield.appearance.v1';
  copy.localStorage.setItem(key, w.localStorage.getItem(key));
  let change;
  const system = { matches: true, addEventListener: (_, fn) => (change = fn) };
  copy.matchMedia = () => system;
  copy.eval(fs.readFileSync('theme.js', 'utf8'));
  assert.equal(copy.document.documentElement.dataset.theme, 'dark');
  system.matches = false;
  change();
  assert.equal(copy.document.documentElement.dataset.theme, 'light');
  assert.equal(copy.shieldAppearance.snapshot().glow, 12);
  assert.equal(copy.document.documentElement.dataset.motion, 'false');
  assert.equal(copy.document.body.classList.contains('folded'), true);
  d.getElementById('defaults').click();
  assert.equal(theme.snapshot().system, false);
  assert.equal(theme.snapshot().glass, true);
  assert.equal(theme.snapshot().mode, 'original');
  copy.close();
  w.close();
});
