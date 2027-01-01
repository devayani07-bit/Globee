'use strict';
const byId = (id) => document.getElementById(id);
const modelKey = 'phishshield.model.v1';
let account = null;
function reportRows() {
  const days = Number(byId('period').value);
  return days ? state.scans.filter((s) => withinLastDays(s.createdAt, days)) : state.scans;
}

// RFC-style quoted fields, including escaped quotes and embedded newlines.
function csvRows(text) {
  const rows = [];
  let row = [],
    field = '',
    quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted && c === '"' && text[i + 1] === '"') {
      field += '"';
      i++;
    } else if (c === '"') quoted = !quoted;
    else if (!quoted && (c === ',' || c === '\n')) {
      row.push(field.trim());
      field = '';
      if (c === '\n') {
        if (row.some(Boolean)) rows.push(row);
        row = [];
      }
    } else field += c;
  }
  if (quoted) throw Error('Unclosed quote in CSV.');
  row.push(field.trim());
  if (row.some(Boolean)) rows.push(row);
  return rows;
}
async function readSmall(file) {
  if (!file || file.size > 1000000) throw Error('Select a file up to 1 MB.');
  return file.text();
}
function importURLs(text) {
  const rows = csvRows(text);
  const i = rows[0]?.findIndex((x) => /^(scanned )?url$/i.test(x)) ?? -1;
  if (i < 0 && rows.some((row) => row.length > 1))
    throw Error('Add a URL column header to multi-column CSV files.');
  return rows
    .slice(i < 0 ? 0 : 1)
    .map((r) => r[Math.max(i, 0)] || '')
    .join('\n');
}
function reviewEmail(text) {
  const flags = [];
  const domain = (key) =>
    text.match(new RegExp('^' + key + ':[^\\r\\n]*?@([a-z0-9.-]+)', 'im'))?.[1].toLowerCase();
  if (domain('from') && domain('reply-to') && domain('from') !== domain('reply-to'))
    flags.push('Sender and reply domains differ');
  if (/\b(urgent|immediately|suspended|final warning|act now)\b/i.test(text))
    flags.push('Pressure or urgency');
  if (/\b(otp|password|passcode|verification code|pin)\b/i.test(text))
    flags.push('Sensitive information mentioned');
  if (/gift card|wire transfer|bank details|unpaid invoice/i.test(text))
    flags.push('Payment request language');
  const links = [...new Set(text.match(/https?:\/\/[^\s<>"']+/gi) || [])];
  const results = links
    .slice(0, 25)
    .map((link) => analyzeURL(link.replace(/[.,;)]+$/, '')))
    .map((s) => s.error || s.hostname + ' · ' + s.riskLevel + ' ' + s.riskScore + '/100');
  return [
    flags.join(' · ') || 'No matching text signals. Sender authenticity is unverified.',
    results.length + ' of ' + links.length + ' unique links checked',
    ...results,
  ].join('\n');
}

// Bernoulli naive Bayes on the same boolean features used by the rule engine.
function trainModel(text) {
  const [head, ...rows] = csvRows(text);
  if (head?.join(',').toLowerCase() !== 'url,label' || rows.length > 5000)
    throw Error('Use url,label headers and up to 5,000 rows.');
  const groups = { benign: [], phishing: [] };
  const seen = new Set();
  for (const [url, label] of rows) {
    const s = analyzeURL(url);
    if (s.error || !['benign', 'phishing'].includes(label))
      throw Error('Invalid URL or label. Check the CSV.');
    if (seen.has(s.hostname)) throw Error('Use one example per hostname.');
    seen.add(s.hostname);
    groups[label].push(new Set(s.indicators.map((i) => i.id)));
  }
  const model = { n: rows.length };
  for (const [name, data] of Object.entries(groups)) {
    if (data.length < 10) throw Error('Provide at least 10 distinct hosts in each class.');
    model[name] = INDICATOR_DEFS.map(
      (d) => (1 + data.filter((row) => row.has(d.id)).length) / (2 + data.length),
    );
  }
  return model;
}
function prediction(scan, model) {
  const ids = new Set(scan.indicators.map((d) => d.id));
  const log = (name) =>
    INDICATOR_DEFS.reduce(
      (sum, d, i) => sum + Math.log(ids.has(d.id) ? model[name][i] : 1 - model[name][i]),
      0,
    );
  const gap = log('phishing') - log('benign');
  return Math.abs(gap) < 0.5 ? 'inconclusive' : gap > 0 ? 'phishing-like' : 'benign-like';
}
function currentModel() {
  try {
    return JSON.parse(localStorage.getItem(modelKey));
  } catch {
    return null;
  }
}
function scanActions(s, detail = false) {
  const model = currentModel();
  const id = escapeHtml(s.id);
  return `${evidence(s)}${model ? '<p>Experimental model · ' + prediction(s, model) + '</p>' : ''}
    <div class="flexrow">${detail ? ['Open', 'Resolved', 'False positive'].map((v) => `<button class="ghost" data-review="${id}" data-decision="${v}">${v}</button>`).join('') : `<button class="ghost" data-view-scan="${id}">Investigate</button>`}</div>
    ${detail ? '<p>Review · ' + escapeHtml(s.review || 'Open') + '</p>' + (s.events || []).map((e) => '<p>' + escapeHtml(formatDateTime(e.at) + ' · ' + e.action) + '</p>').join('') : ''}
    ${!detail && account ? `<div class="flexrow"><button class="ghost" data-quick-share="${id}">Share host & score with team</button><button class="ghost" data-open-team>Team results</button></div><output role="status"></output>` : ''}
    ${detail && account ? `<div class="flexrow"><button class="ghost" data-share="${id}">Share host & score with team</button>${account.intel ? `<button class="ghost" data-lookup="${id}">Send hostname to VirusTotal</button>` : ''}</div><output id="remoteResult"></output>` : ''}`;
}
function refreshWorkspace() {
  updateLocalPicker();
  const filter = byId('caseFilter').value;
  const flagged = state.scans.filter((s) => s.riskLevel !== 'Low' || s.review || s.starred || s.note);
  const open = flagged.filter((s) => !s.review || s.review === 'Open').length;
  byId('caseCount').textContent = open;
  byId('tipButton').classList.toggle('quiet', !open);
  const q = byId('caseQuery').value.trim().toLowerCase();
  const rows = flagged.filter(
    (s) =>
      (filter === 'Starred' ? s.starred : ['All', s.riskLevel, s.review || 'Open'].includes(filter)) &&
      [s.hostname, s.note].some((v) => v?.toLowerCase().includes(q)),
  );
  const order = byId('caseOrder').value;
  rows.sort(
    order === 'Priority first'
      ? priority
      : (a, b) => (order === 'Newest first' ? -1 : 1) * (Date.parse(a.createdAt) - Date.parse(b.createdAt)),
  );
  updateBrief(flagged, open);
  byId('timeline').innerHTML = rows.length
    ? rows
        .map(
          (s) => `<button class="incident" data-view-scan="${escapeHtml(s.id)}">
    <span class="risk-label ${s.riskLevel.toLowerCase()}">${s.riskLevel} · ${s.riskScore}</span>
    <span>${s.starred ? '★ ' : ''}${escapeHtml(s.hostname)}<small>${formatDateTime(s.createdAt)} · ${(s.indicators || []).length} signals</small></span>
    <span>${escapeHtml(s.review || 'Open')} ›</span></button>`,
        )
        .join('')
    : '<p>No matching incidents. Medium and high risk scans appear here automatically.</p>';
  byId('modelStatus').textContent = currentModel()
    ? 'Model active · ' + currentModel().n + ' training examples'
    : 'Built-in model active · 188,212 training examples. Optional custom model not loaded.';
  byId('dayInfo').textContent = '';
  byId('analyticsWeeklyChart')
    .querySelectorAll('.chart-column')
    .forEach((bar, i) => {
      bar.tabIndex = 0;
      bar.setAttribute('role', 'button');
      bar.setAttribute('aria-label', bar.textContent.trim() + ' ' + bar.querySelector('.chart-bar').title);
      bar.onclick = () => {
        const date = new Date();
        date.setDate(date.getDate() - 13 + i);
        const scans = state.scans.filter(
          (s) => new Date(s.createdAt).toDateString() === date.toDateString(),
        );
        byId('dayInfo').textContent =
          date.toLocaleDateString() +
          ' · ' +
          ['High', 'Medium', 'Low']
            .map((v) => v + ' ' + scans.filter((s) => s.riskLevel === v).length)
            .join(' · ');
      };
      bar.onkeydown = (e) => {
        if (['Enter', ' '].includes(e.key)) {
          e.preventDefault();
          bar.click();
        }
      };
    });
}
async function decodeImage(file) {
  if (!file || !['image/png', 'image/jpeg'].includes(file.type) || file.size > 5000000)
    throw Error('Select a PNG or JPEG up to 5 MB.');
  const bitmap = await createImageBitmap(file);
  try {
    if ('BarcodeDetector' in window && (await BarcodeDetector.getSupportedFormats()).includes('qr_code')) {
      const [qr] = await new BarcodeDetector({ formats: ['qr_code'] }).detect(bitmap);
      if (qr) return qr.rawValue;
    }
    if (!window.jsQR) throw Error('QR decoder unavailable. Reload with an internet connection.');
    const canvas = document.createElement('canvas');
    const scale = Math.min(1, 1800 / Math.max(bitmap.width, bitmap.height));
    canvas.width = bitmap.width * scale;
    canvas.height = bitmap.height * scale;
    const ctx = canvas.getContext('2d');
    ctx.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
    const pixels = ctx.getImageData(0, 0, canvas.width, canvas.height);
    const code = window.jsQR(pixels.data, pixels.width, pixels.height);
    if (!code) throw Error('No QR code detected. Try a sharper crop.');
    return code.data;
  } finally {
    bitmap.close();
  }
}
function bind(id, event, out, fn) {
  byId(id).addEventListener(event, async (e) => {
    try {
      await fn(e.target);
    } catch (error) {
      byId(out).textContent = error.message;
    }
  });
}
document.addEventListener('DOMContentLoaded', () => {
  byId('period').onchange = renderReportPreview;
  byId('printReport').onclick = () => {
    renderReportPreview();
    window.print();
  };
  byId('caseFilter').onchange = refreshWorkspace;
  window.addEventListener('storage', (e) => {
    if (e.key === STORAGE_KEYS.scans) {
      closeScanModal();
      renderAll();
    }
  });
  bind('csvFile', 'change', 'batchOut', async (input) => {
    byId('bulk').value = '';
    byId('bulk').value = importURLs(await readSmall(input.files[0]));
    byId('batchOut').textContent = 'List ready. Review it, then select Scan list.';
  });
  bind('batchGo', 'click', 'batchOut', () => {
    const lines = [
      ...new Set(
        byId('bulk')
          .value.split(/\r?\n/)
          .map((s) => s.trim())
          .filter(Boolean),
      ),
    ];
    if (!lines.length || lines.length > 200) throw Error('Enter 1–200 distinct URLs.');
    const results = lines.map(analyzeURL);
    const valid = results.filter((s) => !s.error);
    valid.forEach((s) => (s.source = 'Bulk'));
    if (valid.length && persistScans([...valid, ...loadScans()]) === false)
      throw Error('Insufficient storage. Batch not saved.');
    renderAll();
    const high = valid.filter((s) => s.riskLevel === 'High').length;
    byId('batchOut').textContent = [
      valid.length + ' saved · ' + high + ' high · ' + (lines.length - valid.length) + ' invalid',
      ...results.map(
        (s, i) => i + 1 + '. ' + (s.error || s.hostname + ' · ' + s.riskLevel + ' ' + s.riskScore + '/100'),
      ),
    ].join('\n');
    if (high) showToast(high + ' high-risk scans need review', 'error');
  });
  bind('qrFile', 'change', 'qrOut', async (input) => {
    byId('qrResult').replaceChildren();
    byId('qrOut').textContent = 'Reading image…';
    const value = await decodeImage(input.files[0]);
    if (!/^https?:\/\//i.test(value)) throw Error('QR has no explicit HTTP or HTTPS URL.');
    byId('qrOut').textContent = '';
    runScan(value, byId('qrResult'), true, input);
  });
  byId('mailGo').onclick = () => {
    byId('mailOut').textContent = byId('mail').value.trim()
      ? reviewEmail(byId('mail').value)
      : 'Paste a message first.';
  };
  bind('train', 'change', 'modelStatus', async (input) => {
    const model = trainModel(await readSmall(input.files[0]));
    localStorage.setItem(modelKey, JSON.stringify(model));
    refreshWorkspace();
  });
  byId('forget').onclick = () => {
    localStorage.removeItem(modelKey);
    byId('train').value = '';
    refreshWorkspace();
  };
  document.addEventListener('click', (e) => {
    const b = e.target.closest('[data-review]');
    if (!b) return;
    const scans = loadScans(),
      s = scans.find((s) => s.id === b.dataset.review);
    if (!s) return;
    s.review = b.dataset.decision;
    s.events = [{ at: new Date().toISOString(), action: s.review }, ...(s.events || [])].slice(0, 50);
    if (persistScans(scans) === false) return;
    renderAll();
    openScanModal(s.id);
  });
  if (document.querySelector('meta[name="team-server"]')) {
    const openTeam = () => {
      byId('refreshTeam')?.click();
      showPage('cases');
      byId('team').scrollIntoView({ block: 'start' });
      closeMobileSidebar();
    };
    byId('teamShortcut').href = '#team';
    byId('teamShortcut').onclick = openTeam;
    startTeam().then(() => {
      if (['#team', '#register'].includes(location.hash)) openTeam();
    });
  }
});

// Same-origin team mode is enabled only by the Node server.
async function api(path, body, method = body ? 'POST' : 'GET') {
  const response = await fetch('/api/' + path, {
    signal: AbortSignal.timeout(30000),
    method,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = Error(data.error || 'Service unavailable. Try again shortly.');
    error.status = response.status;
    throw error;
  }
  return data;
}
function reflectSession() {
  const name = account?.name || 'Guest';

  document.querySelector('.profile-info h4').textContent = name;
  document.querySelector('.profile-info p').textContent = account
    ? 'Team · ' + account.role
    : 'Local workspace';
  document
    .querySelectorAll('.avatar, .top-avatar')
    .forEach((el) => (el.textContent = name[0].toUpperCase()));
  window.syncStudio?.();
  const banner = byId('signedIn');
  banner.hidden = !account;
  if (account) {
    byId('identity').textContent = 'Signed in as ' + name + ' · ' + account.role;
    byId('openShared').onclick = () => byId('teamShortcut').click();
    byId('exitTeam').onclick = () => byId('logout').click();
  }
}
async function startTeam(afterLogin = false) {
  const team = byId('team');
  try {
    account = await api('me');
  } catch (err) {
    if (afterLogin)
      throw Error(
        err.status === 401
          ? 'Session not saved. Allow cookies for this site, then sign in with a fresh code.'
          : 'Could not verify your session. Refresh before trying again.',
      );
    account = null;
    if (err.status !== 401) showToast('Unable to check team session. Please refresh.', 'error');
  }
  reflectSession();
  byId('teamShortcut').querySelector('span').textContent = account ? 'Team workspace' : 'Team sign-in';
  team.innerHTML = '<h3>Team workspace</h3><output id="teamMsg"></output>';
  if (!account) {
    team.insertAdjacentHTML(
      'beforeend',
      `<p>First visit? Create your PhishShield account before signing in. Your Render and GitHub logins are separate.</p>
      <details id="enrollment" style="width:100%"><summary style="cursor:pointer;color:var(--text);font-weight:700">Create account with invitation</summary>
      <p>Step 1 of 2 · Enter your private invitation code. You will need an authenticator app.</p>
      <input type="password" id="invite" aria-label="Invitation code" autocomplete="off" placeholder="Invitation code">
      <button class="primary-btn" style="margin-top:12px" id="enroll">Set up authenticator</button>
      <output role="alert" id="inviteFeedback"></output></details>
      <div id="setup" hidden><p>Step 2 of 2 · Scan this private QR code in your authenticator app. Complete registration within five minutes. Do not share this QR code or key.</p><img width="240" height="240" style="max-width:100%;height:auto" alt="Private authenticator setup QR" id="authQR"><details><summary>Use manual setup key</summary><output id="manualKey"></output></details><button id="cancelSetup" class="ghost">Back to sign in</button></div>
      <div id="loginPanel" style="width:100%"><p id="loginHint">Already registered? Sign in with your PhishShield credentials.</p>
      <form id="login"><label>Username<input name="name" autocomplete="username" pattern="[a-z0-9_\\-]{3,32}" required></label>
      <label>Password · 12–128 characters<input type="password" name="password" autocomplete="current-password" required minlength="12" maxlength="128"></label>
      <label>Authenticator code<input name="code" inputmode="numeric" autocomplete="one-time-code" required pattern="[0-9]{6}"></label>
      <button class="primary-btn">Sign in</button><output id="loginFeedback" role="status" aria-live="polite"></output></form></div>
`,
    );
    window.decorateLogin?.();
    let register = false;
    const enrollment = byId('enrollment');
    const syncPanel = () => {
      byId('loginPanel').hidden = enrollment.open && !register;
    };
    enrollment.ontoggle = syncPanel;
    if (location.hash === '#register') enrollment.open = true;
    syncPanel();
    bind('enroll', 'click', 'inviteFeedback', async (button) => {
      const invite = byId('invite').value.trim();
      if (!invite) throw Error('Enter your invitation code first.');
      button.disabled = true;
      byId('inviteFeedback').textContent = 'Preparing your QR code…';
      let response;
      try {
        response = await api('enroll', { invite });
      } finally {
        button.disabled = false;
      }
      const { secret, qr } = response;
      byId('invite').value = '';
      byId('inviteFeedback').textContent = '';
      byId('teamMsg').textContent = '';
      byId('login').reset();
      byId('loginFeedback').textContent = '';
      byId('loginHint').textContent =
        'Choose a new username (3–32 lowercase letters, numbers, underscores or hyphens) and password. Enter the six digits from the QR code you just scanned, then select Create account.';
      byId('authQR').src = qr;
      byId('manualKey').textContent = secret;
      byId('enrollment').hidden = true;
      byId('setup').hidden = false;
      const setup = byId('setup');
      const timer = setTimeout(() => {
        if (!setup.isConnected) return;
        register = false;
        setup.hidden = true;
        byId('authQR').removeAttribute('src');
        byId('manualKey').textContent = '';
        byId('login').reset();
        enrollment.hidden = false;
        enrollment.open = true;
        syncPanel();
        byId('inviteFeedback').textContent =
          'Setup expired. Enter the invitation again and scan the new QR code.';
        byId('loginHint').textContent = 'Already registered? Sign in with your PhishShield credentials.';
        byId('login').querySelector('button').textContent = 'Sign in';
        byId('login').elements.password.autocomplete = 'current-password';
        enrollment.scrollIntoView({ block: 'center' });
      }, 300000);
      byId('cancelSetup').onclick = () => {
        clearTimeout(timer);
        history.replaceState(null, '', '#team');
        startTeam();
      };
      register = true;
      syncPanel();
      setup.scrollIntoView({ block: 'start' });
      byId('login').querySelector('button').textContent = 'Create account';
      byId('login').elements.password.autocomplete = 'new-password';
    });
    byId('login').onsubmit = async (e) => {
      e.preventDefault();
      const submit = e.target.querySelector('button');
      const feedback = byId('loginFeedback');
      if (submit.disabled) return;
      submit.disabled = true;
      feedback.textContent = register ? 'Creating your account…' : 'Checking your sign-in…';
      try {
        const result = await api('login', { ...Object.fromEntries(new FormData(e.target)), register });
        if (!result.ok) throw Error('Unexpected response. Please refresh and try again.');
        await startTeam(true);
        history.replaceState(null, '', location.pathname + location.search);
        showPage('overview');
        window.scrollTo(0, 0);
        byId('identity').focus({ preventScroll: true });
        showToast(register ? 'Account created. You are signed in.' : 'Signed in successfully.', 'success');
      } catch (err) {
        feedback.textContent =
          err.status === 400 && !register
            ? 'Sign-in failed. New here? Choose Create account with invitation above. Otherwise check your username, password and a fresh authenticator code.'
            : err.message;
        e.target.elements.code.value = '';
        feedback.scrollIntoView({ block: 'nearest' });
      } finally {
        submit.disabled = false;
      }
    };
    return;
  }
  byId('teamMsg').textContent =
    account.name + ' · ' + account.role + (account.intel ? ' · VirusTotal available' : '');
  team.insertAdjacentHTML(
    'beforeend',
    `
    <div class="flexrow teamToolbar">
      <button id="refreshTeam" class="ghost">Refresh results</button>
      <button id="logout" class="ghost">Sign out</button>
    </div>
    <button id="latestShared" class="ghost" hidden></button>
    <section class="teamScan">
      <h3>Scan &amp; share</h3>
      <p>Analysis runs here. Your team receives the hostname and score with your username, time and a scan reference. Paths, query strings and private notes stay on this device.</p>
      <form id="teamForm"><input aria-label="Team URL" id="teamUrl" maxlength="4096" required autocomplete="off" placeholder="Paste a link or domain"><button class="primary-btn">Scan &amp; share</button></form>
      <div class="flexrow" id="localPicker"><select id="localChoice" aria-label="Choose local result"></select><button class="ghost" id="shareExisting">Share selected scan</button></div>
      <output id="submitted" role="status"></output>
    </section>
    <div id="teamTotals"></div>
    <div class="flexrow teamToolbar"><h3>Shared results</h3>
      <input id="findShared" type="search" aria-label="Search shared results" placeholder="Domain or reporter">
      <select id="sharedFilter" aria-label="Filter shared cases"><option>All</option><option>Open</option><option>High</option><option>Medium</option><option>Low</option><option>Resolved</option><option>False positive</option></select>
    </div>
    <p id="teamScope"></p><output id="syncStatus" role="status">Loading shared results…</output>
    <div id="shared"></div><output id="auditLog"></output>`,
  );
  const refreshButton = byId('refreshTeam'),
    submitted = byId('submitted'),
    sync = byId('syncStatus');
  const search = byId('findShared'),
    filter = byId('sharedFilter'),
    choice = byId('localChoice');
  let rows = [],
    known = null,
    version = 0;
  function draw() {
    const q = search.value.trim().toLowerCase();
    const list = rows.filter(
      (row) =>
        [row.host, row.owner].some((v) => v.toLowerCase().includes(q)) &&
        ['All', row.status, row.level].includes(filter.value),
    );
    byId('shared').innerHTML =
      list
        .map(
          (row) => `
      <article class="sharedResult">
        <div><strong>${escapeHtml(row.host)}</strong>
        <p>${escapeHtml(row.owner)} · ${formatDateTime(row.at)}</p></div>
        <span class="risk-label ${row.level.toLowerCase()}">${row.level} risk · ${row.score}/100</span>
        <div><strong>${escapeHtml(row.status)}</strong>
          ${row.reviewer ? '<p>Reviewed by ' + escapeHtml(row.reviewer) + (row.reviewedAt ? ' · ' + formatDateTime(row.reviewedAt) : '') + '</p>' : ''}
        </div>
        ${
          account.role === 'user'
            ? ''
            : '<div class="flexrow">' +
              ['Resolved', 'False positive', 'Open']
                .filter((v) => row.status !== v)
                .map((v) => `<button class="ghost" data-case="${row._id}" data-value="${v}">${v}</button>`)
                .join('') +
              '</div>'
        }
      </article>`,
        )
        .join('') ||
      '<p class="teamEmpty">' +
        (rows.length
          ? 'No results match these filters.'
          : 'No shared results yet. Scan a link above or share a result from this browser.') +
        '</p>';
  }
  search.oninput = filter.onchange = draw;
  byId('latestShared').onclick = () => {
    search.value = '';
    filter.value = 'All';
    draw();
    search.focus({ preventScroll: true });
    search.closest('.teamToolbar').scrollIntoView({ block: 'start' });
  };
  function showError(error) {
    if (!refreshButton.isConnected) return;
    if (error.status === 401) {
      clearInterval(watch);
      window.teamRecords = undefined;
      account = null;
      reflectSession();
      team.innerHTML =
        '<h3>Session expired</h3><p>Sign in again to view team results.</p><button id="reauth" class="primary-btn">Sign in</button>';
      byId('teamShortcut').querySelector('span').textContent = 'Team sign-in';
      byId('reauth').onclick = () => startTeam();
    } else {
      sync.textContent = 'Could not update results. ' + error.message + ' Try Refresh results.';
      byId('teamSummary').textContent = 'Team sync paused. Open Team results to retry.';
    }
  }
  async function refresh() {
    const request = ++version;
    try {
      const data = await api('cases?view=workspace');
      if (request !== version || !refreshButton.isConnected) return;
      const { counts: c, recent } = data;
      if (known && recent.some((r) => !known.has(r._id)))
        showToast('New shared case in Team workspace', 'info');
      rows = recent;
      window.teamRecords = rows;
      known = new Set(rows.map((r) => r._id));
      window.syncStudio?.();
      byId('teamSummary').textContent = c.total
        ? c.total +
          ' shared · ' +
          c.open +
          ' open · Latest: ' +
          rows[0].host +
          ' · ' +
          rows[0].score +
          '/100'
        : 'No shared cases yet. Use Team results to scan & share.';
      const latest = byId('latestShared');
      latest.hidden = !rows.length;
      if (rows.length) {
        const r = rows[0];
        latest.innerHTML =
          '<span><small>Latest result</small><strong>' +
          escapeHtml(r.host) +
          '</strong></span><span class="risk-label ' +
          r.level.toLowerCase() +
          '">' +
          r.level +
          ' risk · ' +
          r.score +
          '/100</span><span>' +
          escapeHtml(r.status) +
          '</span><span>All results ↓</span>';
      }
      byId('teamTotals').innerHTML = [
        ['Shared', c.total],
        ['Open', c.open],
        ['High risk', c.high],
        ['Resolved', c.resolved],
        ['False positives', c.dismissed],
      ]
        .map(([label, n]) => '<div>' + label + '<strong>' + n + '</strong></div>')
        .join('');
      byId('teamScope').textContent =
        (data.scope === 'own'
          ? 'Your submissions only. Analysts and admins can review all cases.'
          : 'All team submissions.') +
        ' Showing latest ' +
        rows.length +
        ' of ' +
        c.total +
        '. Team risk thresholds are 30 for Medium and 60 for High. Scores are reported by the scanning device.';
      sync.textContent = 'Synced · ' + new Date().toLocaleTimeString();
      draw();
      if (account.role === 'admin') {
        const log = await api('audit');
        if (request === version && refreshButton.isConnected)
          byId('auditLog').textContent =
            'Audit log\n' +
            log.map((e) => formatDateTime(e.at) + ' · ' + e.actor + ' · ' + e.event).join('\n');
      }
    } catch (err) {
      if (request === version) showError(err);
    }
  }
  refreshButton.onclick = refresh;
  const watch = setInterval(() => {
    if (!refreshButton.isConnected) clearInterval(watch);
    else if (!document.hidden) refresh();
  }, 30000);
  byId('logout').onclick = async () => {
    try {
      await api('logout', {});
      history.replaceState(null, '', location.pathname + '#team');
      location.reload();
    } catch (err) {
      showError(err);
    }
  };
  async function submit(scan) {
    if (!scan || scan.error) {
      submitted.textContent = scan?.error || 'Choose a scan first.';
      return;
    }
    const buttons = [byId('shareExisting'), byId('teamForm').querySelector('button')];
    buttons.forEach((b) => (b.disabled = true));
    const text = scan.hostname + ' · ' + scan.riskScore + '/100 · ';
    submitted.textContent = text + 'Saving…';
    try {
      const { record, duplicate } = await shareScan(scan);
      submitted.textContent =
        text +
        record.level +
        ' risk · ' +
        (duplicate ? 'Already shared' : 'Saved to team') +
        ' · ' +
        record.status +
        '\n' +
        reportFacts(scan).Recommendation;
      search.value = '';
      filter.value = 'All';
      await refresh();
      if (submitted.isConnected) submitted.scrollIntoView({ block: 'nearest' });
    } catch (err) {
      submitted.textContent = text + 'Sharing failed. ' + err.message;
      if (err.status === 401) showError(err);
    } finally {
      buttons.forEach((b) => (b.disabled = false));
    }
  }
  byId('teamForm').onsubmit = (e) => {
    e.preventDefault();
    const scan = analyzeURL(byId('teamUrl').value);
    if (!scan.error) {
      scan.source = 'URL';
      addScan(scan);
      renderAll();
      byId('teamUrl').value = '';
    }
    submit(scan);
  };
  byId('shareExisting').onclick = () => submit(state.scans.find((s) => s.id === choice.value));
  updateLocalPicker();
  byId('shared').onclick = async (e) => {
    const id = e.target.dataset.case;
    if (!id) return;
    try {
      e.target.disabled = true;
      await api('cases/' + id, { status: e.target.dataset.value }, 'PATCH');
      await refresh();
    } catch (err) {
      showError(err);
    } finally {
      e.target.disabled = false;
    }
  };
  refresh();
}
function updateLocalPicker() {
  const choice = byId('localChoice');
  if (!choice) return;
  const last = choice.value;
  byId('localPicker').hidden = !state.scans.length;
  choice.replaceChildren(
    ...state.scans
      .slice(0, 100)
      .map(
        (s) => new Option(s.hostname + ' · ' + s.riskScore + '/100 · ' + formatDateTime(s.createdAt), s.id),
      ),
  );
  if ([...choice.options].some((o) => o.value === last)) choice.value = last;
}
async function shareScan(s) {
  return api('cases', { host: s.hostname, score: s.riskScore, ref: s.id });
}
document.addEventListener('click', async (e) => {
  if (e.target.closest('[data-open-team]')) {
    byId('teamShortcut').click();
    return;
  }
  const { quickShare, share = quickShare, lookup } = e.target.dataset || {};
  if (!account || !(share || lookup)) return;
  const s = state.scans.find((x) => x.id === (share || lookup)),
    out = e.target.closest('.flexrow')?.nextElementSibling;
  if (!s || !out) return;
  e.target.disabled = true;
  out.textContent = 'Requesting…';
  try {
    if (share) {
      const result = await shareScan(s);
      out.textContent = result.duplicate ? 'Already shared with your team.' : 'Shared with your team.';
      byId('refreshTeam').click();
      return;
    }
    const d = await api('reputation', { host: s.hostname });
    const date = (v) => (v ? formatDateTime(v * 1000) : 'unknown');
    out.textContent = [
      'VirusTotal · last reported domain data',
      'Domain age in days: ' + (d.age ?? 'unknown'),
      'Malicious: ' + (d.malicious ?? 'unknown') + ' · Suspicious: ' + (d.suspicious ?? 'unknown'),
      'Analysis: ' + date(d.checked),
      'Certificate: ' + d.certificate + ' · expiry: ' + (d.expiry || 'unknown'),
      'Certificate observed: ' + date(d.certObserved),
      'Historical data only. No live TLS connection or ownership verification.',
    ].join('\n');
  } catch (err) {
    out.textContent = err.message;
  } finally {
    e.target.disabled = false;
  }
});

// The classifier is a second opinion. Keep the inspectable rule score intact.
function modelSignal(value) {
  if (typeof PHI_MODEL === 'undefined') return 'Unavailable';
  const u = new URL(value);
  const h = u.hostname.replace(/^www\./, ''),
    path = u.pathname;
  const words = /login|verify|account|signin|password|secure|wallet|billing/i;
  const x = [
    Math.log1p(h.length),
    Math.min(6, h.split('.').length - 1),
    Math.min(5, h.split('-').length - 1),
    Math.min(8, h.replace(/\D/g, '').length),
    h.includes('xn--'),
    words.test(h),
    path.includes('..'),
    path.includes('@'),
    words.test(path),
    Math.min(6, path.split('%').length - 1),
    /^[\d.]+$/.test(h),
    /\.(com|org|net|edu|gov)$/.test(h),
    Math.min(4, (h.match(/[0-9][a-z]|[a-z][0-9]/g) || []).length),
    /\.(blogspot|pages|github|weebly|webflow|wixsite|wordpress|firebaseapp|workers)\./.test(h),
  ];
  const logit = x.reduce(
    (a, v, i) => a + v * (i === 8 ? Math.min(0.8, PHI_MODEL.weights[i]) : PHI_MODEL.weights[i]),
    PHI_MODEL.bias,
  );
  return logit >= 0 ? 'Phishing-like pattern' : 'No strong ML signal';
}
function reportFacts(s) {
  const intel = s.intel,
    unknown = intel ? 'Unavailable' : 'Not checked';
  return {
    'Brand impersonation': s.indicators.some((i) => i.id === 'brandAction')
      ? 'Possible match'
      : 'No rule match',
    'ML assessment': s.ml || 'Not evaluated',
    'Domain age': intel?.days != null ? intel.days + ' days · ' + intel.root : unknown,
    'TLS certificate': intel?.tls
      ? intel.tls.status + (intel.tls.expires ? ' · ' + intel.tls.expires : '')
      : unknown,
    'Phishing feed': intel?.match == null ? unknown : intel.match ? 'Exact match' : 'No exact match',
    Recommendation:
      intel?.match || s.riskLevel === 'High'
        ? 'Avoid opening this link. Verify through the official site.'
        : s.riskLevel === 'Medium' ||
            (intel?.tls && intel.tls.status !== 'Valid') ||
            s.ml === 'Phishing-like pattern'
          ? 'Verify the destination before sharing information.'
          : 'Low risk does not guarantee safety.',
  };
}
function evidence(s) {
  const data = reportFacts(s);
  const rows = Object.entries(data)
    .map(([k, v]) => `<div><dt>${k}</dt><dd>${escapeHtml(v)}</dd></div>`)
    .join('');
  const live = document.querySelector('meta[name="team-server"]');
  const action = live
    ? `<button class="ghost" data-inspect="${escapeHtml(s.id)}">Check domain, TLS &amp; feed</button>
    <small>Sends the hostname and a URL fingerprint to PhishShield. Checks the registry and a TLS connection on port 443. Only use for public domains.</small>`
    : '<a class="ghost" href="https://phishshield-team.onrender.com/" rel="noreferrer">Open full scanner for online checks</a>';
  return `<div class="evidence" data-evidence="${escapeHtml(s.id)}"><p>${escapeHtml(data.Recommendation)}</p><details><summary>Technical details</summary><dl>${rows}</dl></details>
    ${s.intel ? '<small>Checked ' + escapeHtml(formatDateTime(s.intel.at)) + ' · Phishing.Database active list · A missing match does not prove safety.</small>' : ''}
    ${action}<output aria-live="polite"></output></div>`;
}
document.addEventListener('click', async (e) => {
  const b = e.target.closest('[data-inspect]');
  if (!b) return;
  const id = b.dataset.inspect,
    out = b.parentElement.querySelector('output');
  const scan = state.scans.find((s) => s.id === id);
  if (!scan) {
    out.textContent = 'Scan again to continue.';
    return;
  }
  const u = new URL(scan.scannedURL);
  if (u.port || u.username || u.password) {
    out.textContent = 'Use a public domain with no credentials or custom port.';
    return;
  }
  b.disabled = true;
  out.textContent = 'Checking registry, certificate and feed…';
  try {
    u.hash = '';
    const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(u.href));
    const hash = Array.from(new Uint8Array(bytes), (n) => n.toString(16).padStart(2, '0')).join('');
    const intel = await api('inspect', { host: u.hostname, hash });
    const scans = loadScans(),
      record = scans.find((s) => s.id === id);
    if (!record) return;
    record.intel = intel;
    if (intel.match) {
      record.riskLevel = 'High';
      record.riskScore = 100;
      record.review = 'Open';
      if (!record.indicators.some((i) => i.id === 'feed'))
        record.indicators.push({
          id: 'feed',
          label: 'Exact phishing feed match',
          weight: 100,
          icon: 'shield-alert',
          detail: 'The active feed matched the normalized URL. Score capped at 100.',
        });
      showToast('Phishing feed match. Avoid this link.', 'error');
    }
    if (persistScans(scans) === false) return;
    renderAll();
    document.querySelectorAll('[data-evidence]').forEach((panel) => {
      if (panel.dataset.evidence !== id) return;
      const parent = panel.closest('#overviewScanResult,#scannerPageResult,#qrResult');
      if (parent) renderScanOutcome(parent, record, { detailed: parent.id !== 'overviewScanResult' });
      else if (panel.closest('#modalContent')) openScanModal(id);
    });
  } catch (err) {
    out.textContent = err.message;
  } finally {
    b.disabled = false;
  }
});

// Local investigation desk. No notes or source URLs are sent to the team API.
function priority(a, b) {
  return (
    Number(!!b.starred) - Number(!!a.starred) ||
    b.riskScore - a.riskScore ||
    Date.parse(b.createdAt) - Date.parse(a.createdAt)
  );
}
function updateBrief(flagged, open) {
  const todo = flagged.filter((s) => !s.review || s.review === 'Open').sort(priority);
  const high = todo.filter((s) => s.riskLevel === 'High').length;
  const domains = new Set(todo.map((s) => s.hostname)).size;
  byId('dailyBrief').textContent = open
    ? open +
      ' open ' +
      (open === 1 ? 'case' : 'cases') +
      ' · ' +
      high +
      ' high risk · ' +
      domains +
      (domains === 1 ? ' domain' : ' domains')
    : 'No open cases. Check a link or review previous scans.';
  byId('priorityRows').innerHTML = todo.length
    ? todo
        .slice(0, 4)
        .map(
          (s) => `<button class="queueRow" data-view-scan="${escapeHtml(s.id)}">
    <span class="signal ${s.riskLevel.toLowerCase()}">${s.riskScore}</span><span>${s.starred ? '★ ' : ''}${escapeHtml(s.hostname)}<small>${s.source === 'Sample' ? 'Sample · ' : ''}${escapeHtml(s.indicators?.[0]?.label || 'Manual review')}</small></span><span>${s.riskLevel} risk</span><span>Review →</span></button>`,
        )
        .join('')
    : '<div class="clearQueue"><span>✓</span><div><strong>Queue clear</strong><p>Flagged links and starred scans will appear here.</p></div><button id="runExample">Scan a sample →</button></div>';
  byId('overviewAnalytics').hidden = !state.scans.length;
  byId('briefExport').disabled = !todo.length;
}
function caseEditor(s) {
  const prior = state.scans
    .filter((v) => v.hostname === s.hostname && v.createdAt < s.createdAt)
    .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt))[0];
  const delta = prior ? s.riskScore - prior.riskScore : 0;
  const fresh = (s.indicators || []).filter((i) => !prior?.indicators?.some((j) => i.id === j.id));
  return `<section class="caseEditor"><strong>Domain history</strong><p>${prior ? escapeHtml(formatDateTime(prior.createdAt)) + ' · Previous score ' + prior.riskScore + '/100 · Change ' + (delta > 0 ? '+' : '') + delta : 'First scan of this domain on this device.'}</p>
  ${prior && fresh.length ? '<p>New signals · ' + fresh.map((i) => escapeHtml(i.label)).join(', ') + '</p>' : ''}
  <label for="caseNote">Analyst note · local only</label><textarea id="caseNote" rows="3" maxlength="1000" placeholder="Record what you checked and what to do next.">${escapeHtml(s.note || '')}</textarea>
  <div class="flexrow"><label><input type="checkbox" id="caseStar" ${s.starred ? 'checked' : ''}> Star for priority</label><button class="ghost" data-save-case="${escapeHtml(s.id)}">Save review</button></div>
  <output id="savedReview"></output></section>`;
}
function redactedBrief(scans) {
  const rows = scans
    .filter(
      (s) =>
        (s.riskLevel !== 'Low' || s.starred || s.note || s.review) && (!s.review || s.review === 'Open'),
    )
    .sort(priority);
  return [
    'PHISHSHIELD  /  OPEN CASES',
    new Date().toLocaleString(),
    rows.length + ' open · URLs, identities and analyst notes excluded',
    '',
    ...rows.map((s, i) =>
      [
        'Case ' +
          (i + 1) +
          (s.starred ? ' · Starred' : '') +
          ' · ' +
          s.riskLevel +
          ' · ' +
          s.riskScore +
          '/100',
        (s.indicators || []).map((v) => v.label).join(', ') || 'Manual review',
        reportFacts(s).Recommendation,
        '',
      ].join('\n'),
    ),
  ].join('\n');
}
document.addEventListener('DOMContentLoaded', () => {
  byId('caseQuery').oninput = refreshWorkspace;
  byId('caseOrder').onchange = refreshWorkspace;
  byId('briefExport').onclick = () =>
    downloadBlob(redactedBrief(state.scans), 'PhishShield-Open-Cases.txt', 'text/plain;charset=utf-8');
  document.addEventListener('click', (e) => {
    const b = e.target.closest('button');
    if (!b) return;
    if (b.id === 'trySample' || b.id === 'runExample') {
      document.querySelector('.quickScan').open = true;
      runScan(
        document.querySelector('.sample-chip.high').dataset.sample,
        byId('overviewScanResult'),
        true,
        null,
        'Sample',
      );
      byId('overviewScanResult').scrollIntoView({ block: 'nearest' });
    }
    if (b.dataset.tool) {
      showPage(({qrFile:'qr',mail:'email'})[b.dataset.tool] || 'lab');
      const field = byId(b.dataset.tool);
      field.focus();
      field.scrollIntoView({ block: 'center' });
    }
    if (b.dataset.saveCase) {
      const scans = loadScans(),
        s = scans.find((v) => v.id === b.dataset.saveCase);
      if (!s) return;
      s.note = byId('caseNote').value.trim();
      s.starred = byId('caseStar').checked;
      s.events = [
        { at: new Date().toISOString(), action: 'Review saved locally' },
        ...(s.events || []),
      ].slice(0, 50);
      if (persistScans(scans) === false) return;
      renderAll();
      byId('savedReview').textContent = 'Saved on this device.';
    }
  });
  const dialog = byId('commands'),
    field = byId('findInput'),
    matches = byId('matches');
  const search = () => {
    const q = field.value.trim().toLowerCase();
    const pages = Object.entries(PAGE_LABELS).filter(([, label]) => label.toLowerCase().includes(q));
    const scans = state.scans.filter((s) => s.hostname?.toLowerCase().includes(q)).slice(0, 6);
    matches.innerHTML =
      pages
        .map(([id, label]) => `<button data-destination="${id}">${label}<small>Page ↗</small></button>`)
        .join('') +
        scans
          .map(
            (s) =>
              `<button data-hit="${escapeHtml(s.id)}">${escapeHtml(s.hostname)}<small>${s.riskLevel} · ${s.riskScore}/100</small></button>`,
          )
          .join('') || '<p>No matching pages or domains</p>';
  };
  byId('findCommand').onclick = () => {
    field.value = '';
    search();
    dialog.showModal();
    field.focus();
  };
  field.oninput = search;
  byId('closeFind').onclick = () => dialog.close();
  matches.onclick = (e) => {
    const b = e.target.closest('button');
    if (!b) return;
    dialog.close();
    if (b.dataset.hit) openScanModal(b.dataset.hit);
    else showPage(b.dataset.destination);
  };
  document.addEventListener('keydown', (e) => {
    if (
      (e.ctrlKey || e.metaKey) &&
      e.key.toLowerCase() === 'k' &&
      !byId('modalOverlay').classList.contains('visible')
    ) {
      e.preventDefault();
      if (!dialog.open) byId('findCommand').click();
    }
    if (!dialog.open) return;
    const buttons = [...matches.querySelectorAll('button')],
      i = buttons.indexOf(document.activeElement);
    if (e.key === 'Enter' && document.activeElement === field) {
      e.preventDefault();
      buttons[0]?.click();
    }
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      (buttons[i + (e.key === 'ArrowDown' ? 1 : -1)] || field).focus();
    }
  });
});
