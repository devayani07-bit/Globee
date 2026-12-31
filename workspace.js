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
  const advice =
    s.riskLevel === 'High'
      ? 'Avoid opening this link. Verify through the official site.'
      : s.riskLevel === 'Medium'
        ? 'Verify the domain before entering personal information.'
        : 'Low risk does not guarantee safety.';
  return `<p>${advice}</p>${model ? '<p>Experimental model · ' + prediction(s, model) + '</p>' : ''}
    <div class="flexrow">${detail ? ['Open', 'Resolved', 'False positive'].map((v) => `<button class="ghost" data-review="${id}" data-decision="${v}">${v}</button>`).join('') : `<button class="ghost" data-view-scan="${id}">Investigate</button>`}</div>
    ${detail ? '<p>Review · ' + escapeHtml(s.review || 'Open') + '</p>' + (s.events || []).map((e) => '<p>' + escapeHtml(formatDateTime(e.at) + ' · ' + e.action) + '</p>').join('') : ''}
    ${detail && account ? `<div class="flexrow"><button class="ghost" data-share="${id}">Share host & score with team</button>${account.intel ? `<button class="ghost" data-lookup="${id}">Send hostname to VirusTotal</button>` : ''}</div><output id="remoteResult"></output>` : ''}`;
}
function refreshWorkspace() {
  const filter = byId('caseFilter').value;
  const flagged = state.scans.filter((s) => s.riskLevel !== 'Low' || s.review);
  const open = flagged.filter((s) => !s.review || s.review === 'Open').length;
  byId('caseCount').textContent = open;
  byId('tipButton').classList.toggle('quiet', !open);
  const rows = flagged.filter((s) => ['All', s.riskLevel, s.review || 'Open'].includes(filter));
  byId('timeline').innerHTML = rows.length
    ? rows
        .map(
          (s) => `<button class="incident" data-view-scan="${escapeHtml(s.id)}">
    <span class="risk-label ${s.riskLevel.toLowerCase()}">${s.riskLevel} · ${s.riskScore}</span>
    <span>${escapeHtml(s.hostname)}<small>${formatDateTime(s.createdAt)} · ${(s.indicators || []).length} signals</small></span>
    <span>${escapeHtml(s.review || 'Open')} ›</span></button>`,
        )
        .join('')
    : '<p>No matching incidents. Medium and high risk scans appear here automatically.</p>';
  byId('modelStatus').textContent = currentModel()
    ? 'Model active · ' + currentModel().n + ' training examples'
    : 'No model trained';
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
      showPage('cases');
      byId('team').scrollIntoView({block:'start'});
      closeMobileSidebar();
    };
    byId('teamShortcut').href = '#team';
    byId('teamShortcut').onclick = openTeam;
    startTeam().then(() => { if (location.hash === '#team') openTeam(); });
  }
});

// Same-origin team mode is enabled only by the Node server.
async function api(path, body, method = body ? 'POST' : 'GET') {
  const response = await fetch('/api/' + path, {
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
  document.querySelector('#page-overview h1 span').textContent = name;
  document.querySelector('.profile-info h4').textContent = name;
  document.querySelector('.profile-info p').textContent = account ? 'Team · ' + account.role : 'Local workspace';
  document.querySelectorAll('.avatar, .top-avatar').forEach(el => el.textContent = name[0].toUpperCase());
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
    if (afterLogin) throw Error(err.status === 401
      ? 'Session not saved. Allow cookies for this site, then sign in with a fresh code.'
      : 'Could not verify your session. Refresh before trying again.');
    account = null;
    if (err.status !== 401) showToast('Unable to check team session. Please refresh.', 'error');
  }
  reflectSession();
  byId('teamShortcut').querySelector('span').textContent = account ? 'Team workspace' : 'Team sign-in';
  team.innerHTML = '<h3>Team workspace</h3><output id="teamMsg"></output>';
  if (!account) {
    team.insertAdjacentHTML(
      'beforeend',
      `<p>Use a separate team password. Scan history stays in this browser even after sign-out. Share individual cases from Investigate.</p>
      <details id="enrollment"><summary>Register with invitation</summary><p>Enter the invitation from your workspace owner.</p><input type="password" id="invite" aria-label="Invitation code" autocomplete="off" placeholder="Invitation code"><button class="ghost" id="enroll">Set up authenticator</button></details>
      <div id="setup" hidden><p>Scan this private QR code in your authenticator app. Complete registration within five minutes. Do not share this QR code or key.</p><img width="240" height="240" style="max-width:100%;height:auto" alt="Private authenticator setup QR" id="authQR"><details><summary>Use manual setup key</summary><output id="manualKey"></output></details><button id="cancelSetup" class="ghost">Back to sign in</button></div>
      <form id="login"><label>Username<input name="name" autocomplete="username" pattern="[a-z0-9_\\-]{3,32}" required></label>
      <label>Password · 12–128 characters<input type="password" name="password" autocomplete="current-password" required minlength="12" maxlength="128"></label>
      <label>Authenticator code<input name="code" inputmode="numeric" autocomplete="one-time-code" required pattern="[0-9]{6}"></label>
      <button class="primary-btn">Sign in</button><output id="loginFeedback" role="status" aria-live="polite"></output></form>
`,
    );
    let register = false;
    bind('enroll', 'click', 'teamMsg', async () => {
      const { secret, qr } = await api('enroll', { invite: byId('invite').value });
      byId('invite').value = '';
      byId('teamMsg').textContent = '';
      byId('authQR').src = qr;
      byId('manualKey').textContent = secret;
      byId('enrollment').hidden = true;
      byId('setup').hidden = false;
      const setup = byId('setup');
      const timer = setTimeout(() => {
        if (setup.isConnected) startTeam();
      }, 300000);
      byId('cancelSetup').onclick = () => {clearTimeout(timer);startTeam();};
      register = true;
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
        feedback.textContent = err.message + (err.status === 400 ? ' Use the next six-digit code from your authenticator.' : '');
        e.target.elements.code.value = '';
        feedback.scrollIntoView({ block: 'nearest' });
      } finally {
        submit.disabled = false;
      }
    };
    return;
  }
  byId('teamMsg').textContent =
    account.name +
    ' · ' +
    account.role +
    ' · Domain intelligence ' +
    (account.intel ? 'available' : 'not configured');
  team.insertAdjacentHTML(
    'beforeend',
    '<div class="flexrow"><button id="refreshTeam" class="ghost">Refresh cases</button><button id="logout" class="ghost">Sign out</button></div><div id="shared"></div><output id="auditLog"></output>',
  );
  bind('logout', 'click', 'teamMsg', async () => {
    await api('logout', {});
    history.replaceState(null, '', location.pathname + '#team');
    location.reload();
  });
  bind('refreshTeam', 'click', 'teamMsg', async () => {
    const rows = await api('cases');
    byId('shared').innerHTML =
      rows
        .map(
          (row) =>
            `<p>${escapeHtml(row.host)} · ${row.score}/100 · reported by ${escapeHtml(row.owner)} · ${escapeHtml(row.status)} ${account.role === 'user' ? '' : ['Resolved', 'False positive', 'Open'].map((v) => `<button class="ghost" data-case="${escapeHtml(row._id)}" data-value="${v}">${v}</button>`).join('')}</p>`,
        )
        .join('') || '<p>No cases shared yet.</p>';
    if (account.role === 'admin')
      byId('auditLog').textContent =
        'Audit log\n' +
        (await api('audit'))
          .map((e) => formatDateTime(e.at) + ' · ' + e.actor + ' · ' + e.event)
          .join('\n');
  });
  byId('shared').onclick = async (e) => {
    const id = e.target.dataset.case;
    if (!id) return;
    try {
      await api('cases/' + id, { status: e.target.dataset.value }, 'PATCH');
      byId('refreshTeam').click();
    } catch (err) {
      byId('teamMsg').textContent = err.message;
    }
  };
  byId('refreshTeam').click();
}
document.addEventListener('click', async (e) => {
  const { share, lookup } = e.target.dataset || {};
  if (!account || !(share || lookup)) return;
  const s = state.scans.find((x) => x.id === (share || lookup)),
    out = byId('remoteResult');
  if (!s || !out) return;
  e.target.disabled = true;
  out.textContent = 'Requesting…';
  try {
    if (share) {
      await api('cases', { host: s.hostname, score: s.riskScore });
      out.textContent = 'Shared with your team.';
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
