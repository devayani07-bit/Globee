/* =====================================================================
   PHISHSHIELD — CLIENT-SIDE SECURITY INTELLIGENCE ENGINE
   Local analysis runs in the
   visitor's own browser and scan history is kept in localStorage only.
===================================================================== */

/* ----------------------------- STORAGE ----------------------------- */

const STORAGE_KEYS = {
  scans: 'phishshield.scans.v1',
  theme: 'phishshield.theme.v1',
  thresholds: 'phishshield.thresholds.v1'
};

function loadScans() {
  try {
    const raw = localStorage.getItem(STORAGE_KEYS.scans);
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function persistScans(scans) {
  try {
    localStorage.setItem(STORAGE_KEYS.scans, JSON.stringify(scans));
  } catch (err) {
    showToast('Storage full. Export history before clearing space.', 'error');
    return false;
  }
}

function addScan(scan) {
  const scans = loadScans();
  scans.unshift(scan);
  persistScans(scans);
  return scans;
}

function clearAllScans() {
  localStorage.removeItem(STORAGE_KEYS.scans);
}

function getThresholds() {
  try {
    const raw = JSON.parse(localStorage.getItem(STORAGE_KEYS.thresholds));
    if (raw && typeof raw.medium === 'number' && typeof raw.high === 'number') return raw;
  } catch { /* fall through to default */ }
  return { medium: 30, high: 60 };
}

function saveThresholds(thresholds) {
  localStorage.setItem(STORAGE_KEYS.thresholds, JSON.stringify(thresholds));
}

function getTheme() {
  return window.shieldAppearance?.snapshot().mode || localStorage.getItem(STORAGE_KEYS.theme) || 'original';
}

function saveTheme(theme) {
  localStorage.setItem(STORAGE_KEYS.theme, theme);
}

/* ------------------------- DETECTION ENGINE ------------------------- */
/* Each indicator is a single source of truth: the same definitions power
   the scanner, the Threat Intelligence reference page, and the
   per-result explanations shown to the user. */

const INDICATOR_DEFS = [
  {
    id: 'brandAction', label: 'Possible brand impersonation', weight: 25, icon: 'shield-alert',
    detail: 'A recognized brand name appears outside its primary .com domain alongside a login, verification or password request. Check the destination independently. Legitimate alternate domains may also match.',
    test: ({ hostname, parsed }) => {
      const host = hostname.toLowerCase().replace(/\.$/, '');
      const tokens = host.split(/[.-]/);
      const mismatch = ['paypal', 'microsoft', 'github', 'google', 'amazon', 'apple', 'netflix', 'instagram', 'facebook', 'dropbox', 'linkedin'].some((brand) => {
        const primary = brand + '.com';
        if ((brand === 'amazon' && /(^|\.)amazon\.(in|co\.uk|ca|de|co\.jp)$/.test(host)) ||
            (brand === 'google' && /(^|\.)google\.(co\.in|co\.uk|de|ca)$/.test(host))) return false;
        return tokens.includes(brand) && host !== primary && !host.endsWith('.' + primary);
      });
      if (!mismatch) return false;
      let path = parsed.pathname;
      try { path = decodeURIComponent(path); } catch { /* Keep malformed escapes as text. */ }
      return /(?:^|[^a-z0-9])(?:login|sign[-_]?in|verify|password|reset|verification|otp)(?:$|[^a-z0-9])/i.test(host + ' ' + path);
    }
  },
  {
    id: 'https', label: 'HTTPS not enabled', weight: 15, icon: 'lock',
    detail: 'The connection is not encrypted, so any data submitted could be intercepted in transit.',
    test: (ctx) => ctx.parsed.protocol !== 'https:'
  },
  {
    id: 'ip', label: 'Uses a raw IP address', weight: 25, icon: 'server',
    detail: 'Legitimate sites almost always use a domain name rather than a bare IP address as the host.',
    test: (ctx) => /^\d{1,3}(\.\d{1,3}){3}$/.test(ctx.hostname)
  },
  {
    id: 'punycode', label: 'Internationalized / punycode domain', weight: 20, icon: 'languages',
    detail: 'Punycode ("xn--") can render lookalike characters from other alphabets — a classic homograph attack.',
    test: (ctx) => ctx.hostname.includes('xn--')
  },
  {
    id: 'length', label: 'Unusually long URL', weight: 10, icon: 'ruler',
    detail: 'Long URLs are sometimes used to bury the real destination or hide suspicious parameters.',
    test: (ctx) => ctx.rawUrl.length > 100
  },
  {
    id: 'credentials', label: 'Embedded credentials in URL', weight: 25, icon: 'key',
    detail: 'A username/password placed before the @ symbol is a well-known trick to disguise the real destination.',
    test: (ctx) => Boolean(ctx.parsed.username || ctx.parsed.password)
  },
  {
    id: 'hyphens', label: 'Excessive hyphens in domain', weight: 15, icon: 'minus',
    detail: 'Domains with many hyphens (e.g. "paypal-secure-login.com") are a common pattern in lookalike/typosquat domains.',
    test: (ctx) => (ctx.hostname.match(/-/g) || []).length >= 3
  },
  {
    id: 'subdomains', label: 'Many subdomains', weight: 10, icon: 'layers',
    detail: 'A long chain of subdomains can be used to bury the real registrable domain deep in the address.',
    test: (ctx) => ctx.hostname.split('.').length >= 5
  },
  {
    id: 'tld', label: 'High-risk top-level domain', weight: 15, icon: 'flag',
    detail: 'TLDs such as .tk, .ml, .ga, .cf, .gq, .xyz or .top are frequently abused because they are free or very cheap to register.',
    test: (ctx) => {
      const parts = ctx.hostname.split('.');
      const tld = parts[parts.length - 1].toLowerCase();
      return ['tk', 'ml', 'ga', 'cf', 'gq', 'xyz', 'top', 'click', 'work', 'loan'].includes(tld);
    }
  },
  {
    id: 'shortener', label: 'URL shortener detected', weight: 10, icon: 'link',
    detail: 'Shortened links hide the real destination until after you click through.',
    test: (ctx) => ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'rb.gy', 'cutt.ly'].includes(ctx.hostname.toLowerCase())
  },
  {
    id: 'keyword', label: 'Suspicious keyword in domain', weight: 15, icon: 'tag',
    detail: 'Words like "secure", "verify", "login" or "account" baked directly into the domain are commonly used to impersonate trusted brands.',
    test: (ctx) => ['login', 'secure', 'verify', 'account', 'update', 'confirm', 'signin', 'password', 'wallet', 'billing'].some((k) => ctx.hostname.toLowerCase().includes(k))
  },
  {
    id: 'port', label: 'Non-standard port specified', weight: 10, icon: 'plug',
    detail: 'Pointing at an explicit, unusual port number is uncommon for an ordinary public website.',
    test: (ctx) => Boolean(ctx.parsed.port)
  }
];

function analyzeURL(rawInput) {
  const trimmed = (rawInput || '').trim();
  if (!trimmed) return { error: 'Please enter a URL to analyze.' };

  if (trimmed.length > 4096 || /[\s\\]/.test(trimmed) ||
      (/^[a-z][\w+.-]*:/i.test(trimmed) && !/^https?:\/\//i.test(trimmed) && !/^[\w.-]+:\d+(?:[/?#]|$)/.test(trimmed))) {
    return { error: 'Enter a valid HTTP or HTTPS address (up to 4096 characters).' };
  }
  let normalized = trimmed;
  if (!/^https?:\/\//i.test(normalized)) normalized = 'https://' + normalized;

  let parsed;
  try {
    parsed = new URL(normalized);
  } catch {
    return { error: "That doesn't look like a valid URL." };
  }

  if (!['http:', 'https:'].includes(parsed.protocol)) {
    return { error: 'Only HTTP and HTTPS URLs are supported.' };
  }

  const hostname = parsed.hostname;
  if (!hostname.includes('.') && !hostname.startsWith('[')) return { error: 'Use a full domain name or IP address.' };
  const ctx = { parsed, hostname, rawUrl: normalized };

  const matched = INDICATOR_DEFS.filter((def) => {
    try { return def.test(ctx); } catch { return false; }
  });

  const riskScore = Math.min(100, matched.reduce((sum, d) => sum + d.weight, 0));
  const thresholds = getThresholds();
  let riskLevel = 'Low';
  if (riskScore >= thresholds.high) riskLevel = 'High';
  else if (riskScore >= thresholds.medium) riskLevel = 'Medium';

  return {
    id: 'scan_' + Date.now().toString(36) + Math.random().toString(36).slice(2, 7),
    scannedURL: normalized,
    ml: modelSignal(normalized),
    hostname,
    riskScore,
    riskLevel,
    indicators: matched.map((d) => ({ id: d.id, label: d.label, weight: d.weight, detail: d.detail, icon: d.icon })),
    createdAt: new Date().toISOString()
  };
}

/* ------------------------------ UTILS ------------------------------ */

function escapeHtml(str) {
  return String(str ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function formatDateTime(iso) {
  try { return new Date(iso).toLocaleString(); } catch { return iso; }
}

function refreshIcons() {
  if (window.lucide) window.lucide.createIcons();
}

function riskIconFor(level) {
  if (level === 'High') return 'shield-alert';
  if (level === 'Medium') return 'alert-triangle';
  if (level === 'error') return 'alert-triangle';
  return 'shield-check';
}

/* ------------------------------ STATE ------------------------------ */

const state = {
  scans: loadScans(),
  historySearch: ''
};

/* --------------------------- STAT HELPERS --------------------------- */

function withinLastDays(iso, days) {
  const ts = new Date(iso).getTime();
  const now = Date.now();
  return ts >= now - days * 86400000 && ts <= now;
}

function withinWindow(iso, startDaysAgo, endDaysAgo) {
  const ts = new Date(iso).getTime();
  const now = Date.now();
  return ts >= now - startDaysAgo * 86400000 && ts < now - endDaysAgo * 86400000;
}

function computeDelta(scans, filterFn) {
  const thisWeek = scans.filter((s) => filterFn(s) && withinWindow(s.createdAt, 7, 0)).length;
  const lastWeek = scans.filter((s) => filterFn(s) && withinWindow(s.createdAt, 14, 7)).length;
  if (lastWeek === 0) {
    return thisWeek > 0 ? { label: 'New', positive: true } : { label: '—', neutral: true };
  }
  const pct = ((thisWeek - lastWeek) / lastWeek) * 100;
  return { label: `${pct >= 0 ? '+' : ''}${pct.toFixed(1)}%`, positive: pct >= 0 };
}

function dailyCounts(scans, days) {
  const buckets = [];
  for (let i = days - 1; i >= 0; i--) {
    const day = new Date();
    day.setHours(0, 0, 0, 0);
    day.setDate(day.getDate() - i);
    const next = new Date(day);
    next.setDate(day.getDate() + 1);
    const count = scans.filter((s) => {
      const t = new Date(s.createdAt).getTime();
      return t >= day.getTime() && t < next.getTime();
    }).length;
    const label = days <= 7
      ? day.toLocaleDateString(undefined, { weekday: 'short' }).toUpperCase()
      : day.toLocaleDateString(undefined, { day: 'numeric', month: 'short' });
    buckets.push({ label, count });
  }
  return buckets;
}

/* ----------------------------- RENDERING ----------------------------- */

function renderStats(containerId, scans) {
  const el = document.getElementById(containerId);
  if (!el) return;

  const total = scans.length;
  const high = scans.filter((s) => s.riskLevel === 'High').length;
  const low = scans.filter((s) => s.riskLevel === 'Low').length;
  const medium = scans.filter((s) => s.riskLevel === 'Medium').length;

  const cards = [
    { title: 'Total URLs scanned', value: total, icon: 'globe', color: 'purple', delta: computeDelta(scans, () => true) },
    { title: 'Threats detected', value: high, icon: 'shield-alert', color: 'pink', delta: computeDelta(scans, (s) => s.riskLevel === 'High') },
    { title: 'Low-risk URLs', value: low, icon: 'shield-check', color: 'green', delta: computeDelta(scans, (s) => s.riskLevel === 'Low') },
    { title: 'Suspicious URLs', value: medium, icon: 'activity', color: 'orange', delta: computeDelta(scans, (s) => s.riskLevel === 'Medium') }
  ];

  const open = s => (!s.review || s.review==='Open') && (s.riskLevel!=='Low'||s.starred||s.note||s.review);
  const score = rows => rows.length ? Math.round(100-rows.reduce((v,s)=>v+s.riskScore,0)/rows.length) : null;
  const recent=score(scans.filter(s=>withinWindow(s.createdAt,7,0))), previous=score(scans.filter(s=>withinWindow(s.createdAt,14,7)));
  cards.push({title:'Security score',value:score(scans)??'—',icon:'gauge',color:'purple',delta: previous && recent!==null ? {label: ((recent-previous)*100/previous).toFixed(1)+'%',positive:recent>=previous}:{neutral:true,label:'—'}},
  {title:'Active incidents',value:scans.filter(open).length,icon:'inbox',color:'orange',delta:computeDelta(scans,open)});
  const filters=[()=>true,s=>s.riskLevel==='High',s=>s.riskLevel==='Low',s=>s.riskLevel==='Medium',()=>true,open];
  el.innerHTML = cards.map((c,i) => {
    const data=scans.filter(filters[i]);
    const points=dailyCounts(data,7).map(b=>b.count);
    const spark=data.length && i!==4 ? '<svg class="spark" viewBox="0 0 72 24" aria-hidden="true"><polyline fill="none" stroke="currentColor" stroke-width="2" points="'+points.map((v,x)=>[x*12,22-20*v/Math.max(...points,1)].join(',')).join(' ')+'"/></svg>':'';
    const arrowIcon = c.delta.neutral ? 'minus' : (c.delta.positive ? 'arrow-up-right' : 'arrow-down-right');
    const changeClass = c.delta.neutral ? 'neutral' : (c.delta.positive ? 'positive' : 'negative');
    return `
      <div class="stat-card">
        <div class="stat-top">
          <div class="stat-icon ${c.color}"><i data-lucide="${c.icon}"></i></div>
          <span class="stat-change ${changeClass}"><i data-lucide="${arrowIcon}"></i>${c.delta.label}</span>
        </div>
        <p class="stat-title">${c.title}</p>
        <h2>${c.value}</h2>
        <p class="stat-caption">${i===4?'100 − mean risk':'7-day change'}</p>${spark}
      </div>`;
  }).join('');

  refreshIcons();
}

function renderBarChart(containerId, buckets) {
  const el = document.getElementById(containerId);
  if (!el) return;
  const max = Math.max(1, ...buckets.map((b) => b.count));
  el.innerHTML = buckets.map((b) => {
    const height = b.count === 0 ? 3 : Math.max(6, Math.round((b.count / max) * 100));
    return `
      <div class="chart-column">
        <div class="bar-track"><div class="chart-bar" style="height:${height}%" title="${b.count} scan(s)"></div></div>
        <span>${b.label}</span>
      </div>`;
  }).join('');
}

function renderDonut(donutId, totalId, legendId, scans) {
  const donutEl = document.getElementById(donutId);
  const totalEl = document.getElementById(totalId);
  const legendEl = document.getElementById(legendId);
  if (!donutEl || !legendEl) return;

  const total = scans.length;
  const low = scans.filter((s) => s.riskLevel === 'Low').length;
  const medium = scans.filter((s) => s.riskLevel === 'Medium').length;
  const high = scans.filter((s) => s.riskLevel === 'High').length;

  if (totalEl) totalEl.textContent = total;

  if (total === 0) {
    donutEl.style.background = 'conic-gradient(var(--border-soft) 0 100%)';
    legendEl.innerHTML = `<p class="empty-note">Run a scan to see your risk distribution.</p>`;
    return;
  }

  const lowPct = (low / total) * 100;
  const medPct = (medium / total) * 100;
  const highPct = (high / total) * 100;

  donutEl.style.background = `conic-gradient(
    var(--success) 0 ${lowPct}%,
    var(--warning) ${lowPct}% ${lowPct + medPct}%,
    var(--danger) ${lowPct + medPct}% ${lowPct + medPct + highPct}%
  )`;

  legendEl.innerHTML = `
    <div><span class="legend-dot pink"></span>High <strong>${highPct.toFixed(0)}%</strong></div>
    <div><span class="legend-dot orange"></span>Medium <strong>${medPct.toFixed(0)}%</strong></div>
    <div><span class="legend-dot green"></span>Low <strong>${lowPct.toFixed(0)}%</strong></div>`;
}

function tableRowsHtml(scans, { withViewButton }) {
  if (scans.length === 0) {
    return `<tr><td colspan="4" class="empty-history">No scan history available yet.</td></tr>`;
  }
  return scans.map((scan) => `
    <tr>
      <td>
        <div class="domain-cell">
          <div class="domain-icon"><i data-lucide="globe"></i></div>
          <span class="urlText">${escapeHtml(scan.scannedURL)}</span><button aria-label="Copy URL" data-copy="${escapeHtml(scan.id)}"><i data-lucide="copy"></i></button><button aria-label="Scan actions" data-more="${escapeHtml(scan.id)}">•••</button>
          ${withViewButton ? `<button type="button" class="view-details-button" data-view-scan="${escapeHtml(scan.id)}"><i data-lucide="eye"></i>View Details</button>` : ''}
        </div>
      </td>
      <td><span class="type-label">${escapeHtml(scan.source || 'URL')} Scan</span></td>
      <td><span class="risk-label ${(scan.riskLevel || 'low').toLowerCase()}">${scan.riskLevel}</span></td>
      <td class="time-cell">${formatDateTime(scan.createdAt)}</td>
    </tr>`).join('');
}

function renderRecentActivity(scans) {
  const el = document.getElementById('recentActivityBody');
  if (!el) return;
  el.innerHTML = tableRowsHtml(scans.slice(0, 5), { withViewButton: true });
  refreshIcons();
}

function renderHistoryTable() {
  const el = document.getElementById('historyTableBody');
  if (!el) return;
  const q = state.historySearch.trim().toLowerCase();
  const filtered = q
    ? state.scans.filter((s) => String(s.scannedURL || '').toLowerCase().includes(q))
    : state.scans;
  el.innerHTML = tableRowsHtml(window.pageRows?.(filtered) ?? filtered, { withViewButton: true });
  refreshIcons();
}

function renderTopIndicators(scans) {
  const el = document.getElementById('topIndicatorsList');
  if (!el) return;

  const tally = {};
  scans.forEach((s) => (s.indicators || []).forEach((i) => {
    tally[i.label] = (tally[i.label] || 0) + 1;
  }));

  const entries = Object.entries(tally).sort((a, b) => b[1] - a[1]).slice(0, 6);

  if (entries.length === 0) {
    el.innerHTML = `<p class="empty-note">No indicators recorded yet — run a scan to populate this list.</p>`;
    return;
  }

  const max = entries[0][1];
  el.innerHTML = entries.map(([label, count]) => `
    <div class="top-indicator-row">
      <span class="label">${escapeHtml(label)}</span>
      <div class="bar-wrap"><div class="bar-fill" style="width:${Math.max(6, Math.round((count / max) * 100))}%"></div></div>
      <span class="count">${count}</span>
    </div>`).join('');
}

function renderIndicatorGrid() {
  const el = document.getElementById('indicatorGrid');
  if (!el) return;
  el.innerHTML = INDICATOR_DEFS.map((d) => `
    <div class="indicator-card">
      <div class="indicator-card-top">
        <div class="indicator-icon"><i data-lucide="${d.icon}"></i></div>
        <h4>${escapeHtml(d.label)}</h4>
        <span class="indicator-weight">+${d.weight}</span>
      </div>
      <p>${escapeHtml(d.detail)}</p>
    </div>`).join('');
  refreshIcons();
}

function indicatorReasonHtml(scan) {
  if (!scan.indicators || scan.indicators.length === 0) {
    return `<p>No configured suspicious indicators were detected. This does not guarantee the website is safe — always verify through official channels too.</p>`;
  }
  return `
    <div class="result-indicator-list">
      ${scan.indicators.map((i) => `
        <div class="result-indicator-item">
          <i data-lucide="${i.icon || 'alert-triangle'}"></i>
          <div>
            <strong>${escapeHtml(i.label)}</strong>
            <p>${escapeHtml(i.detail)}</p>
          </div>
          <span class="weight-tag">+${i.weight}</span>
        </div>`).join('')}
    </div>`;
}

function renderScanOutcome(container, outcome, { detailed }) {
  if (!container) return;

  if (outcome.error) {
    container.innerHTML = `
      <div class="scan-result error">
        <i data-lucide="alert-triangle"></i>
        <div class="scan-result-body"><strong>Scan failed</strong><p>${escapeHtml(outcome.error)}</p></div>
      </div>`;
    refreshIcons();
    return;
  }

  const levelClass = outcome.riskLevel.toLowerCase();
  const summary = `
    <div class="scan-result ${levelClass}">
      <i data-lucide="${riskIconFor(outcome.riskLevel)}"></i>
      <div class="scan-result-body">
        <strong>Risk Level: ${outcome.riskLevel}</strong>
        <p>Risk Score: ${outcome.riskScore}/100 · ${outcome.indicators.length} security indicator${outcome.indicators.length === 1 ? '' : 's'} detected for ${escapeHtml(outcome.hostname)}</p>
        <div class="meter" style="--score:${outcome.riskScore}"><b>${outcome.riskScore}</b></div>
        <p>Low risk does not guarantee a safe site.</p>
        ${scanActions(outcome)}
        <div class="actions"><button class="ghost" data-savefile="${escapeHtml(outcome.id)}">Download report</button><button data-repeat="${escapeHtml(outcome.id)}" class="ghost">Scan again</button></div>
        ${detailed ? `
          <div class="result-detail">
            <div class="risk-score-section">
              <div class="risk-score-heading"><strong>Risk Score</strong><span>${outcome.riskScore}/100</span></div>
              <div class="risk-progress-track"><div class="risk-progress-fill ${levelClass}" style="width:${outcome.riskScore}%"></div></div>
            </div>
            ${indicatorReasonHtml(outcome)}
          </div>` : ''}
      </div>
    </div>`;

  container.innerHTML = summary;
  refreshIcons();
}

function openScanModal(scanId) {
  const scan = state.scans.find((s) => s.id === scanId);
  if (!scan) return;
  const levelClass = (scan.riskLevel || 'low').toLowerCase();

  document.getElementById('modalContent').innerHTML = `
    <p><strong>Scanned URL:</strong><span>${escapeHtml(scan.scannedURL)}</span></p>

    <div class="risk-score-section">
      <div class="risk-score-heading"><strong>Risk Score</strong><span>${scan.riskScore}/100</span></div>
      <div class="risk-progress-track"><div class="risk-progress-fill ${levelClass}" style="width:${scan.riskScore}%"></div></div>
    </div>

    <p><strong>Risk Level:</strong><span class="risk-level-badge ${levelClass}">${scan.riskLevel}</span></p>
    <p><strong>Scan Date:</strong><span>${formatDateTime(scan.createdAt)}</span></p>

    ${caseEditor(scan)}
    <div class="modal-indicators">
      <strong>Security Indicators:</strong>
      ${scan.indicators && scan.indicators.length > 0
        ? `<ul>${scan.indicators.map((i) => `<li>${escapeHtml(i.label)}</li>`).join('')}</ul>`
        : '<p>No security indicators detected.</p>'}
    </div>

    <div class="risk-analysis-summary">
      <strong>Risk Analysis Summary</strong>
      <p>This URL has been classified as <strong>${scan.riskLevel} Risk</strong>.</p>
      <p>Total indicators: ${scan.indicators ? scan.indicators.length : 0}</p>
      ${indicatorReasonHtml(scan)}
      ${scanActions(scan, true)}
    </div>`;

  window.drawerFocus?.(true);
  document.getElementById('modalOverlay').classList.add('visible');
  document.getElementById('modalCloseBtn').focus();
  document.getElementById('modalContent').scrollTop=0;
  refreshIcons();
}

function closeScanModal() {
  document.getElementById('modalOverlay').classList.remove('visible');
  window.drawerFocus?.(false);
}

/* --------------------------- REPORT BUILDING --------------------------- */

function buildSummaryReportText(scans) {
  const total = scans.length;
  const low = scans.filter((s) => s.riskLevel === 'Low').length;
  const medium = scans.filter((s) => s.riskLevel === 'Medium').length;
  const high = scans.filter((s) => s.riskLevel === 'High').length;
  const avgScore = total ? (scans.reduce((sum, s) => sum + (s.riskScore || 0), 0) / total).toFixed(1) : '0.0';

  const tally = {};
  scans.forEach((s) => (s.indicators || []).forEach((i) => (tally[i.label] = (tally[i.label] || 0) + 1)));
  const topIndicators = Object.entries(tally).sort((a, b) => b[1] - a[1]).slice(0, 5);

  const lines = [];
  lines.push('PHISHSHIELD — SECURITY SUMMARY REPORT');
  lines.push('Generated: ' + new Date().toLocaleString());
  lines.push('');
  lines.push('Period: ' + document.querySelector('#period option:checked').textContent);
  lines.push('SUMMARY');
  lines.push(`  Total scans: ${total}`);
  lines.push(`  Low risk:    ${low}${total ? ' (' + ((low / total) * 100).toFixed(0) + '%)' : ''}`);
  lines.push(`  Medium risk: ${medium}${total ? ' (' + ((medium / total) * 100).toFixed(0) + '%)' : ''}`);
  lines.push(`  High risk:   ${high}${total ? ' (' + ((high / total) * 100).toFixed(0) + '%)' : ''}`);
  lines.push(`  Average risk score: ${avgScore}/100`);
  lines.push('');
  lines.push('MOST FREQUENT INDICATORS');
  if (topIndicators.length === 0) {
    lines.push('  (none recorded yet)');
  } else {
    topIndicators.forEach(([label, count], idx) => lines.push(`  ${idx + 1}. ${label} — seen in ${count} scan(s)`));
  }
  lines.push('');
  lines.push('RECENT SCANS');
  if (total === 0) {
    lines.push('  (no scans recorded yet)');
  } else {
    scans.slice(0, 10).forEach((s) => {
      lines.push(`  [${s.riskLevel}] ${s.scannedURL}  (score ${s.riskScore}/100, ${formatDateTime(s.createdAt)})`);
      Object.entries(reportFacts(s)).forEach(([k,v])=>lines.push("    "+k+" · "+v));
    });
  }
  lines.push('');
  lines.push('Local heuristic analysis. Low risk does not guarantee safety.');

  return lines.join('\n');
}

function renderReportPreview() {
  const el = document.getElementById('reportPreview');
  if (!el) return;
  el.textContent = buildSummaryReportText(reportRows());
}

function downloadBlob(content, filename, mime) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
}

function exportCSV(all = false) {
  const headers = ['Scanned URL', 'Risk Score', 'Risk Level', 'Indicators', 'Scan Date', 'Review', 'Brand impersonation', 'ML assessment', 'Domain age', 'TLS certificate', 'Phishing feed', 'Recommendation'];
  const rows = (all === true ? state.scans : reportRows()).map((s) => [
    s.scannedURL,
    s.riskScore,
    s.riskLevel,
    (s.indicators || []).map((i) => i.label).join('; '),
    formatDateTime(s.createdAt), s.review || '', ...Object.values(reportFacts(s))
  ]);
  const csv = [headers, ...rows]
    .map((row) => row.map((v) => `"${String(v ?? '').replace(/"/g, '""')}"`).join(','))
    .join('\n');
  downloadBlob(csv, 'PhishShield-Scan-Report.csv', 'text/csv;charset=utf-8;');
  showToast('Scan history exported as CSV', 'success');
}

function exportSummaryReport() {
  downloadBlob(buildSummaryReportText(reportRows()), 'PhishShield-Summary-Report.txt', 'text/plain;charset=utf-8;');
  showToast('Summary report downloaded', 'success');
}

/* ------------------------------- TOASTS ------------------------------- */

function showToast(message, type = 'info') {
  const container = document.getElementById('toastContainer');
  const toast = document.createElement('div');
  toast.className = `toast ${type}`;
  toast.textContent = message;
  container.appendChild(toast);
  setTimeout(() => {
    toast.classList.add('fade-out');
    setTimeout(() => toast.remove(), 220);
  }, 2600);
}

const SECURITY_TIPS = [
  'Hover over a link before clicking to preview the real destination.',
  'A padlock icon only means the connection is encrypted — not that the site is trustworthy.',
  'Banks and most services never ask you to confirm your password by email.',
  'Typosquatted domains often swap one letter: "arnazon.com" instead of "amazon.com".',
  'When in doubt, type the website address yourself instead of clicking a link.',
  'Multi-factor authentication stops most stolen passwords from being useful to an attacker.'
];

/* -------------------------------- RENDER ALL -------------------------------- */

function renderAll() {
  state.scans = loadScans();

  renderStats('statsGrid', state.scans);
  renderStats('analyticsStatsGrid', state.scans);

  renderBarChart('overviewWeeklyChart', dailyCounts(state.scans, 7));
  document.getElementById('overviewChartTotal').textContent =
    state.scans.filter((s) => withinLastDays(s.createdAt, 7)).length;

  renderBarChart('analyticsWeeklyChart', dailyCounts(state.scans, 14));

  renderDonut('overviewDonut', 'overviewDonutTotal', 'overviewLegend', state.scans);
  renderDonut('analyticsDonut', 'analyticsDonutTotal', 'analyticsLegend', state.scans);

  renderRecentActivity(state.scans);
  renderHistoryTable();
  renderTopIndicators(state.scans);
  renderReportPreview();
  refreshWorkspace();
  window.syncStudio?.();

  const countEl = document.getElementById('storedScanCount');
  if (countEl) countEl.textContent = state.scans.length;
}

/* -------------------------------- NAVIGATION -------------------------------- */

const PAGE_LABELS = {
  home: 'Home', qr: 'QR image', email: 'Email review', model: 'Phishing model', lab: 'Scan Tools', cases: 'Investigations', overview: 'Overview',
  scanner: 'URL Scanner',
  intel: 'Threat Intelligence',
  history: 'Scan History',
  analytics: 'Analytics',
  reports: 'Reports',
  settings: 'Settings'
};


const toolPages = ['lab','qr','email','model'];
function showPage(route, push = true) {
  if (!Object.hasOwn(PAGE_LABELS, route)) route = 'home';
  const pageId = toolPages.includes(route) ? 'lab' : route;
  if (push && location.hash !== '#' + route) history.pushState(null, '', '#' + route);
  document.title = PAGE_LABELS[route] + ' — PhishShield';
  document.querySelectorAll('[data-module]').forEach(panel => panel.hidden = panel.dataset.module !== route);
  document.querySelectorAll('.dock a, .toolTabs a').forEach(link => {
    if (link.hash === '#' + route) link.setAttribute('aria-current','page');
    else link.removeAttribute('aria-current');
  });
  document.querySelectorAll('.page').forEach((p) => p.classList.remove('active'));
  const target = document.getElementById('page-' + pageId);
  if (target) target.classList.add('active');

  document.querySelectorAll('.nav-item[data-page]').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.page === pageId);
  });

  document.getElementById('breadcrumbLabel').textContent = PAGE_LABELS[route];
  closeMobileSidebar();

  target.tabIndex = -1;
  target.focus({preventScroll:true});
  window.scrollTo?.(0,0);
  if (pageId === 'history') renderHistoryTable();
  window.syncStudio?.();
  if (pageId === 'reports') renderReportPreview();
}

function closeMobileSidebar() {
  document.getElementById('sidebar').inert = true;
  document.querySelector('.main-content').inert = false;
  document.getElementById('sidebar').classList.remove('sidebar-open');
  document.getElementById('sidebarOverlay').classList.remove('visible');
}
function openMobileSidebar() {
  document.getElementById('sidebar').inert = false;
  document.querySelector('.main-content').inert = true;
  document.getElementById('mobileCloseBtn').focus();
  document.getElementById('sidebar').classList.add('sidebar-open');
  document.getElementById('sidebarOverlay').classList.add('visible');
}

/* --------------------------------- THEME --------------------------------- */

function applyTheme(theme) {
  if (theme === 'light') {
    document.documentElement.setAttribute('data-theme', 'light');
  } else {
    document.documentElement.setAttribute('data-theme',theme);
  }
  const themeToggleBtn = document.getElementById('themeToggleBtn');
  if (themeToggleBtn) themeToggleBtn.innerHTML = '<i data-lucide="sun"></i><i data-lucide="moon"></i>';
  refreshIcons();
}

function setTheme(theme) {

  if (window.shieldAppearance) window.shieldAppearance.choose(theme); else saveTheme(theme);
  applyTheme(theme);
}

/* --------------------------------- INIT --------------------------------- */

function wireScannerForm(formEl, inputEl, resultEl, detailed) {
  formEl.addEventListener('submit', (e) => {
    e.preventDefault();
    runScan(inputEl.value, resultEl, detailed, inputEl);
  });
}

function runScan(rawValue, resultEl, detailed, inputEl, source) {
  const outcome = analyzeURL(rawValue);
  if(!outcome.error) {
    resultEl.classList.remove('scanned');
    void resultEl.offsetWidth;
    resultEl.classList.add('scanned');
  }
  if (!outcome.error) outcome.source = source || (inputEl?.id === 'qrFile' ? 'QR' : 'URL');
  renderScanOutcome(resultEl, outcome, { detailed });

  if (outcome.error) return;

  if (persistScans([outcome, ...loadScans()]) === false) return;
  renderAll();
  if (inputEl) inputEl.value = '';
  showToast(`Scan complete — classified as ${outcome.riskLevel} risk`, outcome.riskLevel === 'High' ? 'error' : 'success');
}

document.addEventListener('DOMContentLoaded', () => {
  // Theme
  applyTheme(getTheme());

  // Nav + "go to page" buttons
  document.querySelectorAll('[data-page]').forEach((btn) => {
    btn.addEventListener('click', () => showPage(btn.dataset.page));
  });
  document.querySelectorAll('[data-goto]').forEach((btn) => {
    btn.addEventListener('click', () => showPage(btn.dataset.goto));
  });

  // Mobile sidebar
  document.getElementById('mobileMenuBtn').addEventListener('click', openMobileSidebar);
  document.getElementById('mobileCloseBtn').addEventListener('click', closeMobileSidebar);
  document.getElementById('sidebarOverlay').addEventListener('click', closeMobileSidebar);
  document.getElementById('profileSettingsBtn').addEventListener('click', () => showPage('settings'));

  // Theme toggles
  document.getElementById('themeToggleBtn').addEventListener('click', () => setTheme(getTheme() === 'light' ? (localStorage.getItem('phishshield.lastNight') || 'original') : 'light'));


  // Security tip bell
  // Scanner forms
  wireScannerForm(
    document.getElementById('overviewScanForm'),
    document.getElementById('overviewUrlInput'),
    document.getElementById('overviewScanResult'),
    false
  );
  wireScannerForm(
    document.getElementById('scannerPageForm'),
    document.getElementById('scannerPageUrlInput'),
    document.getElementById('scannerPageResult'),
    true
  );

  // Sample chips
  document.querySelectorAll('.sample-chip').forEach((chip) => {
    chip.addEventListener('click', () => {
      runScan(chip.dataset.sample, document.getElementById('scannerPageResult'), true, null, 'Sample');
    });
  });

  // History: search, clear search, view details, CSV export
  const historySearchInput = document.getElementById('historySearchInput');
  historySearchInput.addEventListener('input', (e) => {
    state.historySearch = e.target.value;
    renderHistoryTable();
  });
  document.getElementById('clearSearchBtn').addEventListener('click', () => {
    state.historySearch = '';
    historySearchInput.value = '';
    renderHistoryTable();
  });
  document.getElementById('exportCsvBtn').addEventListener('click', () => exportCSV(true));
  document.getElementById('reportsCsvBtn').addEventListener('click', exportCSV);
  document.getElementById('generateReportBtn').addEventListener('click', exportSummaryReport);

  document.addEventListener('click', (e) => {
    const viewBtn = e.target.closest('[data-view-scan]');
    if (viewBtn) openScanModal(viewBtn.dataset.viewScan);
  });

  document.getElementById('modalCloseBtn').addEventListener('click', closeScanModal);
  document.getElementById('modalOverlay').addEventListener('click', (e) => {
    if (e.target.id === 'modalOverlay') closeScanModal();
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === "Escape" && !document.querySelector("dialog[open]")) closeScanModal();
  });

  // Settings: thresholds
  const thresholds = getThresholds();
  document.getElementById('mediumThreshold').value = thresholds.medium;
  document.getElementById('highThreshold').value = thresholds.high;
  document.getElementById('saveThresholdsBtn').addEventListener('click', () => {
    const medium = Number(document.getElementById('mediumThreshold').value);
    const high = Number(document.getElementById('highThreshold').value);
    if (!Number.isFinite(medium) || !Number.isFinite(high) || medium < 1 || high <= medium || high > 100) {
      showToast('High threshold must be greater than medium, both between 1-100.', 'error');
      return;
    }
    saveThresholds({ medium, high });
    showToast('Detection thresholds saved — applies to new scans', 'success');
  });

  // Settings: clear history
  document.getElementById('clearHistoryBtn').addEventListener('click', async () => {
    if (state.scans.length === 0) {
      showToast('There is no scan history to clear.', 'info');
      return;
    }
    const confirmed = await window.confirmClear();
    if (!confirmed) return;
    clearAllScans();
    for (const id of ['overviewScanResult','scannerPageResult','qrResult','batchOut','mailOut','dayInfo']) document.getElementById(id).replaceChildren();
    closeScanModal();
    renderAll();
    showToast('Scan history cleared', 'success');
  });

  // Static reference content
  renderIndicatorGrid();

  // First paint
  renderAll();
  refreshIcons();
});


document.addEventListener('DOMContentLoaded', () => {
  const restore = () => {
    if (['#team','#register'].includes(location.hash)) return;
    showPage(location.hash.slice(1), false);
  };
  closeMobileSidebar();
  restore();
  window.addEventListener('hashchange', restore);
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape' && document.querySelector('.sidebar-open') && !document.querySelector('dialog[open]')) {
      closeMobileSidebar();
      document.getElementById('mobileMenuBtn').focus();
    }
  });
  const streams = document.querySelector('.streams');
  for (const color of ['#ff7944','#ad50ff']) {
    const lines = Array.from({length: 54}, (_, i) =>
      '<path d="M-45 '+(204+i*3)+' C105 '+(24+i*1.6)+' 250 '+(188-i*2.4)+' '+(277-i*2)+' 455" stroke-opacity="'+(i===2?1:0.32-i*.005)+'" stroke-width="'+(i===2?2:0.9)+'"/>'
    ).join('');
    streams.insertAdjacentHTML('beforeend','<svg viewBox="0 0 360 450" fill="none" stroke="'+color+'">'+lines+'</svg>');
  }
});
