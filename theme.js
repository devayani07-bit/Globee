// Synchronous first paint, shared by the static site and React.
(() => {
  const key = 'phishshield.appearance.v1',
    oldKey = 'phishshield.theme.v1';
  const root = document.documentElement;
  const system = window.matchMedia?.('(prefers-color-scheme: dark)');
  const defaults = {
    theme: 'original',
    accent: '#7c3aed',
    glow: 55,
    glass: true,
    motion: true,
    density: 'comfortable',
    size: 'standard',
    collapsed: false,
    system: false,
  };
  const themes = ['original', 'dark', 'light', 'purple', 'oled'];
  const listeners = new Set();
  function normalize(p) {
    const next = { ...defaults };
    for (const k of ['glass', 'motion', 'collapsed', 'system'])
      if (typeof p?.[k] === 'boolean') next[k] = p[k];
    if (themes.includes(p?.theme)) next.theme = p.theme;
    if (/^#[0-9a-f]{6}$/i.test(p?.accent)) next.accent = p.accent;
    if (Number.isFinite(p?.glow)) next.glow = Math.min(100, Math.max(0, p.glow));
    if (p?.density === 'compact') next.density = p.density;
    if (['small', 'large'].includes(p?.size)) next.size = p.size;
    return next;
  }
  function read() {
    try {
      return normalize(
        JSON.parse(localStorage.getItem(key)) || {
          theme: localStorage.getItem(oldKey),
          collapsed: localStorage.psFold === '1',
        },
      );
    } catch {
      return { ...defaults };
    }
  }
  // Keep both button text and subtle accent links legible even with very pale picks.
  function tint(hex, lighten, limit) {
    let rgb = hex
      .slice(1)
      .match(/../g)
      .map((v) => parseInt(v, 16));
    function luminance() {
      return rgb.reduce((n, v, i) => {
        const c = v / 255;
        return n + [0.2126, 0.7152, 0.0722][i] * (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
      }, 0);
    }
    for (let i = 0; i < 40 && (lighten ? luminance() < limit : luminance() > limit); i++)
      rgb = rgb.map((v) => Math.round(0.94 * v + (lighten ? 15.3 : 0)));
    return 'rgb(' + rgb.join(',') + ')';
  }
  let prefs = read(),
    snapshot;
  const icon = document.querySelector('link[rel=icon]');
  if (icon) root.style.setProperty('--brand-image', 'url("' + icon.href + '")');
  function apply() {
    const mode = prefs.system ? (system?.matches ? 'dark' : 'light') : prefs.theme;
    const light = mode === 'light',
      flat = mode === 'dark' || mode === 'oled';
    snapshot = Object.freeze({ ...prefs, mode });
    Object.assign(root.dataset, {
      theme: mode,
      glass: String(prefs.glass),
      motion: String(prefs.motion),
      density: prefs.density,
      size: prefs.size,
    });
    const set = (k, v) => root.style.setProperty('--' + k, v);
    set('chosen', prefs.accent);
    set('button-tone', tint(prefs.accent, false, 0.16));
    set('ink', tint(prefs.accent, !light, light ? 0.115 : 0.46));
    set('haze', String(prefs.glow * (flat ? 0.0006 : light ? 0.0016 : 0.0036)));
    set('scale', prefs.size === 'small' ? 0.94 : prefs.size === 'large' ? 1.14 : 1);
    root.style.colorScheme = light ? 'light' : 'dark';
    document.body?.classList.toggle('folded', prefs.collapsed);
    const fold = document.getElementById('fold');
    fold?.setAttribute('aria-label', prefs.collapsed ? 'Expand sidebar' : 'Collapse sidebar');
    document
      .querySelectorAll('[data-mode]')
      .forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.mode === mode)));
    document.querySelectorAll('[data-pref]').forEach((c) => {
      if (c.type === 'checkbox') c.checked = prefs[c.dataset.pref];
      else c.value = prefs[c.dataset.pref];
    });
    const level = document.getElementById('glowLevel');
    if (level) level.textContent = prefs.glow + '%';
    const status = document.getElementById('themeStatus');
    if (status)
      status.textContent =
        (prefs.system ? 'System · ' : '') +
        {
          original: 'Original',
          dark: 'Dark',
          light: 'Light',
          purple: 'Midnight Purple',
          oled: 'OLED Black',
        }[mode];
    const quick = document.getElementById('palette');
    if (quick) quick.value = mode;
    const toggle = document.getElementById('themeToggleBtn');
    if (toggle) {
      toggle.setAttribute('aria-label', light ? 'Switch to dark appearance' : 'Switch to light appearance');
      toggle.setAttribute('aria-pressed', String(light));
    }
    for (const listener of listeners) listener();
  }
  function update(changes) {
    prefs = normalize({ ...prefs, ...changes });
    try {
      if (prefs.theme !== 'light') localStorage.setItem('phishshield.lastNight', prefs.theme);
      localStorage.setItem(key, JSON.stringify(prefs));
      localStorage.setItem(oldKey, prefs.theme);
      localStorage.psFold = prefs.collapsed ? '1' : '0';
    } catch {
      window.showToast?.('Preferences apply only to this tab.');
    }
    apply();
  }
  function choose(theme) {
    update({ theme, system: false });
  }
  window.shieldAppearance = {
    update,
    choose,
    reset: () => update(defaults),
    snapshot: () => snapshot,
    subscribe(fn) {
      listeners.add(fn);
      return () => listeners.delete(fn);
    },
  };
  system?.addEventListener?.('change', () => {
    if (prefs.system) apply();
  });
  window.addEventListener('storage', (e) => {
    if (!e.key || e.key === key) {
      prefs = read();
      apply();
    }
  });
  apply();
  document.addEventListener('DOMContentLoaded', () => {
    apply();
    const panel = document.getElementById('appearance');
    panel?.addEventListener('input', (e) => {
      const c = e.target,
        k = c.dataset.pref;
      if (k)
        update({ [k]: c.type === 'checkbox' ? c.checked : c.type === 'range' ? c.valueAsNumber : c.value });
    });
    panel?.addEventListener('click', (e) => {
      const b = e.target.closest('button');
      if (!b) return;
      if (b.dataset.mode) choose(b.dataset.mode);
      if (b.id === 'defaults') window.shieldAppearance.reset();
      if (b.id === 'resetTheme') choose('original');
    });
    document.getElementById('splash')?.remove();
    root.classList.add('painted');
  });
})();
