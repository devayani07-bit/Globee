'use strict';
(() => {
  const $ = (id) => document.getElementById(id),
    one = (s) => document.querySelector(s),
    all = (s) => [...document.querySelectorAll(s)];
  const sheet = $('sheet'),
    body = $('sheetBody'),
    server = !!one('meta[name="team-server"]');
  const settings = {
    statsGrid: 'Key metrics',
    priorityPanel: 'Review queue',
    insights: 'Activity chart',
    overviewAnalytics: 'Distribution & weekly activity',
    recentPanel: 'Recent scans',
  };
  if (!server) delete settings.insights;
  one('.activity-panel').id = 'recentPanel';
  function popup(title, content, actions = [], side = false) {
    sheet.classList.toggle('corner', side);
    $('sheetTitle').textContent = title;
    body.innerHTML = content;
    for (const [text, fn] of actions) {
      const b = document.createElement('button');
      b.textContent = text;
      b.className = 'menuAction';
      b.onclick = () => {
        sheet.close();
        fn();
      };
      body.append(b);
    }
    if (!sheet.open) sheet.showModal();
    $('dismiss').focus();
  }
  $('dismiss').onclick = () => sheet.close();
  sheet.onclick = (e) => {
    if (e.target === sheet && e.clientX !== 0) {
      const r = sheet.getBoundingClientRect();
      if (e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom)
        sheet.close();
    }
  };
  window.confirmClear = () =>
    new Promise((resolve) => {
      popup('Clear history?', '<p>All local scans and analyst notes will be permanently deleted.</p>', [
        ['Cancel', () => resolve(false)],
        ['Delete local history', () => resolve(true)],
      ]);
      sheet.addEventListener('close', () => resolve(false), { once: true });
    });
  let returnTo;
  window.drawerFocus = (open) => {
    if (open && !returnTo) {
      returnTo = document.activeElement;
      one('.app-layout').inert = true;
    }
    if (!open && returnTo) {
      one('.app-layout').inert = false;
      returnTo.focus();
      returnTo = null;
    }
  };
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && !sheet.open) closeMobileSidebar();
    if (e.key === 'Tab' && returnTo) {
      const els = all(
        '#scanDetailsModal button,#scanDetailsModal input,#scanDetailsModal textarea,#scanDetailsModal summary,#scanDetailsModal a',
      ).filter((el) => !el.disabled && el.offsetWidth);
      if (document.activeElement === els.at(e.shiftKey ? 0 : -1)) {
        e.preventDefault();
        els.at(e.shiftKey ? -1 : 0).focus();
      }
    }
  });
  const nav = (p) => () => showPage(p),
    team = () => $('teamShortcut').click();
  $('switchSpace').onclick = () =>
    popup(
      'Switch workspace',
      '<p>Personal scans stay in this browser. Team cases are shared explicitly.</p>',
      [
        ['Personal overview', nav('overview')],
        [account ? 'Shared team cases' : 'Team sign-in', team],
      ],
    );
  function widgets() {
    popup(
      'Dashboard settings',
      '<label>Display name on this device<input maxlength="32" id="nickname" placeholder="Your name"></label><label>Appearance<select id="palette"><option value="original">Original</option><option value="dark">Dark</option><option value="light">Light</option><option value="purple">Midnight Purple</option><option value="oled">OLED Black</option></select></label>' +
        Object.entries(settings)
          .map(
            ([id, name]) => '<label><input type="checkbox" data-widget="' + id + '"> ' + name + '</label>',
          )
          .join(''),
      [
        ['Done', () => {}],
        ['All settings', nav('settings')],
      ],
    );
    $('nickname').value = localStorage.psNick || '';
    $('nickname').oninput = (e) => {
      localStorage.psNick = e.target.value.trim();
      syncStudio();
    };
    $('palette').value = getTheme();
    $('palette').onchange = (e) => setTheme(e.target.value);
    all('[data-widget]').forEach((c) => {
      c.checked = localStorage['hide.' + c.dataset.widget] !== '1';
      c.onchange = () => {
        localStorage['hide.' + c.dataset.widget] = c.checked ? '0' : '1';
        syncStudio();
      };
    });
  }
  $('widgets').onclick = widgets;
  function guide(i = 0) {
    const steps = [
      [
        'Check a link',
        'Paste a URL into the scanner or try a labeled example. Samples are saved in local history.',
      ],
      [
        'Review a finding',
        'Choose Investigate to compare previous scores, add notes or mark a false positive.',
      ],
      [
        'Prepare a report',
        'Use Reports to choose a period. Use Investigations for a handoff without URLs or notes.',
      ],
    ];
    popup(steps[i][0], '<p>Step ' + (i + 1) + ' of 3</p><p>' + steps[i][1] + '</p>', [
      [i === 2 ? 'Start scanning' : 'Next', () => (i === 2 ? nav('scanner')() : guide(i + 1))],
    ]);
  }
  one('.top-avatar').onclick = () =>
    popup(
      account?.name || localStorage.psNick || 'Guest',
      '<p>' + escapeHtml(account?.role || 'Personal workspace') + '</p>',
      [
        ['Dashboard settings', widgets],
        ['Quick tour', () => guide()],
        [account ? 'Team workspace' : 'Team sign-in', team],
        ...(document.fullscreenEnabled
          ? [
              [
                document.fullscreenElement ? 'Exit full screen' : 'Full screen',
                async () => {
                  try {
                    await (document.fullscreenElement
                      ? document.exitFullscreen()
                      : document.documentElement.requestFullscreen());
                  } catch {
                    showToast('Full screen unavailable', 'error');
                  }
                },
              ],
            ]
          : []),
        ...(account ? [['Sign out', () => $('logout').click()]] : []),
      ],
      true,
    );
  $('tipButton').onclick = () => {
    const list = state.scans
      .filter(
        (s) =>
          (s.riskLevel !== 'Low' || s.starred || s.note || s.review) && (!s.review || s.review === 'Open'),
      )
      .sort(priority);
    popup(
      'Notifications',
      '<p>' + list.length + ' open local reviews</p>',
      [
        ...list.slice(0, 4).map((s) => [s.hostname + ' · ' + s.riskLevel, () => openScanModal(s.id)]),
        ['All investigations', nav('cases')],
      ],
      true,
    );
  };
  $('exportMenu').onclick = () =>
    popup(
      'Export report',
      '<p>Includes private URLs. The current period is ' +
        escapeHtml($('period').selectedOptions[0].textContent) +
        '.</p>',
      [
        ['Choose dates & preview', nav('reports')],
        ['Download CSV', () => exportCSV()],
        ['Download summary', exportSummaryReport],
        [
          'Print / Save PDF',
          () => {
            showPage('reports');
            $('printReport').click();
          },
        ],
      ],
    );
  function fold(value) {
    document.body.classList.toggle('folded', value);
    $('fold').setAttribute('aria-label', value ? 'Expand sidebar' : 'Collapse sidebar');
  }
  fold(localStorage.psFold === '1');
  $('fold').onclick = () => {
    if(window.shieldAppearance)return window.shieldAppearance.update({collapsed: !window.shieldAppearance.snapshot().collapsed});
    localStorage.psFold = localStorage.psFold === '1' ? '0' : '1';
    fold(localStorage.psFold === '1');
  };
  all('.nav-item').forEach((b) => {
    b.title = b.querySelector('span').textContent;
    b.setAttribute('aria-label', b.title);
  });
  window.syncStudio = () => {
    const name = account?.name || localStorage.psNick;
    $('welcome').innerHTML = name
      ? 'Welcome back, <span>' + escapeHtml(name) + '</span>'
      : 'Welcome to <span>PhishShield</span>';
    if (!account) {
      one('.profile-info h4').textContent = name || 'Guest';
      all('.avatar,.top-avatar').forEach((el) => (el.textContent = (name || 'G')[0].toUpperCase()));
    }
    for (const id of Object.keys(settings))
      $(id).classList.toggle('off', localStorage['hide.' + id] === '1');
    if (one('#page-overview.active') && !$('insights').classList.contains('off'))
      window.paintActivity?.(state.scans, window.teamRecords);
    all('.legend>div').forEach((el, i) => {
      el.tabIndex = 0;
      el.setAttribute('role', 'button');
      el.onclick = () => {
        risk = ['High', 'Medium', 'Low'][i];
        page = 0;
        showPage('history');
      };
      el.onkeydown = (e) => {
        if (e.key === 'Enter') el.click();
      };
    });
    if (document.documentElement.dataset.motion!=='false' && !matchMedia('(prefers-reduced-motion: reduce)').matches)
      all('.active .stat-card h2').forEach((h) => {
        if (h.dataset.counted) return;
        h.dataset.counted = '1';
        const n = Number(h.textContent);
        if (!n) return;
        const start = performance.now();
        function tick(t) {
          const p = Math.max(0, Math.min(1, (t - start) / 280));
          h.textContent = Math.round(n * p);
          if (p < 1) requestAnimationFrame(tick);
        }
        requestAnimationFrame(tick);
      });
  };
  window.decorateLogin = () => {
    const pass = $('login').elements.password;
    pass.parentElement.insertAdjacentHTML(
      'afterend',
      '<div class="actions"><label><input type="checkbox" id="reveal"> Show password</label><meter aria-label="Password strength estimate" id="strength" min="0" max="4" value="0"></meter></div>',
    );
    $('reveal').onchange = (e) => (pass.type = e.target.checked ? 'text' : 'password');
    pass.oninput = () => {
      $('strength').value = [
        pass.value.length >= 12,
        pass.value.length >= 16,
        /\d/.test(pass.value),
        /[^a-z0-9]/i.test(pass.value),
      ].filter(Boolean).length;
    };
    const art = one('.radarArt').cloneNode(true);
    art.className = 'authArt';

    art.insertAdjacentHTML('beforeend', '<h2>PhishShield</h2><p>Team workspace</p>');
    $('team').prepend(art);
  };
  let risk = '',
    source = '',
    page = 0,
    key = 'createdAt',
    dir = -1;
  const pager = document.createElement('div');
  pager.className = 'pager';
  one('#page-history .table-wrapper').after(pager);
  one('.history-controls').insertAdjacentHTML(
    'afterbegin',
    '<button id="filters" class="ghost">Filters</button>',
  );
  $('filters').onclick = () => {
    popup(
      'Filter history',
      '<label>Risk level<select id="level"><option value="">All levels</option><option>High</option><option>Medium</option><option>Low</option></select></label><label>Source<select id="origin"><option value="">All sources</option><option>URL</option><option>QR</option><option>Bulk</option><option>Sample</option></select></label>',
      [
        [
          'Apply filters',
          () => {
            risk = $('level').value;
            source = $('origin').value;
            page = 0;
            renderHistoryTable();
          },
        ],
        [
          'Reset',
          () => {
            risk = source = '';
            page = 0;
            renderHistoryTable();
          },
        ],
      ],
    );
    $('level').value = risk;
    $('origin').value = source;
  };
  all('#page-history th').forEach((th, i) => {
    const b = document.createElement('button');
    b.textContent = th.textContent + ' ↕';
    th.replaceChildren(b);
    b.onclick = () => {
      const next = ['scannedURL', 'source', 'riskScore', 'createdAt'][i];
      dir = key === next ? -dir : 1;
      key = next;
      page = 0;
      renderHistoryTable();
      all('#page-history th').forEach((t) => t.removeAttribute('aria-sort'));
      th.setAttribute('aria-sort', dir === 1 ? 'ascending' : 'descending');
    };
  });
  $('historySearchInput').addEventListener('input', () => (page = 0), true);
  $('clearSearchBtn').addEventListener(
    'click',
    () => {
      page = 0;
      risk = source = '';
    },
    true,
  );
  window.pageRows = (rows) => {
    const list = rows
      .filter((s) => (!risk || s.riskLevel === risk) && (!source || (s.source || 'URL') === source))
      .sort(
        (a, b) =>
          dir * (key === 'riskScore' ? a[key] - b[key] : String(a[key]).localeCompare(String(b[key]))),
      );
    const end = Math.max(0, Math.ceil(list.length / 10) - 1);
    page = Math.min(page, end);
    $('filters').textContent = [risk, source].filter(Boolean).join(' · ') || 'Filters';
    pager.innerHTML =
      '<button class="ghost">Previous</button><span>' +
      list.length +
      ' results · ' +
      (page + 1) +
      ' / ' +
      (end + 1) +
      '</span><button class="ghost">Next</button>';
    const [prev, next] = pager.querySelectorAll('button');
    prev.disabled = !page;
    next.disabled = page === end;
    prev.onclick = () => {
      page--;
      renderHistoryTable();
    };
    next.onclick = () => {
      page++;
      renderHistoryTable();
    };
    return list.slice(page * 10, page * 10 + 10);
  };
  document.addEventListener('click', async (e) => {
    const b = e.target.closest('button');
    if (!b) return;
    const d = b.dataset;
    if ('paste' in d || 'clear' in d) {
      const field = b.form.querySelector('input');
      field.focus();
      try {
        field.value = 'paste' in d ? (await navigator.clipboard.readText()).trim() : '';
      } catch {
        showToast('Use Ctrl + V to paste into the field.');
      }
    }
    const s = state.scans.find((v) => v.id === (d.copy || d.more || d.repeat || d.savefile));
    if (!s) return;
    const save = () =>
      downloadBlob(
        [
          s.scannedURL,
          s.riskLevel + ' · ' + s.riskScore + '/100',
          formatDateTime(s.createdAt),
          ...Object.entries(reportFacts(s)).map((row) => row.join(' · ')),
          ...s.indicators.map((i) => i.label),
        ].join('\n'),
        'PhishShield-Scan.txt',
        'text/plain',
      );
    const copy = async () => {
      try {
        await navigator.clipboard.writeText(s.scannedURL);
        showToast('URL copied');
      } catch {
        showToast('Clipboard unavailable', 'error');
      }
    };
    if (d.copy) copy();
    if (d.more)
      popup('Scan actions', '<p>' + escapeHtml(s.hostname) + '</p>', [
        ['Investigate', () => openScanModal(s.id)],
        ['Copy URL', copy],
        ['Download report', save],
      ]);
    if (d.savefile) save();
    if (d.repeat) runScan(s.scannedURL, b.closest('.scan-result').parentElement, true, null, s.source);
  });
  if (server) {
    const status = one('.system-status');
    async function check() {
      if (document.hidden) return;
      let active = false;
      try {
        active = (await api('health')).status === 'ready';
      } catch {}
      status.innerHTML = '<span class="status-dot"></span>' + (active ? 'Connected' : 'Local only');
      status.classList.toggle('offline', !active);
    }
    check();
    setInterval(check, 60000);
    $('insights').innerHTML = '<div class="skeleton" role="status">Loading activity…</div>';
    const js = document.createElement('script');
    js.src = '/insights.js?v=51';
    js.onerror = () => {
      $('insights').replaceChildren();
      showToast('Activity chart unavailable. Weekly charts still work.');
    };
    document.addEventListener('DOMContentLoaded', () => document.head.append(js));
  }
})();
