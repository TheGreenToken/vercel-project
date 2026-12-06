(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const CTRL_RE = /[^\x20-\x7E\u00A0-\uFFFF]/g;
  function san(str, max) { return String(str || '').replace(CTRL_RE, '').slice(0, max || 200); }
  function esc(str) { return String(str || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#x27;'); }

  // ---- Tool tab router (hash-based) ----
  // Clean paths like /github-to-email redirect (server-side) to /#/github-to-email.
  // The SPA reads the hash and activates the matching tool. "#/" is the home page.
  const tabs = Array.from(document.querySelectorAll('.tool-tab[data-tool]'));
  const panels = { home: $('toolHome'), github: $('toolGithub'), email: $('toolEmail'), exposure: $('toolExposure'), ipExposure: $('toolIpExposure'), ip: $('toolIp'), domain: $('toolDomain'), username: $('toolUsername'), file: $('toolFile'), geo: $('toolGeo'), history: $('toolHistory') };
  const TOOL_PATHS = { home: '/', github: '/github-to-email', email: '/emailbreach', exposure: '/exposure-check', ipExposure: '/ip-exposure', ip: '/ip-lookup', domain: '/domain-lookup', username: '/username-search', file: '/file-metadata', geo: '/geo-to-address', history: '/activity' };
  const PATH_TO_TOOL = Object.fromEntries(Object.entries(TOOL_PATHS).map(([k, p]) => [p, k]));
  const TOOL_META = {
    github:     { title: "GitHub Scan",           cat: 'recon', icon: "<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.6\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M8 6 3 12l5 6\"/><path d=\"M16 6l5 6-5 6\"/><path d=\"M13.5 4l-3 16\"/></svg>", desc: 'Scan GitHub profiles for emails.',             quick: ['Fast / Deep', 'Public only', 'Live progress'] },
    email:      { title: "Breach Check",           cat: 'leaks',  icon: "<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.6\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><rect x=\"3\" y=\"5\" width=\"18\" height=\"14\" rx=\"2.5\"/><path d=\"M4 7.2l8 5.5L20 7.2\"/></svg>", desc: 'Check an email across breaches.',             quick: ['119 sources', 'Live lookups', 'Paginated'] },
    exposure:   { title: "Email Exposure",         cat: 'leaks',  icon: "<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.6\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M12 3l7 2.8v5.8c0 4.4-3 7-7 8.5-4-1.5-7-4.1-7-8.5V5.8L12 3z\"/><path d=\"M12 9.3v4\"/><path d=\"M12 16.4v.3\"/></svg>", desc: 'Leaked creds tied to an email.',             quick: ['Max pages', 'Credentials', 'Live progress'] },
    ipExposure: { title: "IP Exposure",            cat: 'leaks',  icon: "<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.6\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M12 3l7 2.8v5.8c0 4.4-3 7-7 8.5-4-1.5-7-4.1-7-8.5V5.8L12 3z\"/><rect x=\"9.8\" y=\"11\" width=\"4.4\" height=\"3.3\" rx=\"0.8\"/><path d=\"M11 11v-1.5a1 1 0 0 1 2 0V11\"/></svg>", desc: 'Leaked creds tied to an IP.',             quick: ['Max pages', 'Credentials', 'Live progress'] },
    ip:         { title: "IP Geolocation",       cat: 'location', icon: "<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.6\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><circle cx=\"12\" cy=\"12\" r=\"9\"/><path d=\"M3 12h18\"/><path d=\"M12 3c2.6 2.6 4 5.6 4 9s-1.4 6.4-4 9c-2.6-2.6-4-5.6-4-9s1.4-6.4 4-9z\"/></svg>", desc: 'Geolocate and investigate any host.',             quick: ['210 countries', 'CDN aware', 'Multi-IP'] },
    domain:     { title: "Domain Intel",          cat: 'recon',  icon: "<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.6\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><rect x=\"3\" y=\"4\" width=\"18\" height=\"6.5\" rx=\"2\"/><rect x=\"3\" y=\"13.5\" width=\"18\" height=\"6.5\" rx=\"2\"/><circle cx=\"7\" cy=\"7.2\" r=\"0.9\" fill=\"currentColor\" stroke=\"none\"/><circle cx=\"7\" cy=\"16.7\" r=\"0.9\" fill=\"currentColor\" stroke=\"none\"/></svg>", desc: 'Registration, DNS and certificates.',                              quick: ['WHOIS', 'DNS records', 'TLS certs'] },
    username:   { title: "Handle Search",        cat: 'recon',  icon: "<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.6\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><circle cx=\"12\" cy=\"8\" r=\"3.5\"/><path d=\"M5 20c0-3.6 3.1-6.2 7-6.2s7 2.6 7 6.2\"/></svg>", desc: 'Find a username across the web.',            quick: ['Multi-source', 'Live', 'Export'] },
    file:       { title: "File Forensics",          cat: 'files',  icon: "<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.6\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M6 3h8l4 4v14H6z\"/><path d=\"M14 3v4h4\"/><path d=\"M8.5 13h7M8.5 16h7\"/></svg>", desc: 'Hashes, EXIF and forensics on a file.',                    quick: ['6 hashes', 'EXIF / GPS', 'Drag and drop'] },
    geo:        { title: "Reverse Geocode",  cat: 'location', icon: "<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.6\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M12 21s-6.5-6.1-6.5-11A6.5 6.5 0 0 1 18.5 10c0 4.9-6.5 11-6.5 11z\"/><circle cx=\"12\" cy=\"10\" r=\"2.4\"/></svg>", desc: 'Latitude and longitude to an address.',             quick: ['Key-free', 'Multi-source', 'Export'] },
    history:    { title: "Lookup History",           cat: 'history', icon: "<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.6\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M4 6h1.6M4 12h1.6M4 18h1.6\"/><path d=\"M8.6 6h11M8.6 12h11M8.6 18h11\"/></svg>", desc: 'Your lookup activity, all in one place.',                     quick: ['Per-user', 'Neon-backed', 'Re-scan'] },
  };
  function normHash(h) { return (h || '').replace(/^#/, '').replace(/\/+$/, '') || '/'; }
  function toolFromHash() { return PATH_TO_TOOL[normHash(window.location.hash)] || null; }
  function toolFromPathname() {
    const p = (window.location.pathname || '').replace(/\/+$/, '') || '/';
    return PATH_TO_TOOL[p] || null;
  }
  function setToolHeader(name) {
    const head = $('toolPageHead');
    if (!head) return;
    if (name === 'home') { head.classList.remove('show'); return; }
    head.classList.add('show');
    const meta = TOOL_META[name];
    if (!meta) return;
    try {
      const bc = $('toolBreadcrumbName'); if (bc) bc.textContent = meta.title;
      const title = $('toolPageTitle'); if (title) title.textContent = meta.title;
      const cat = $('toolPageCat'); if (cat) cat.textContent = meta.cat;
      const icon = $('toolPageIcon'); if (icon) icon.innerHTML = meta.icon;
      const desc = $('toolPageDesc'); if (desc) desc.textContent = meta.desc;
      const quick = $('toolPageQuick'); if (quick) quick.innerHTML = meta.quick.map(q => '<span class="quick-item"><b>·</b> ' + q + '</span>').join('');
      const actions = $('toolPageActions');
      if (actions) {
        actions.innerHTML = '<a class="tool-page-action" href="#/">Toolkit</a>'
          + '<a class="tool-page-action ghost" href="#/activity">Activity</a>';
      }
      document.title = 'mono. — ' + meta.title;
    } catch (_) {}
  }
  function activateTool(name, opts) {
    tabs.forEach(t => t.classList.toggle('active', t.dataset.tool === name));
    Object.entries(panels).forEach(([k, el]) => { if (el) el.classList.toggle('active', k === name); });
    setToolHeader(name);
    try { localStorage.setItem('mono_tool', name); } catch (_) {}
    try { window.dispatchEvent(new CustomEvent('mono:tool-activated', { detail: name })); } catch (_) {}
    if (!(opts && opts.silent)) {
      const path = TOOL_PATHS[name];
      const target = '#' + path;
      if (window.location.hash !== target) {
        window.location.hash = target;
      }
    }
    try {
      if (name === 'home' && !(opts && opts.silent)) {
        const grid = $('homeToolkit');
        if (grid) grid.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }
    } catch (_) {}
  }
  tabs.forEach(t => t.addEventListener('click', (ev) => {
    ev.preventDefault();
    activateTool(t.dataset.tool);
  }));
  window.addEventListener('hashchange', () => {
    const name = toolFromHash();
    activateTool(name && panels[name] ? name : 'github', { silent: true });
  });

  // ---- Unified quick scan: auto-detect target type, route, prefill + run ----
  const QUICK_TYPES = {
    email:    { tool: 'email',    input: 'emailInput' },
    ip:       { tool: 'ip',       input: 'ipInput' },
    domain:   { tool: 'domain',   input: 'domainInput' },
    username: { tool: 'username', input: 'usernameInput' },
  };
  const QUICK_TLDS = /\.(com|org|net|io|dev|app|co|ai|info|biz|xyz|me|cc|tv|gov|edu|mil|uk|de|fr|eu|au|ca|in|jp|br|ru|cn|us|ch|at|nl|se|no|es|it|pl|be|dk|fi|nz|za|sg|hk|kr|tw|pt|gr|cz|hu|ro|sk|si|hr|bg|rs|ua|il|mx|tr|ar|cl)$/i;
  function detectQuickType(v) {
    v = (v || '').trim();
    if (!v) return null;
    if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v)) return 'email';
    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(v)) return 'ip';
    if (/::/.test(v) || /^[0-9a-fA-F]{1,4}(:[0-9a-fA-F]{1,4}){2,}$/.test(v)) return 'ip';
    if (v.includes('.') && QUICK_TLDS.test(v) && /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i.test(v)) return 'domain';
    if (!/\s/.test(v)) return 'username';
    return null;
  }
  function runQuickScan(value) {
    const type = detectQuickType(value);
    if (!type) { if (window.monoUI) window.monoUI.toast('Enter an email, username, IP or domain'); return; }
    const cfg = QUICK_TYPES[type];
    const clean = (value || '').trim();
    try { window.monoPendingScan = { type: type, value: clean }; } catch (_) {}
    activateTool(cfg.tool);
    try { window.dispatchEvent(new CustomEvent('mono:quick-scan', { detail: { type: type, value: clean, input: cfg.input } })); } catch (_) {}
    try { window.scrollTo({ top: 0, behavior: 'smooth' }); } catch (_) {}
  }

  // ---- Toolkit category filter (home page) — with loading/empty/reset states ----
  function applyToolkitFilter(cat) {
    const grid = $('toolGrid');
    if (!grid) return;
    const loading = $('toolkitLoading');
    const empty = $('toolkitEmpty');
    const items = Array.from(grid.querySelectorAll('.tool-index'));

    // loading skeleton flash
    if (loading) { loading.style.display = ''; }
    items.forEach(c => { c.style.display = 'none'; c.classList.remove('re-enter'); });
    if (empty) empty.style.display = 'none';

    // a brief skeleton so the loading state is visible, then settle
    try {
      setTimeout(() => {
        if (loading) loading.style.display = 'none';
        let visible = 0;
        items.forEach(c => {
          const show = cat === 'all' || c.dataset.cat === cat;
          c.style.display = show ? '' : 'none';
          if (show) { c.classList.add('re-enter'); visible++; }
        });
        if (empty) empty.style.display = visible === 0 ? '' : 'none';
      }, 260);
    } catch (_) {
      if (loading) loading.style.display = 'none';
      items.forEach(c => {
        const show = cat === 'all' || c.dataset.cat === cat;
        c.style.display = show ? '' : 'none';
        if (show) c.classList.add('re-enter');
      });
      if (empty) empty.style.display = items.length === 0 ? '' : 'none';
    }
  }
  function resetToolkitFilter() {
    const filterBar = $('toolkitFilter');
    if (filterBar) {
      filterBar.querySelectorAll('.filter-tab').forEach(b => b.classList.remove('active'));
      const allBtn = filterBar.querySelector('.filter-tab[data-cat="all"]');
      if (allBtn) allBtn.classList.add('active');
    }
    applyToolkitFilter('all');
  }
  try {
    const filterBar = $('toolkitFilter');
    if (filterBar) {
      filterBar.querySelectorAll('.filter-tab').forEach(btn => {
        btn.addEventListener('click', () => {
          filterBar.querySelectorAll('.filter-tab').forEach(b => b.classList.remove('active'));
          btn.classList.add('active');
          applyToolkitFilter(btn.dataset.cat);
        });
      });
    }
    const resetBtn = $('toolkitResetFilter');
    if (resetBtn) resetBtn.addEventListener('click', resetToolkitFilter);
    // Initial home load: reveal toolkit after a brief skeleton flash
    const grid = $('toolGrid');
    if (grid) {
      const loading = $('toolkitLoading');
      if (loading) {
        setTimeout(() => { if (loading) loading.style.display = 'none'; }, 400);
      }
    }
    // "Browse the toolkit" CTA → home + scroll to the toolkit grid (activateTool handles the scroll)
    const cta = $('homeCtaBtn');
    if (cta) {
      cta.addEventListener('click', (ev) => { ev.preventDefault(); activateTool('home'); });
    }
    // Unified quick scan → auto-detect, route, prefill + run
    const qsForm = $('quickScanForm');
    if (qsForm) {
      qsForm.addEventListener('submit', (ev) => {
        ev.preventDefault();
        const qv = ($('quickScanInput') && $('quickScanInput').value) || '';
        runQuickScan(qv);
      });
    }
  } catch (_) {}
  try {
    // If loaded directly at a tool path (server redirect not applied),
    // bounce to the hash form without a full reload.
    const direct = toolFromPathname();
    if (direct && panels[direct] && !window.location.hash) {
      window.location.hash = '#' + TOOL_PATHS[direct];
    }
    const initial = toolFromHash();
    if (initial && panels[initial]) activateTool(initial, { silent: true });
    else {
      let saved = null;
      try { saved = localStorage.getItem('mono_tool'); } catch (_) {}
      if (saved && panels[saved]) activateTool(saved, { silent: true });
      else activateTool('home', { silent: true });
    }
  } catch (_) {}

  // ---- Email tool ----
  const emailInput = $('emailInput');
  const scanBtn = $('emailScanBtn');
  const progressBlock = $('emailProgressBlock');
  const statusText = $('emailStatusText');
  const pctText = $('emailPctText');
  const progressFill = $('emailProgressFill');
  const subFill = $('emailSubFill');
  const logBlock = $('emailLogBlock');
  const errorBlock = $('emailErrorBlock');
  const errorMsg = $('emailErrorMsg');
  const errorHint = $('emailErrorHint');
  const resultsBlock = $('emailResultsBlock');
  const emailTarget = $('emailTarget');
  const emailMeta = $('emailMeta');
  const emailFoundCount = $('emailFoundCount');
  const emailCheckedCount = $('emailCheckedCount');
  const emailResultsCount = $('emailResultsCount');
  const emailTableBody = $('emailTableBody');
  const emailHistorySection = $('emailHistorySection');
  const emailHistoryList = $('emailHistoryList');

  let currentResults = [];
  let currentFilter = 'all';
  let currentEmail = '';

  function showError(msg, hint) {
    errorMsg.textContent = san(msg, 200);
    errorHint.textContent = hint ? san(hint, 200) : '';
    errorBlock.classList.add('show');
  }
  function clearError() { errorBlock.classList.remove('show'); errorMsg.textContent=''; errorHint.textContent=''; }
  function setProgress(pct, status) {
    const p = Math.max(0, Math.min(100, pct));
    progressFill.style.width = p + '%';
    pctText.textContent = Math.round(p) + '%';
    if (status) statusText.textContent = san(status, 120);
  }
  function log(line, cls) {
    const d = document.createElement('div');
    d.className = 'log-line' + (cls ? ' ' + cls : '');
    d.textContent = san(line, 300);
    logBlock.appendChild(d);
    logBlock.scrollTop = logBlock.scrollHeight;
  }

  function validateEmail(v) {
    const e = String(v || '').trim().toLowerCase();
    return /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$/.test(e) ? e : '';
  }

  function statusLabel(s) {
    if (s === 'found') return 'Found';
    if (s === 'not_found') return 'Not Found';
    if (s === 'rate_limit') return 'Rate Limit';
    if (s === 'inconclusive') return 'Inconclusive';
    return 'Error';
  }
  function statusClass(s) {
    if (s === 'found') return 'found';
    if (s === 'not_found') return 'notfound';
    if (s === 'rate_limit') return 'ratelimit';
    if (s === 'inconclusive') return 'inconclusive';
    return 'error';
  }

  function filteredResults() {
    if (currentFilter === 'found') return currentResults.filter(r => r.status === 'found');
    if (currentFilter === 'not_found') return currentResults.filter(r => r.status === 'not_found');
    if (currentFilter === 'error') return currentResults.filter(r => r.status === 'error' || r.status === 'rate_limit' || r.status === 'inconclusive');
    return currentResults;
  }

  function renderResults() {
    const rows = filteredResults();
    emailTableBody.innerHTML = '';
    if (!rows.length) {
      emailTableBody.innerHTML = '<div class="table-empty">// no results for this filter</div>';
      emailResultsCount.textContent = '0 shown';
      return;
    }
    rows.forEach(r => {
      const div = document.createElement('div');
      div.className = 'email-row';
      div.innerHTML = `
        <div class="email-service">${esc(r.name || 'Unknown')}</div>
        <div><span class="email-status ${statusClass(r.status)}">${esc(statusLabel(r.status))}</span></div>
        <div class="email-detail" title="${esc(r.detail || '')}">${esc(r.detail || '—')}</div>
        <div class="email-cat">${esc(r.category || '—')}</div>
      `;
      emailTableBody.appendChild(div);
    });
    const found = currentResults.filter(r => r.status === 'found').length;
    emailResultsCount.textContent = `${rows.length} shown · ${found} found · ${currentResults.length} checked`;
  }

  function setFilter(f) {
    currentFilter = f;
    ['All','Found','NotFound','Error'].forEach(name => {
      const id = 'emailFilter' + name;
      const btn = $(id);
      if (btn) btn.classList.toggle('active', name.toLowerCase().replace('notfound','not_found') === f || (name==='All' && f==='all') || (name==='Found' && f==='found') || (name==='NotFound' && f==='not_found') || (name==='Error' && f==='error'));
    });
    renderResults();
  }

  $('emailFilterAll').addEventListener('click', () => setFilter('all'));
  $('emailFilterFound').addEventListener('click', () => setFilter('found'));
  $('emailFilterNotFound').addEventListener('click', () => setFilter('not_found'));
  $('emailFilterError').addEventListener('click', () => setFilter('error'));

  function saveHistory(entry) {
    try {
      const key = 'mono_email_history';
      const list = JSON.parse(localStorage.getItem(key) || '[]');
      const filtered = list.filter(x => x.email !== entry.email);
      filtered.unshift(entry);
      localStorage.setItem(key, JSON.stringify(filtered.slice(0, 20)));
    } catch (_) {}
  }
  function loadHistory() {
    try {
      const list = JSON.parse(localStorage.getItem('mono_email_history') || '[]');
      if (!Array.isArray(list) || !list.length) { emailHistorySection.style.display = 'none'; return; }
      emailHistorySection.style.display = 'block';
      emailHistoryList.innerHTML = '';
      list.forEach(item => {
        const row = document.createElement('div');
        row.className = 'history-row';
        const when = item.ts ? new Date(item.ts).toLocaleString() : '';
        row.innerHTML = `
          <div class="history-info">
            <div class="history-login">${esc(item.email || '')}</div>
            <div class="history-meta">${Number(item.found||0)} found · ${Number(item.checked||0)} checked</div>
          </div>
          <div class="history-time">${esc(when)}</div>
          <button class="history-rescan" type="button" title="Recheck">↻</button>
        `;
        row.querySelector('.history-rescan').addEventListener('click', (e) => { e.stopPropagation(); emailInput.value = item.email || ''; runCheck(); });
        row.addEventListener('click', () => { emailInput.value = item.email || ''; runCheck(); });
        emailHistoryList.appendChild(row);
      });
    } catch (_) { emailHistorySection.style.display = 'none'; }
  }

  async function runCheck() {
    clearError();
    const email = validateEmail(emailInput.value);
    if (!email) { showError('Enter a valid email address.', 'Example: name@example.com'); return; }
    currentEmail = email;
    scanBtn.disabled = true;
    progressBlock.classList.add('show');
    resultsBlock.classList.remove('show');
    logBlock.innerHTML = '';
    setProgress(8, 'Checking session...');
    log(`Target: ${email}`, 'ok');
    try {
      setProgress(20, 'Running account presence checks across 119 services...');
      log('Dispatching checks to server modules...', 'ok');
      let fake = 20;
      const timer = setInterval(() => { fake = Math.min(72, fake + 2); setProgress(fake, 'Checking services...'); }, 900);
      let res, text;
      try {
        res = await fetch('/api/email-check', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email }),
        });
        text = await res.text();
      } finally { clearInterval(timer); }
      setProgress(75, 'Processing results...');
      let data;
      try { data = JSON.parse(text); } catch { throw new Error(text.slice(0, 160) || 'Invalid server response'); }
      if (!res.ok || data.error) {
        const msg = data.error || `HTTP ${res.status}`;
        if (res.status === 401) { showError(msg, 'Please login with Discord first.'); }
        else if (res.status === 429) { showError(msg, 'Please wait a moment and try again.'); }
        else showError(msg, 'Try again in a moment.');
        setProgress(100, 'Failed');
        return;
      }
      currentResults = Array.isArray(data.results) ? data.results : [];
      currentFilter = 'all';
      setFilter('all');
      emailTarget.textContent = san(email, 254);
      emailFoundCount.textContent = String(data.found ?? currentResults.filter(r=>r.status==='found').length);
      emailCheckedCount.textContent = String(data.checked ?? currentResults.length);
      const foundNames = currentResults.filter(r=>r.status==='found').map(r=>r.name).slice(0,6);
      const inconclusive = data.inconclusive ?? currentResults.filter(r=>r.status==='inconclusive').length;
      emailMeta.textContent = foundNames.length
        ? `Found on: ${foundNames.join(', ')}${currentResults.filter(r=>r.status==='found').length>6?'…':''}${inconclusive ? ` · ${inconclusive} inconclusive` : ''}`
        : `No public account presence detected by current modules${inconclusive ? ` · ${inconclusive} inconclusive` : ''}`;
      setProgress(100, 'Complete');
      log(`Done: ${data.found}/${data.checked} found in ${data.durationMs}ms`, 'hit');
      resultsBlock.classList.add('show');
      try { window.dispatchEvent(new CustomEvent('mono:lookup-done', { detail: { tool: 'email', query: email, status: (data.found > 0) ? 'found' : 'none' } })); } catch (_) {}
      saveHistory({ email, found: data.found || 0, checked: data.checked || 0, ts: Date.now() });
      loadHistory();
    } catch (e) {
      showError(e.message || 'Email check failed', 'Check your connection and try again.');
      setProgress(100, 'Failed');
    } finally {
      scanBtn.disabled = false;
    }
  }

  scanBtn.addEventListener('click', runCheck);
  emailInput.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); runCheck(); } });
  window.addEventListener('mono:quick-scan', (e) => { const d = e.detail || {}; if (d.input === 'emailInput' && d.value) { emailInput.value = d.value; runCheck(); } });

  $('emailBtnNew').addEventListener('click', () => {
    resultsBlock.classList.remove('show');
    progressBlock.classList.remove('show');
    clearError();
    emailInput.focus();
  });

  function copyText(text, lblId) {
    navigator.clipboard.writeText(text).then(() => {
      const el = $(lblId); if (!el) return; const old = el.textContent; el.textContent = 'Copied!'; setTimeout(() => el.textContent = old, 1400);
    }).catch(() => {});
  }
  $('emailBtnCopy').addEventListener('click', () => {
    const found = currentResults.filter(r=>r.status==='found').map(r=>r.name);
    copyText(found.join('\n'), 'emailLblCopy');
  });
  $('emailBtnTxt').addEventListener('click', () => {
    const lines = [`Email: ${currentEmail}`, `Found: ${currentResults.filter(r=>r.status==='found').length}/${currentResults.length}`, '', ...currentResults.map(r=>`${r.name}\t${statusLabel(r.status)}\t${r.detail||''}`)];
    const blob = new Blob([lines.join('\n')], {type:'text/plain'});
    const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = `mono-email-${currentEmail.replace(/[^a-z0-9]/gi,'_')}.txt`; a.click(); URL.revokeObjectURL(a.href);
    if (window.monoUI) window.monoUI.toast('Downloaded TXT report');
  });
  $('emailBtnJson').addEventListener('click', () => {
    const blob = new Blob([JSON.stringify({email:currentEmail, results:currentResults}, null, 2)], {type:'application/json'});
    const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = `mono-email-${currentEmail.replace(/[^a-z0-9]/gi,'_')}.json`; a.click(); URL.revokeObjectURL(a.href);
    if (window.monoUI) window.monoUI.toast('Downloaded JSON report');
  });
  $('emailBtnCsv').addEventListener('click', () => {
    const escCsv = (v) => '"' + String(v||'').replace(/"/g,'""') + '"';
    const rows = [['service','status','detail','category'], ...currentResults.map(r=>[r.name,statusLabel(r.status),r.detail||'',r.category||''])];
    const blob = new Blob([rows.map(r=>r.map(escCsv).join(',')).join('\n')], {type:'text/csv'});
    const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = `mono-email-${currentEmail.replace(/[^a-z0-9]/gi,'_')}.csv`; a.click(); URL.revokeObjectURL(a.href);
    if (window.monoUI) window.monoUI.toast('Downloaded CSV report');
  });

  loadHistory();
})();
