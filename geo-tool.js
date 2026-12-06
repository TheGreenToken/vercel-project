(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const CTRL_RE = /[^\x20-\x7E -￿]/g;
  function san(str, max) { return String(str || '').replace(CTRL_RE, '').slice(0, max || 200); }
  function esc(str) { return String(str || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/\"/g,'&quot;').replace(/'/g,'&#x27;'); }

  const latInput = $('geoLat');
  const lonInput = $('geoLon');
  const scanBtn = $('geoScanBtn');
  const progressBlock = $('geoProgressBlock');
  const statusText = $('geoStatusText');
  const pctText = $('geoPctText');
  const progressFill = $('geoProgressFill');
  const logBlock = $('geoLogBlock');
  const errorBlock = $('geoErrorBlock');
  const errorMsg = $('geoErrorMsg');
  const errorHint = $('geoErrorHint');
  const resultsBlock = $('geoResultsBlock');
  const target = $('geoTarget');
  const meta = $('geoMeta');
  const resultsCount = $('geoResultsCount');
  const gridBody = $('geoGridBody');
  const stat1 = $('geoStat1');
  const stat2 = $('geoStat2');
  const geoHistorySection = $('geoHistorySection');
  const geoHistoryList = $('geoHistoryList');

  let currentData = null;
  let currentQuery = '';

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

  function val(v) { return (v === undefined || v === null || v === '' || (Array.isArray(v) && !v.length)) ? '—' : esc(v); }

  function buildCells(d) {
    const cells = [];
    const push = (label, value, cls) => cells.push({ label, value: val(value), cls: cls || '' });
    const a = d.address || {};
    push('Latitude', d.lat);
    push('Longitude', d.lon);
    push('House Number', a.houseNumber);
    push('Road / Street', a.road, 'mono-break');
    push('Neighbourhood', a.neighbourhood, 'mono-break');
    push('City', a.city);
    push('County', a.county);
    push('State', a.state);
    push('State District', a.stateDistrict);
    push('Postcode', a.postcode);
    push('Country', a.country);
    push('Country Code', a.countryCode);
    push('OSM Type', a.osmType);
    push('OSM ID', a.osmId);
    push('Place Type', a.type);
    push('Category', a.category);
    if (a.boundingBox && a.boundingBox.length === 4) {
      push('Bounding Box', a.boundingBox.join(', '), 'mono-break');
    }
    return cells;
  }

  function renderResults() {
    const d = currentData;
    if (!d) { gridBody.innerHTML = ''; resultsCount.textContent = ''; return; }

    // No address resolved — show a clear empty state, not a grid of dashes.
    if (!d.address || (!d.address.displayName && !d.address.country && !d.address.city)) {
      gridBody.innerHTML = '<div class="table-empty">// no address resolved at this coordinate</div>';
      resultsCount.textContent = d.note || 'No address found';
      return;
    }

    const cells = buildCells(d);
    gridBody.innerHTML = '';
    cells.forEach(c => {
      const cell = document.createElement('div');
      cell.className = 'ip-cell';
      cell.innerHTML = `
        <div class="ip-cell-label">${esc(c.label)}</div>
        <div class="ip-cell-val ${c.cls}">${c.value}</div>
      `;
      gridBody.appendChild(cell);
    });

    // full display name as a full-width cell
    if (d.address && d.address.displayName) {
      const cell = document.createElement('div');
      cell.className = 'ip-cell';
      cell.style.gridColumn = '1/-1';
      cell.innerHTML = `
        <div class="ip-cell-label">Full Address</div>
        <div class="ip-cell-val mono-break">${esc(d.address.displayName)}</div>
      `;
      gridBody.appendChild(cell);
    }

    // source badge
    if (d.source) {
      const cell = document.createElement('div');
      cell.className = 'ip-cell';
      cell.style.gridColumn = '1/-1';
      cell.innerHTML = `
        <div class="ip-cell-label">Data Source</div>
        <div class="ip-cell-val"><span class="badge">${esc(d.source)}</span></div>
      `;
      gridBody.appendChild(cell);
    }

    // map link
    const lat = d.lat, lon = d.lon;
    const mapLink = `https://www.openstreetmap.org/?mlat=${esc(lat)}&mlon=${esc(lon)}#map=18/${esc(lat)}/${esc(lon)}`;
    const mapCell = document.createElement('div');
    mapCell.className = 'ip-cell';
    mapCell.style.gridColumn = '1/-1';
    mapCell.innerHTML = `
      <div class="ip-cell-label">📍 Open on Map</div>
      <div class="ip-cell-val"><a class="map-link" href="${esc(mapLink)}" target="_blank" rel="noopener noreferrer">openstreetmap.org</a></div>
    `;
    gridBody.appendChild(mapCell);

    resultsCount.textContent = `${cells.length} fields resolved`;
  }

  function parseCoord(v, isLat) {
    const s = String(v || '').trim();
    if (!s) return null;
    const n = parseFloat(s);
    if (!isFinite(n)) return null;
    if (isLat && (n < -90 || n > 90)) return null;
    if (!isLat && (n < -180 || n > 180)) return null;
    return n;
  }

  async function runGeocode() {
    clearError();
    const lat = parseCoord(latInput.value, true);
    const lon = parseCoord(lonInput.value, false);
    if (lat == null || lon == null) {
      showError('Enter valid coordinates.', 'Latitude -90..90, longitude -180..180 (e.g. 52.5200, 13.4050)');
      return;
    }
    currentQuery = `${lat},${lon}`;
    scanBtn.disabled = true;
    progressBlock.classList.add('show');
    resultsBlock.classList.remove('show');
    logBlock.innerHTML = '';
    setProgress(10, 'Checking session...');
    log(`Target: ${lat}, ${lon}`, 'ok');
    try {
      setProgress(35, 'Resolving coordinates...');
      log('Reverse-geocoding coordinates...', 'ok');
      let fake = 35;
      const timer = setInterval(() => { fake = Math.min(85, fake + 4); setProgress(fake, 'Resolving address...'); }, 500);
      let res, text;
      try {
        res = await fetch('/api/geocode-reverse', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ lat, lon }),
        });
        text = await res.text();
      } finally { clearInterval(timer); }
      setProgress(90, 'Processing results...');
      let data;
      try { data = JSON.parse(text); } catch { throw new Error(text.slice(0, 160) || 'Invalid server response'); }
      if (!res.ok || data.error) {
        const msg = data.error || `HTTP ${res.status}`;
        if (res.status === 401) showError(msg, 'Please login with Discord first.');
        else if (res.status === 429) showError(msg, 'Please wait a moment and try again.');
        else showError(msg, 'Try again in a moment.');
        setProgress(100, 'Failed');
        return;
      }
      currentData = data;
      target.textContent = `${lat}, ${lon}`;
      const a = data.address || {};
      const bits = [a.city || a.town || a.village || '', a.country || '', a.postcode || ''].filter(Boolean);
      meta.textContent = bits.join(' · ') || (data.status === 'found' ? 'Address resolved' : data.note || 'No detailed address');
      stat1.textContent = lat;
      stat2.textContent = lon;
      setProgress(100, 'Complete');
      log(`Done: ${data.status} in ${data.durationMs}ms`, 'hit');
      renderResults();
      resultsBlock.classList.add('show');
      try { window.dispatchEvent(new CustomEvent('mono:lookup-done', { detail: { tool: 'geocode', query: currentQuery, status: data.status } })); } catch (_) {}
      saveHistory({ query: currentQuery, status: data.status, ts: Date.now() });
      loadHistory();
    } catch (e) {
      showError(e.message || 'Reverse geocode failed', 'Check your connection and try again.');
      setProgress(100, 'Failed');
    } finally {
      scanBtn.disabled = false;
    }
  }

  scanBtn.addEventListener('click', runGeocode);
  [latInput, lonInput].forEach(inp => {
    inp.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); runGeocode(); } });
  });

  $('geoBtnNew').addEventListener('click', () => {
    resultsBlock.classList.remove('show');
    progressBlock.classList.remove('show');
    clearError();
    latInput.value = '';
    lonInput.value = '';
    latInput.focus();
  });

  function copyText(text, lblId) {
    navigator.clipboard.writeText(text).then(() => {
      const el = $(lblId); if (!el) return; const old = el.textContent; el.textContent = 'Copied!'; setTimeout(() => el.textContent = old, 1400);
    }).catch(() => {});
  }
  $('geoBtnCopy').addEventListener('click', () => {
    if (!currentData) return;
    const lines = buildCells(currentData).map(c => `${c.label}\t${c.value}`);
    copyText(lines.join('\n'), 'geoLblCopy');
    if (window.monoUI) window.monoUI.flashBtn('geoLblCopy', 'Copied!');
  });
  $('geoBtnTxt').addEventListener('click', () => {
    if (!currentData) return;
    const lines = [
      `Coordinates: ${currentData.lat}, ${currentData.lon}`,
      `Status: ${currentData.status}`,
      '',
      ...buildCells(currentData).map(c => `${c.label}\t${c.value}`)
    ];
    const blob = new Blob([lines.join('\n')], {type:'text/plain'});
    const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = `mono-geocode-${currentQuery.replace(/[^a-z0-9.-]/gi,'_')}.txt`; a.click(); URL.revokeObjectURL(a.href);
    if (window.monoUI) window.monoUI.toast('Downloaded TXT report');
  });
  $('geoBtnJson').addEventListener('click', () => {
    if (!currentData) return;
    const blob = new Blob([JSON.stringify(currentData, null, 2)], {type:'application/json'});
    const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = `mono-geocode-${currentQuery.replace(/[^a-z0-9.-]/gi,'_')}.json`; a.click(); URL.revokeObjectURL(a.href);
    if (window.monoUI) window.monoUI.toast('Downloaded JSON report');
  });
  $('geoBtnCsv').addEventListener('click', () => {
    if (!currentData) return;
    const rows = [['Field', 'Value']];
    buildCells(currentData).forEach(c => rows.push([c.label, c.value.replace(/&amp;/g,'&').replace(/&lt;/g,'<').replace(/&gt;/g,'>').replace(/&quot;/g,'"').replace(/&#x27;/g,"'")]));
    const csv = rows.map(r => r.map(v => '"' + String(v).replace(/"/g, '""') + '"').join(',')).join('\n');
    const blob = new Blob([csv], {type:'text/csv'});
    const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = `mono-geocode-${currentQuery.replace(/[^a-z0-9.-]/gi,'_')}.csv`; a.click(); URL.revokeObjectURL(a.href);
    if (window.monoUI) window.monoUI.toast('Downloaded CSV report');
  });

  function saveHistory(entry) {
    try {
      const key = 'mono_geo_history';
      const list = JSON.parse(localStorage.getItem(key) || '[]');
      const filtered = list.filter(x => x.query !== entry.query);
      filtered.unshift(entry);
      localStorage.setItem(key, JSON.stringify(filtered.slice(0, 20)));
    } catch (_) {}
  }
  function loadHistory() {
    try {
      const list = JSON.parse(localStorage.getItem('mono_geo_history') || '[]');
      if (!Array.isArray(list) || !list.length) { geoHistorySection.style.display = 'none'; return; }
      geoHistorySection.style.display = 'block';
      geoHistoryList.innerHTML = '';
      list.forEach(item => {
        const row = document.createElement('div');
        row.className = 'history-row';
        const when = item.ts ? new Date(item.ts).toLocaleString() : '';
        const parts = String(item.query || '').split(',');
        row.innerHTML = `
          <div class="history-info">
            <div class="history-login">${esc(item.query || '')}</div>
            <div class="history-meta">${esc(item.status || '')}</div>
          </div>
          <div class="history-time">${esc(when)}</div>
          <button class="history-rescan" type="button" title="Recheck">↻</button>
        `;
        row.querySelector('.history-rescan').addEventListener('click', (e) => { e.stopPropagation(); if (parts.length === 2) { latInput.value = parts[0]; lonInput.value = parts[1]; runGeocode(); } });
        row.addEventListener('click', () => { if (parts.length === 2) { latInput.value = parts[0]; lonInput.value = parts[1]; runGeocode(); } });
        geoHistoryList.appendChild(row);
      });
    } catch (_) { geoHistorySection.style.display = 'none'; }
  }
  loadHistory();
})();
