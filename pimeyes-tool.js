(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const CTRL_RE = /[^\x20-\x7E\u00A0-\uFFFF]/g;
  function san(str, max) { return String(str || '').replace(CTRL_RE, '').slice(0, max || 200); }
  function esc(str) { return String(str || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#x27;'); }

  const dropZone   = $('pimeyesDropZone');
  const fileInput  = $('pimeyesInput');
  const dropLabel  = $('pimeyesDropLabel');
  const previewBox = $('pimeyesPreview');
  const previewImg = $('pimeyesPreviewImg');
  const previewName = $('pimeyesPreviewName');
  const sourceSel  = $('pimeyesSource');
  const scanBtn    = $('pimeyesScanBtn');
  const clearBtn   = $('pimeyesClearBtn');
  const progressBlock = $('pimeyesProgressBlock');
  const statusText  = $('pimeyesStatusText');
  const pctText     = $('pimeyesPctText');
  const progressFill = $('pimeyesProgressFill');
  const logBlock    = $('pimeyesLogBlock');
  const errorBlock  = $('pimeyesErrorBlock');
  const errorMsg    = $('pimeyesErrorMsg');
  const errorHint   = $('pimeyesErrorHint');
  const resultsBlock = $('pimeyesResultsBlock');
  const resultsMeta = $('pimeyesResultsMeta');
  const resultsCount = $('pimeyesResultsCount');
  const gridBody    = $('pimeyesGridBody');

  const SOURCES = [
    { id: 'PimEyesBot',    label: 'PimEyesBot — full database' },
    { id: 'PimEyesBotFree', label: 'PimEyesBotFree — budget' },
    { id: 'VK',            label: 'VK' },
    { id: 'VkOk2020',      label: 'VK OK 2020' },
    { id: 'VkOk2022',      label: 'VK OK 2022' },
    { id: 'TikTok',        label: 'TikTok' },
    { id: 'ClubHouse',     label: 'ClubHouse' },
    { id: 'PublicPerson',  label: 'PublicPerson' },
    { id: 'FaceBook',      label: 'Facebook' },
    { id: 'Yandex',        label: 'Yandex Images — free, no credits' },
  ];

  let imageDataUrl = '';
  let currentData = null;
  let pollTimer = null;
  let pollStart = 0;

  function showError(msg, hint) {
    errorMsg.textContent = san(msg, 200);
    errorHint.textContent = hint ? san(hint, 200) : '';
    errorBlock.classList.add('show');
  }
  function clearError() { errorBlock.classList.remove('show'); errorMsg.textContent = ''; errorHint.textContent = ''; }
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

  // ---- Image handling ----
  function readAsDataUrl(file) {
    return new Promise((resolve, reject) => {
      const r = new FileReader();
      r.onload = () => resolve(String(r.result || ''));
      r.onerror = () => reject(new Error('Could not read file'));
      r.readAsDataURL(file);
    });
  }

  // Downscale large images client-side so the base64 payload stays small.
  function compressImage(dataUrl, maxDim, quality) {
    return new Promise((resolve, reject) => {
      const img = new Image();
      img.onload = () => {
        try {
          const scale = Math.min(1, maxDim / Math.max(img.width, img.height));
          const w = Math.max(1, Math.round(img.width * scale));
          const h = Math.max(1, Math.round(img.height * scale));
          const cv = document.createElement('canvas');
          cv.width = w; cv.height = h;
          const ctx = cv.getContext('2d');
          ctx.drawImage(img, 0, 0, w, h);
          resolve(cv.toDataURL('image/jpeg', quality));
        } catch (e) { reject(e); }
      };
      img.onerror = () => reject(new Error('Could not decode image'));
      img.src = dataUrl;
    });
  }

  async function handleFile(file) {
    if (!file) return;
    if (!/^image\/(jpeg|jpg|png|webp)$/.test(file.type)) {
      showError('Unsupported file type.', 'Use a JPEG, PNG or WEBP image.');
      return;
    }
    clearError();
    try {
      const raw = await readAsDataUrl(file);
      let processed = raw;
      try { processed = await compressImage(raw, 1280, 0.85); } catch (_) {}
      imageDataUrl = processed;
      previewImg.src = processed;
      previewBox.classList.add('show');
      previewName.textContent = file.name ? san(file.name, 80) : 'image';
      if (dropLabel) dropLabel.textContent = '// image loaded — ready to search';
    } catch (e) {
      showError(e.message || 'Could not load image', 'Try another file.');
    }
  }

  function resetImage() {
    imageDataUrl = '';
    previewImg.src = '';
    previewBox.classList.remove('show');
    previewName.textContent = '';
    if (fileInput) fileInput.value = '';
    if (dropLabel) dropLabel.textContent = '// drop a photo here or click to browse / JPEG · PNG · WEBP';
  }

  if (dropZone) {
    dropZone.addEventListener('click', () => { if (fileInput) fileInput.click(); });
    dropZone.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); if (fileInput) fileInput.click(); } });
    ['dragenter', 'dragover'].forEach(ev => dropZone.addEventListener(ev, (e) => { e.preventDefault(); e.stopPropagation(); dropZone.classList.add('drag'); }));
    ['dragleave', 'drop'].forEach(ev => dropZone.addEventListener(ev, (e) => { e.preventDefault(); e.stopPropagation(); dropZone.classList.remove('drag'); }));
    dropZone.addEventListener('drop', (e) => {
      const files = e.dataTransfer && e.dataTransfer.files;
      if (files && files.length) handleFile(files[0]);
    });
  }
  if (fileInput) fileInput.addEventListener('change', (e) => { if (e.target.files && e.target.files.length) handleFile(e.target.files[0]); });
  if (clearBtn) clearBtn.addEventListener('click', () => { resetImage(); clearError(); });

  // ---- Search flow ----
  function stopPolling() {
    if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
  }

  async function pollResult(id) {
    stopPolling();
    pollStart = Date.now();
    const elapsed = () => Math.round((Date.now() - pollStart) / 1000);
    setProgress(45, 'Searching database…');
    await new Promise((r) => {
      const tick = async () => {
        const secs = elapsed();
        const fake = Math.min(92, 45 + Math.round(secs * 1.2));
        setProgress(fake, `Searching database… ${secs}s`);
        try {
          const res = await fetch('/api/scan', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ action: 'pimeyes', mode: 'poll', id }),
          });
          const text = await res.text();
          let data;
          try { data = JSON.parse(text); } catch { throw new Error(text.slice(0, 160) || 'Invalid server response'); }
          if (!res.ok || data.error) {
            const msg = data.error || `HTTP ${res.status}`;
            if (res.status === 401) showError(msg, 'Please login with Discord first.');
            else if (res.status === 429) showError(msg, 'Please wait a moment and try again.');
            else showError(msg, 'Try again in a moment.');
            setProgress(100, 'Failed');
            clearInterval(timer);
            reject(new Error(msg));
            return;
          }
          if (data.status === 'success') {
            clearInterval(timer);
            resolve(data);
          } else if (data.status === 'failed') {
            clearInterval(timer);
            reject(new Error(data.items && data.items.length ? 'Search completed with errors' : 'No matches found for this image.'));
          }
        } catch (err) {
          clearInterval(timer);
          reject(err);
        }
      };
      const timer = setInterval(tick, 3500);
      tick();
    });
  }

  async function runSearch() {
    clearError();
    if (!imageDataUrl) { showError('Upload an image first.', 'Drop a photo into the zone above, or click to browse.'); return; }
    scanBtn.disabled = true;
    resultsBlock.classList.remove('show');
    progressBlock.classList.add('show');
    logBlock.innerHTML = '';
    setProgress(10, 'Preparing image…');
    log('Target image loaded', 'ok');
    try {
      setProgress(25, 'Submitting to PimEyes…');
      const source = sourceSel && sourceSel.value ? sourceSel.value : 'PimEyesBot';
      log(`Source channel: ${source}`, 'ok');
      const res = await fetch('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'pimeyes', image_base64: imageDataUrl, source_channel: source }),
      });
      const text = await res.text();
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
      log(`Search queued · id ${data.id}`, 'ok');
      try { window.dispatchEvent(new CustomEvent('mono:lookup-done', { detail: { tool: 'pimeyes', query: source, status: 'pending' } })); } catch (_) {}
      // Credit-free Yandex engine returns results synchronously in this response.
      if (data.status === 'success' && Array.isArray(data.items)) {
        currentData = data;
        setProgress(100, 'Complete');
        const secs = Math.round((Date.now() - pollStart) / 1000);
        log(`Done: ${(data.items || []).length} match(es) in ${secs}s · credit-free`, (data.items || []).length ? 'hit' : 'ok');
        renderResults(data);
        resultsBlock.classList.add('show');
        return;
      }
      const result = await pollResult(data.id);
      currentData = result;
      setProgress(100, 'Complete');
      log(`Done: ${(result.items || []).length} match(es) in ${Math.round((Date.now() - pollStart) / 1000)}s`, (result.items || []).length ? 'hit' : 'ok');
      renderResults(result);
      resultsBlock.classList.add('show');
    } catch (e) {
      showError(e.message || 'Search failed', 'Check your connection and try again.');
      setProgress(100, 'Failed');
    } finally {
      stopPolling();
      scanBtn.disabled = false;
    }
  }

  if (scanBtn) scanBtn.addEventListener('click', runSearch);

  // ---- Results ----
  function qualityPct(q) {
    const n = Number(q) || 0;
    return Math.max(0, Math.min(100, Math.round(n * 100)));
  }

  function renderResults(d) {
    const items = Array.isArray(d.items) ? d.items : [];
    const creditFree = d.creditFree === true;
    gridBody.innerHTML = '';
    resultsCount.textContent = `${items.length} match(es)`;
    resultsMeta.textContent = items.length
      ? `${items.length} web matches found · ${creditFree ? 'credit-free engine' : 'similarity-ranked'}`
      : 'No matches found for this image';

    if (!items.length) {
      const empty = document.createElement('div');
      empty.className = 'state state--empty';
      empty.style.gridColumn = '1/-1';
      empty.innerHTML = `
        <div class="state-icon">∅</div>
        <div class="state-title">No matches</div>
        <div class="state-desc">No public matches for this face were found in the selected source.</div>`;
      gridBody.appendChild(empty);
      return;
    }

    const sorted = items.slice().sort((a, b) => (Number(b.quality) || 0) - (Number(a.quality) || 0));
    sorted.forEach((it, idx) => {
      const cell = document.createElement('div');
      cell.className = 'ip-cell';
      const q = qualityPct(it.quality);
      const avatar = it.avatar
        ? `<img class="pimeyes-avatar" src="${esc(it.avatar)}" alt="match ${idx + 1}" loading="lazy" onerror="this.style.display='none';this.nextElementSibling.style.display='flex';" /><div class="pimeyes-avatar-ph" style="display:none;">∅</div>`
        : `<div class="pimeyes-avatar-ph">∅</div>`;
      const src = it.source_url
        ? `<a class="pimeyes-src" href="${esc(it.source_url)}" target="_blank" rel="noopener noreferrer">${esc(it.source_url)}</a>`
        : '<span class="pimeyes-src dim">no source url</span>';
      cell.innerHTML = `
        <div class="pimeyes-cell-top">
          <div class="pimeyes-thumb">${avatar}</div>
          <div class="pimeyes-cell-body">
            <div class="ip-cell-label">Match ${idx + 1} · <span style="color:var(--text-faint);letter-spacing:0">${esc(it.created_at || 'reverse match')}</span></div>
            <div class="ip-cell-val">${src}</div>
            <div class="pimeyes-quality">
              ${creditFree
                ? `<span class="pimeyes-quality-pct">visual match · free engine</span>`
                : `<div class="pimeyes-quality-bar"><div class="pimeyes-quality-fill" style="width:${q}%"></div></div>
              <span class="pimeyes-quality-pct">${q}% similar</span>`}
            </div>
          </div>
        </div>`;
      gridBody.appendChild(cell);
    });
  }

  // ---- Exports ----
  function copyText(text, lblId) {
    navigator.clipboard.writeText(text).then(() => {
      const el = $(lblId); if (!el) return; const old = el.textContent; el.textContent = 'Copied!'; setTimeout(() => el.textContent = old, 1400);
    }).catch(() => {});
  }
  function downloadBlob(blob, name) {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = name;
    a.click();
    URL.revokeObjectURL(a.href);
  }
  function safeName(s) { return String(s || 'pimeyes').replace(/[^a-z0-9]/gi, '_').slice(0, 60); }

  const $copy = $('pimeyesBtnCopy'); if ($copy) $copy.addEventListener('click', () => {
    if (!currentData) return;
    const lines = (currentData.items || []).map(it => `${Number(it.quality)||0}\t${it.source_url || ''}\t${it.created_at || ''}`);
    copyText(lines.join('\n'), 'pimeyesLblCopy');
  });
  const $txt = $('pimeyesBtnTxt'); if ($txt) $txt.addEventListener('click', () => {
    if (!currentData) return;
    const lines = [`PimEyes search · ${currentData.source_channel || 'PimEyesBot'}`, `Matches: ${(currentData.items||[]).length}`, '', ...(currentData.items||[]).map(it => `${Number(it.quality)||0}\t${it.source_url||''}\t${it.created_at||''}`)];
    downloadBlob(new Blob([lines.join('\n')], {type:'text/plain'}), `mono-pimeyes-${safeName(currentData.source_channel)}.txt`);
    if (window.monoUI) window.monoUI.toast('Downloaded TXT report');
  });
  const $json = $('pimeyesBtnJson'); if ($json) $json.addEventListener('click', () => {
    if (!currentData) return;
    downloadBlob(new Blob([JSON.stringify(currentData, null, 2)], {type:'application/json'}), `mono-pimeyes-${safeName(currentData.source_channel)}.json`);
    if (window.monoUI) window.monoUI.toast('Downloaded JSON report');
  });
  const $csv = $('pimeyesBtnCsv'); if ($csv) $csv.addEventListener('click', () => {
    if (!currentData) return;
    const escCsv = (v) => '"' + String(v||'').replace(/"/g,'""') + '"';
    const rows = [['Quality', 'Source URL', 'Found at']];
    (currentData.items || []).forEach(it => rows.push([String(Number(it.quality)||0), it.source_url || '', it.created_at || '']));
    downloadBlob(new Blob([rows.map(r=>r.map(escCsv).join(',')).join('\n')], {type:'text/csv'}), `mono-pimeyes-${safeName(currentData.source_channel)}.csv`);
    if (window.monoUI) window.monoUI.toast('Downloaded CSV report');
  });
  const $new = $('pimeyesBtnNew'); if ($new) $new.addEventListener('click', () => {
    resultsBlock.classList.remove('show');
    progressBlock.classList.remove('show');
    currentData = null;
    clearError();
    resetImage();
  });
})();
