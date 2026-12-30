let ME = null;
let STATUS = null;
let PENDING_FILE = null;

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
function safeUrl(u, allowMailto = false) {
  if (!u) return null;
  const trimmed = String(u).trim();
  if (/^https?:\/\//i.test(trimmed)) return trimmed;
  if (allowMailto && /^mailto:/i.test(trimmed)) return trimmed;
  return null;
}
function safeModrinthCdnUrl(u) {
  const clean = safeUrl(u, false);
  if (!clean) return null;
  try {
    const parsed = new URL(clean);
    if (parsed.protocol === 'https:' && parsed.hostname === 'cdn.modrinth.com') return clean;
  } catch {}
  return null;
}
function fmtBytes(n) {
  if (n >= 1e9) return (n / 1e9).toFixed(2) + ' GB';
  if (n >= 1e6) return (n / 1e6).toFixed(1) + ' MB';
  if (n >= 1e3) return (n / 1e3).toFixed(1) + ' KB';
  return n + ' B';
}
function prefersReducedMotion() {
  return Boolean(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
}

function toast(msg, kind = 'ok') {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.className = 'toast ' + kind;
  void t.offsetWidth;
  t.classList.add('show');
  clearTimeout(window._tTimer);
  window._tTimer = setTimeout(() => { t.classList.remove('show'); }, kind === 'err' ? 4500 : 2600);
}

function swapContent(el, htmlOrFn, animate = true) {
  if (!el) return;
  const apply = () => {
    if (typeof htmlOrFn === 'function') htmlOrFn(el);
    else el.innerHTML = htmlOrFn;
  };
  if (!animate || prefersReducedMotion() || !el.innerHTML.trim()) {
    el.classList.remove('fading');
    apply();
    return;
  }
  const seq = (el._swapSeq || 0) + 1;
  el._swapSeq = seq;
  el.classList.add('fade-swap', 'fading');
  setTimeout(() => {
    if (el._swapSeq !== seq) return;
    apply();
    requestAnimationFrame(() => {
      if (el._swapSeq !== seq) return;
      el.classList.remove('fading');
    });
  }, 115);
}

async function copyText(txt, label = 'Copied to clipboard', btn = null) {
  let ok = false;
  let lastErr = '';
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(txt);
      ok = true;
    }
  } catch (e) {
    lastErr = e && e.message ? e.message : String(e);
  }
  if (!ok) {
    try {
      const ta = document.createElement('textarea');
      ta.value = txt;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.top = '-9999px';
      ta.style.left = '-9999px';
      document.body.appendChild(ta);
      ta.focus();
      ta.select();
      ok = document.execCommand('copy');
      document.body.removeChild(ta);
      if (!ok) lastErr = lastErr || 'browser blocked clipboard write';
    } catch (e) {
      lastErr = e && e.message ? e.message : String(e);
    }
  }
  if (ok) {
    toast(label, 'ok');
    if (btn) {
      const orig = btn.dataset.origText || btn.textContent;
      btn.dataset.origText = orig;
      btn.textContent = '✓ Copied';
      clearTimeout(btn._cTimer);
      btn._cTimer = setTimeout(() => { btn.textContent = orig; }, 1600);
    }
  } else {
    toast('Failed to copy: ' + (lastErr || 'unknown error'), 'err');
  }
}

document.addEventListener('click', (e) => {
  const btn = e.target.closest('[data-copy]');
  if (!btn) return;
  copyText(btn.dataset.copy, btn.dataset.copyLabel || 'Copied to clipboard', btn);
});

async function api(path, opts = {}) {
  const headers = Object.assign({}, opts.headers || {});
  if (ME && ME.csrf_token && opts.method && opts.method !== 'GET') {
    headers['X-CSRF-Token'] = ME.csrf_token;
  }
  const resp = await fetch(path, Object.assign({}, opts, { headers }));
  if (resp.status === 401) {
    location.href = '/auth/login';
    throw new Error('Authentication required');
  }
  const text = await resp.text();
  let data = null;
  try { data = JSON.parse(text); } catch { data = { error: text }; }
  if (!resp.ok) {
    throw new Error(data.error || text || ('HTTP ' + resp.status));
  }
  return data;
}

function uploadWithProgress(url, body, opts = {}) {
  const {
    method = 'POST',
    contentType = 'application/octet-stream',
    onUploadProgress = null,
    onProcessing = null,
  } = opts;
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open(method, url, true);
    if (contentType) xhr.setRequestHeader('Content-Type', contentType);
    if (ME && ME.csrf_token && method !== 'GET' && method !== 'HEAD') {
      xhr.setRequestHeader('X-CSRF-Token', ME.csrf_token);
    }
    const startedAt = Date.now();
    xhr.upload.onprogress = (e) => {
      if (onUploadProgress && e.lengthComputable && e.total > 0) {
        const elapsedSec = Math.max(0.1, (Date.now() - startedAt) / 1000);
        onUploadProgress({
          loaded: e.loaded,
          total: e.total,
          pct: (e.loaded / e.total) * 100,
          speedBytesPerSec: e.loaded / elapsedSec,
        });
      }
    };
    xhr.upload.onload = () => {
      if (onProcessing) onProcessing();
    };
    xhr.onload = () => {
      if (xhr.status === 401) {
        location.href = '/auth/login';
        reject(new Error('Authentication required'));
        return;
      }
      let data = null;
      try { data = JSON.parse(xhr.responseText); } catch {}
      if (xhr.status < 200 || xhr.status >= 300) {
        const msg = (data && data.error) || (xhr.responseText ? xhr.responseText.slice(0, 300) : `HTTP ${xhr.status}`);
        reject(new Error(msg));
        return;
      }
      resolve(data);
    };
    xhr.onerror = () => reject(new Error('Network error during upload'));
    xhr.ontimeout = () => reject(new Error('Upload timed out'));
    xhr.send(body);
  });
}

function renderSimpleProgressUi(box, idPrefix, title, detail = 'Starting…', pct = 0, indeterminate = false) {
  if (!box) return;
  box.innerHTML = `
    <div class="prog-card" style="margin-top:0">
      <div class="prog-head">
        <b id="${idPrefix}-label">${esc(title)}</b>
        <span id="${idPrefix}-pct" class="muted">${indeterminate ? '…' : Math.round(pct) + '%'}</span>
      </div>
      <div class="prog-track"><div id="${idPrefix}-fill" class="prog-fill ${indeterminate ? 'indet' : ''}" style="${indeterminate ? '' : 'width:' + Math.max(0, Math.min(100, pct)) + '%'}"></div></div>
      <div id="${idPrefix}-detail" class="prog-detail">${esc(detail)}</div>
    </div>
  `;
}

function updateSimpleProgressUi(idPrefix, title, pct, detail, indeterminate = false) {
  const lbl = document.getElementById(idPrefix + '-label');
  const pctEl = document.getElementById(idPrefix + '-pct');
  const fill = document.getElementById(idPrefix + '-fill');
  const det = document.getElementById(idPrefix + '-detail');
  if (lbl && title != null) lbl.textContent = title;
  if (pctEl) pctEl.textContent = indeterminate ? '…' : `${Math.round(pct)}%`;
  if (fill) {
    fill.classList.toggle('indet', indeterminate);
    if (!indeterminate) fill.style.width = `${Math.max(0, Math.min(100, pct))}%`;
  }
  if (det && detail != null) det.textContent = detail;
}

const VALID_TABS = new Set(['packs', 'builder', 'history', 'publish', 'tokens', 'keys', 'storage']);
let ACTIVE_TAB = null;
let TAB_TRANSITION_SEQ = 0;

function activateTab(tab, updateHistory = true) {
  if (!VALID_TABS.has(tab)) tab = 'packs';
  const prevTab = ACTIVE_TAB;
  ACTIVE_TAB = tab;
  document.querySelectorAll('.tab').forEach(b => b.classList.toggle('active', b.dataset.tab === tab));
  try { localStorage.setItem('packsync_admin_tab', tab); } catch {}
  if (updateHistory && location.hash !== '#' + tab) {
    history.replaceState(null, '', '#' + tab);
  }

  const nextPanel = document.getElementById('tab-' + tab);
  const curPanel = document.querySelector('.panel.active');
  const seq = ++TAB_TRANSITION_SEQ;

  const showNext = (withFadeIn) => {
    document.querySelectorAll('.panel').forEach(p => {
      if (p !== nextPanel) {
        p.classList.remove('active', 'fading-out', 'fading-in');
      }
    });
    if (nextPanel) {
      nextPanel.classList.remove('fading-out');
      if (withFadeIn && !prefersReducedMotion()) {
        nextPanel.classList.add('active', 'fading-in');
        void nextPanel.offsetWidth;
        requestAnimationFrame(() => {
          if (TAB_TRANSITION_SEQ !== seq) return;
          nextPanel.classList.remove('fading-in');
        });
      } else {
        nextPanel.classList.remove('fading-in');
        nextPanel.classList.add('active');
      }
    }
  };

  if (curPanel && curPanel !== nextPanel && prevTab !== null && !prefersReducedMotion()) {
    curPanel.classList.remove('fading-in');
    curPanel.classList.add('fading-out');
    setTimeout(() => {
      if (TAB_TRANSITION_SEQ !== seq) return;
      showNext(true);
    }, 140);
  } else {
    showNext(prevTab === null || curPanel !== nextPanel);
  }

  if (ME) {
    if (tab === 'tokens') loadTokens();
    if (tab === 'storage') loadAudit();
    if (tab === 'builder') initBuilder();
    if (tab === 'history') loadHistoryTab();
  }
}

document.querySelectorAll('.tab').forEach(btn => {
  btn.addEventListener('click', () => activateTab(btn.dataset.tab, true));
});

window.addEventListener('hashchange', () => {
  const h = location.hash.replace(/^#/, '');
  if (VALID_TABS.has(h)) activateTab(h, false);
});

function initialTab() {
  const fromHash = location.hash.replace(/^#/, '');
  if (VALID_TABS.has(fromHash)) return fromHash;
  try {
    const saved = localStorage.getItem('packsync_admin_tab');
    if (VALID_TABS.has(saved)) return saved;
  } catch {}
  return 'packs';
}

async function logout() {
  disconnectEvents();
  let endUrl = null;
  try {
    const res = await api('/auth/logout', { method: 'POST' });
    if (res && res.end_session_url) endUrl = safeUrl(res.end_session_url);
  } catch {}
  location.href = endUrl || '/';
}

async function loadAll() {
  ME = await api('/api/admin/me');
  document.getElementById('userPill').textContent = ME.user;
  if (ME.bound_key_id) {
    const bp = document.getElementById('keyBindPill');
    bp.style.display = 'inline-flex';
    bp.textContent = 'Bound key: ' + ME.bound_key_id.slice(0, 12) + '…';
    bp.title = ME.bound_key_id + ' (click to copy)';
    bp.dataset.copy = ME.bound_key_id;
    bp.dataset.copyLabel = 'Copied Bound Key ID ' + ME.bound_key_id.slice(0, 12) + '…';
  }
  if (ME.server_binary) {
    const sb = ME.server_binary;
    const osLabel = sb.os === 'linux' ? 'Linux' : sb.os;
    const label = `Download packsync-srv (${osLabel} ${sb.arch})`;
    const tip = `Download packsync-srv v${sb.version} (${osLabel} ${sb.arch} binary only; other OSes should build from source)`;
    document.querySelectorAll('[data-dl-cli]').forEach(btn => {
      btn.textContent = label;
      btn.title = tip;
    });
  }
  const base = ME.public_base_url || location.origin;
  document.getElementById('cmdBundle').textContent =
    `packsync-srv bundle ./packs-src/my-pack \\\n  --base-url ${base} \\\n  --server ${base} \\\n  --key ~/keys/op.key \\\n  --out release.psbundle`;
  document.getElementById('cmdPush').textContent =
    `export PACKSYNC_PUSH_TOKEN="pst_..."\npacksync-srv push ./packs-src/my-pack \\\n  --server ${base} \\\n  --key ~/keys/op.key \\\n  --token-env PACKSYNC_PUSH_TOKEN`;
  const addMaintEl = document.getElementById('cmdAddMaintainer');
  if (addMaintEl) {
    addMaintEl.textContent =
      `# 1. New maintainer generates their offline operational keypair (never share *.key!):\n` +
      `packsync-srv keygen --out ~/keys/op.key --pub-out op.pub.json --label "friend-op"\n\n` +
      `# 2. Propose adding their public key + Authentik sub: principal, then 2-of-3 co-sign with cold Root keys:\n` +
      `packsync-srv keyset propose --server ${base} \\\n` +
      `  --add op.pub.json --roles pack,index --principal sub:<authentik_sub> \\\n` +
      `  --key ~/keys/m1-root.key -o keys-next.psproposal\n` +
      `packsync-srv cosign keys-next.psproposal --key ~/keys/m2-root.key \\\n` +
      `  --push --server ${base} --token-env PACKSYNC_PUSH_TOKEN\n\n` +
      `# 3. Add them to your Authentik maintainers group and seed their workstation trust cache once:\n` +
      `packsync-srv trust init --server ${base} --root-keys ./packsync-root.json`;
  }

  await refreshStatus();
  activateTab(initialTab(), true);
  initLiveEvents();
}

async function refreshStatus() {
  STATUS = await api('/api/admin/status');
  const totalVariants = STATUS.packs.reduce((a, p) => a + p.variants.length, 0);
  document.getElementById('statsGrid').innerHTML = `
    <div class="stat"><div class="label">Packs</div><div class="val">${STATUS.packs.length}</div></div>
    <div class="stat"><div class="label">Variants</div><div class="val">${totalVariants}</div></div>
    <div class="stat"><div class="label">Blobs</div><div class="val">${STATUS.blob_count}</div></div>
    <div class="stat"><div class="label">Blob Storage</div><div class="val">${fmtBytes(STATUS.blob_bytes)}</div></div>
    <div class="stat"><div class="label">Index Revision</div><div class="val">rev ${STATUS.index_revision}</div></div>
  `;

  const packSearchEl = document.getElementById('packSearchInput');
  if (packSearchEl && packSearchEl.value.trim()) {
    onPackSearchInput();
  } else {
    renderPacksList(STATUS.packs, null);
  }
  refreshClientTrust().catch(() => {});
  const klEl = document.getElementById('gcKeepLast');
  const kdEl = document.getElementById('gcKeepDays');
  if (klEl && !klEl.dataset.userEdited && typeof STATUS.history_keep_last === 'number') {
    klEl.value = String(STATUS.history_keep_last);
  }
  if (kdEl && !kdEl.dataset.userEdited && typeof STATUS.history_keep_days === 'number') {
    kdEl.value = String(STATUS.history_keep_days);
  }
  if (DRAFT && DRAFT.name) {
    fetchLiveDraftSnapshot(DRAFT.name, true).catch(() => {});
  }
}

let PACK_SEARCH_TIMER = null;
function onPackSearchInput() {
  const q = document.getElementById('packSearchInput').value.trim();
  document.getElementById('packSearchClear').style.display = q ? 'inline-flex' : 'none';
  clearTimeout(PACK_SEARCH_TIMER);
  if (!q) {
    document.getElementById('packSearchMeta').textContent = '';
    if (STATUS) renderPacksList(STATUS.packs, null);
    return;
  }
  PACK_SEARCH_TIMER = setTimeout(async () => {
    try {
      const res = await api('/api/admin/packs/search?q=' + encodeURIComponent(q));
      const hitMap = new Map(res.hits.map(h => [h.name, h]));
      const ordered = res.hits
        .map(h => (STATUS.packs || []).find(p => p.name === h.name))
        .filter(Boolean);
      document.getElementById('packSearchMeta').textContent = `${ordered.length} match(es)`;
      renderPacksList(ordered, hitMap);
    } catch (err) {
      toast('Search failed: ' + err.message, 'err');
    }
  }, 160);
}

function clearPackSearch() {
  document.getElementById('packSearchInput').value = '';
  onPackSearchInput();
}

async function editLivePack(name) {
  try {
    DRAFT = await api('/api/admin/drafts/import/' + encodeURIComponent(name), { method: 'POST' });
    SAVED_DRAFT_SNAPSHOT = cloneDraft(DRAFT);
    LIVE_DRAFT_SNAPSHOT = cloneDraft(DRAFT);
    LIVE_DRAFT_NAME = DRAFT.name;
    DIFF_COMPARE_MODE = 'live';
    activateTab('builder', true);
    renderDraft();
    toast(`Loaded '${name}' into Pack Builder — export .psunsigned when ready to sign`, 'ok');
  } catch (err) {
    toast('Failed to open pack for editing: ' + err.message, 'err');
  }
}

async function exportUnpublishPack(name) {
  const box = document.getElementById('packUnpubBox');
  try {
    const res = await api('/api/admin/packs/' + encodeURIComponent(name) + '/unpublish-unsigned', { method: 'POST' });
    const jsonText = JSON.stringify(res.proposal, null, 2) + '\n';
    const blob = new Blob([jsonText], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url; a.download = res.filename;
    document.body.appendChild(a); a.click(); document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 5000);
    const base = (ME && ME.public_base_url) || location.origin;
    const signCmd = `packsync-srv sign ${res.filename} --server ${base} --key ~/keys/op.key -o unpublish.psbundle`;
    box.innerHTML = `
      <div class="alert ok" style="margin-bottom:0">
        <b>Downloaded unsigned unpublish proposal <code>${esc(res.filename)}</code></b> for <b>${esc(name)}</b>.
        Sign locally and upload in <b>Publish Release</b>:
        <pre>${esc(signCmd)}</pre>
        <div class="row-inline">
          <button class="btn sm" data-copy="${esc(signCmd)}" data-copy-label="Copied sign command">Copy Sign Command</button>
          <button class="btn sm primary" data-action="activate-tab" data-tab="publish">Go to Publish Release &rarr;</button>
          <button class="btn sm" data-action="clear-el" data-target="packUnpubBox">Dismiss</button>
        </div>
      </div>
    `;
    toast(`Downloaded ${res.filename}`, 'ok');
  } catch (err) {
    toast('Failed to export unpublish proposal: ' + err.message, 'err');
  }
}

function renderPacksList(packs, hitMap) {
  const container = document.getElementById('packsContainer');
  if (!packs || packs.length === 0) {
    const msg = hitMap
      ? 'No published packs match your search query.'
      : 'No packs published yet. Go to <b>Pack Builder</b> or <b>Publish Release</b> to create your first pack.';
    swapContent(container, `<div class="card"><p class="muted">${msg}</p></div>`, Boolean(hitMap));
    return;
  }
  const html = packs.map(p => {
    const hit = hitMap ? hitMap.get(p.name) : null;
    const matchedFilesHtml = (hit && hit.matched_files && hit.matched_files.length)
      ? `<div class="chip-wrap" style="margin-bottom:0.55rem"><span class="muted">Matched files:</span> ${hit.matched_files.map(f => `<span class="pill accent">${esc(f)}</span>`).join('')}</div>`
      : '';
    return `
      <div class="card">
        <div class="card-head">
          <div>
            <h2 style="margin:0">${esc(p.name)}</h2>
            <div class="muted">${esc([p.minecraft && ('Minecraft ' + p.minecraft), p.loader].filter(Boolean).join(' · ') || 'No metadata')}</div>
          </div>
          <div class="row-inline">
            <button class="btn sm" data-action="open-pack-history" data-pack="${esc(p.name)}">History</button>
            <button class="btn sm primary" data-action="edit-live-pack" data-pack="${esc(p.name)}">Edit Pack</button>
            <button class="btn sm danger" data-action="export-unpublish-pack" data-pack="${esc(p.name)}">Unpublish</button>
          </div>
        </div>
        ${matchedFilesHtml}
        <table>
          <thead><tr><th>Variant</th><th>Revision</th><th>Signed By</th><th>Files / Size</th><th>Actions</th></tr></thead>
          <tbody>
            ${p.variants.map(v => `
              <tr>
                <td><b>${esc(v.variant)}</b></td>
                <td><span class="pill accent">rev ${v.revision}</span>${v.expires ? ` <span class="pill warn" title="Expires ${esc(v.expires)}">exp</span>` : ''}</td>
                <td class="nowrap">${v.signer_label ? `<b>${esc(v.signer_label)}</b> ` : ''}${v.signer_key_id ? `<button type="button" class="key-chip" title="${esc(v.signer_key_id)} (click to copy)" data-copy="${esc(v.signer_key_id)}" data-copy-label="Copied Key ID ${esc(v.signer_key_id.slice(0,12))}…">${esc(v.signer_key_id.slice(0,12))}…</button>` : '<span class="muted">—</span>'}</td>
                <td>${v.files} files · ${fmtBytes(v.bytes)}</td>
                <td>
                  <div class="row-inline">
                    <button class="btn sm" data-action="inspect-variant" data-pack="${esc(p.name)}" data-variant="${esc(v.variant)}">Files</button>
                    <button class="btn sm" data-copy="${esc('-javaagent:packsync.jar=' + v.url)}" data-copy-label="Copied JVM argument for ${esc(p.name + '/' + v.variant)}">Copy JVM arg</button>
                    ${safeUrl(v.url) ? `<a class="btn sm" href="${esc(safeUrl(v.url))}" target="_blank" rel="noopener noreferrer">JSON</a>` : ''}
                  </div>
                </td>
              </tr>
            `).join('')}
          </tbody>
        </table>
      </div>
    `;
  }).join('');
  swapContent(container, html, Boolean(hitMap));
}

async function inspectVariant(pack, variant) {
  let data;
  try {
    data = await api(`/api/admin/packs/${encodeURIComponent(pack)}/${encodeURIComponent(variant)}`);
  } catch (err) {
    toast('Failed to load variant files: ' + err.message, 'err');
    return;
  }
  document.getElementById('modalTitle').textContent = `${pack} / ${variant} (rev ${data.manifest.revision})`;
  document.getElementById('modalBody').innerHTML = `
    <p class="muted">
      Signed by <b>${esc(data.signer_label || data.signer_key_id)}</b> (<code>${esc(data.signer_key_id)}</code>) ·
      Generated: ${esc(data.manifest.generated)}
      ${data.manifest.expires ? ` · Expires: <b>${esc(data.manifest.expires)}</b>` : ' · No expiry'}
    </p>
    <table>
      <thead><tr><th>Path</th><th>Size</th><th>SHA-256</th></tr></thead>
      <tbody>
        ${data.manifest.files.map(f => `
          <tr>
            <td><code>${esc(f.path)}</code></td>
            <td>${fmtBytes(f.size)}</td>
            <td><code>${esc(f.sha256.slice(0, 16))}…</code></td>
          </tr>
        `).join('')}
      </tbody>
    </table>
  `;
  document.getElementById('fileModal').classList.add('open');
}

// Drag-and-drop bundle upload
const dz = document.getElementById('dropzone');
const bi = document.getElementById('bundleInput');
dz.addEventListener('click', () => bi.click());
dz.addEventListener('dragover', e => { e.preventDefault(); dz.classList.add('drag'); });
dz.addEventListener('dragleave', () => dz.classList.remove('drag'));
dz.addEventListener('drop', e => {
  e.preventDefault(); dz.classList.remove('drag');
  if (e.dataTransfer.files[0]) handleBundleFile(e.dataTransfer.files[0]);
});
bi.addEventListener('change', () => { if (bi.files[0]) handleBundleFile(bi.files[0]); });

async function handleBundleFile(file) {
  PENDING_FILE = file;
  const box = document.getElementById('previewBox');
  renderSimpleProgressUi(
    box,
    'bundlePrevProg',
    `Uploading ${file.name} (${fmtBytes(file.size)})…`,
    'Connecting…',
    0,
    false
  );
  try {
    const p = await uploadWithProgress('/api/admin/bundle/preview', file, {
      contentType: 'application/octet-stream',
      onUploadProgress: ({ loaded, total, pct, speedBytesPerSec }) => {
        updateSimpleProgressUi(
          'bundlePrevProg',
          `Uploading ${file.name}…`,
          pct,
          `${fmtBytes(loaded)} / ${fmtBytes(total)} · ${fmtBytes(speedBytesPerSec)}/s`,
          false
        );
      },
      onProcessing: () => {
        updateSimpleProgressUi(
          'bundlePrevProg',
          'Verifying Ed25519 + ML-DSA-87 signatures & blob hashes…',
          100,
          'Upload complete — verifying cryptographic envelopes and archive integrity on server…',
          true
        );
      },
    });
    box.innerHTML = `
      <div class="alert ok">
        <b>CRYPTOGRAPHICALLY VERIFIED (Ed25519 + ML-DSA-87)</b> —
        Index rev ${p.index_old_revision} &rarr; <b>rev ${p.index_new_revision}</b> ·
        Signed by <b>${esc(p.index_signer_label || p.index_signer_key_id)}</b> (<code>${esc(p.index_signer_key_id.slice(0,12))}…</code>) ·
        <b>${p.new_blobs}</b> new blob(s) (${fmtBytes(p.new_blobs_bytes)}), ${p.reused_blobs} deduplicated.
      </div>
      ${p.has_installer_jar ? '<div class="alert info"><b>Installer update:</b> This bundle replaces <code>packsync-installer.jar</code> (SHA-256 verified against signed <code>index.json</code>).</div>' : ''}
      ${p.launcher_bundles ? `<div class="alert info"><b>Launcher bundles:</b> Includes <b>${p.launcher_bundles}</b> verified <code>.mrpack</code> / Prism <code>.zip</code> archive(s).</div>` : ''}
      ${p.variants.map(v => `
        <div class="card" style="background:var(--surface-2);margin:0.65rem 0">
          <div class="card-head" style="margin-bottom:0.4rem">
            <b>${esc(v.pack)} / ${esc(v.variant)}</b>
            <span>rev ${v.old_revision} &rarr; <b>rev ${v.new_revision}</b> · ${v.file_count} files (${fmtBytes(v.total_bytes)})</span>
          </div>
          ${renderDiffFileList(classifyVariantDiff(v.added, v.updated, v.removed), 'No file changes (metadata/revision bump only)')}
        </div>
      `).join('')}
      ${p.removed_variants.length ? `<div class="alert err">Will remove variants: ${p.removed_variants.map(x => esc(x[0]+'/'+x[1])).join(', ')}</div>` : ''}
      ${p.removed_packs.length ? `<div class="alert err">Will unpublish packs: ${p.removed_packs.map(esc).join(', ')}</div>` : ''}
      <div id="bundleApplyProgress"></div>
      <div class="row-inline" style="margin-top:0.9rem">
        <button id="confirmPubBtn" class="btn success" data-action="apply-pending-bundle">Confirm &amp; Publish</button>
        <button class="btn" data-action="cancel-pending-bundle">Cancel</button>
      </div>
    `;
  } catch (err) {
    PENDING_FILE = null;
    box.innerHTML = `<div class="alert err"><b>REJECTED:</b> ${esc(err.message)}</div>`;
  }
}

async function applyPendingBundle() {
  if (!PENDING_FILE) return;
  const btn = document.getElementById('confirmPubBtn');
  btn.disabled = true;
  btn.textContent = 'Publishing…';
  const progBox = document.getElementById('bundleApplyProgress');
  renderSimpleProgressUi(
    progBox,
    'bundleApplyProg',
    `Uploading ${PENDING_FILE.name} for publish…`,
    'Connecting…',
    0,
    false
  );
  try {
    const res = await uploadWithProgress('/api/admin/bundle/apply', PENDING_FILE, {
      contentType: 'application/octet-stream',
      onUploadProgress: ({ loaded, total, pct, speedBytesPerSec }) => {
        updateSimpleProgressUi(
          'bundleApplyProg',
          `Publishing ${PENDING_FILE.name}…`,
          pct,
          `${fmtBytes(loaded)} / ${fmtBytes(total)} · ${fmtBytes(speedBytesPerSec)}/s`,
          false
        );
      },
      onProcessing: () => {
        updateSimpleProgressUi(
          'bundleApplyProg',
          'Committing blobs, manifests, and signed index atomically…',
          100,
          'Upload complete — finalizing release on server…',
          true
        );
      },
    });
    PENDING_FILE = null;
    bi.value = '';
    document.getElementById('previewBox').innerHTML =
      `<div class="alert ok"><b>PUBLISHED!</b> Index is now at <b>rev ${res.index_new_revision}</b>.</div>`;
    toast('Release published!');
    await refreshStatus();
  } catch (err) {
    if (progBox) progBox.innerHTML = '';
    btn.disabled = false;
    btn.textContent = 'Confirm & Publish';
    document.getElementById('previewBox').insertAdjacentHTML('beforeend',
      `<div class="alert err">Publish failed: ${esc(err.message)}</div>`);
  }
}

// CLI Tokens (Active + Paginated Per-User Expired/Revoked History)
let EXPIRED_TOKENS_STATE = { user: '', page: 1, perPage: 10 };

async function loadTokens(silent = false) {
  try {
    const list = await api('/api/admin/tokens');
    const el = document.getElementById('tokensTable');
    if (!list.length) {
      swapContent(el, '<p class="muted">No active CLI tokens.</p>', !silent);
    } else {
      swapContent(el, `
        <div class="table-wrap">
          <table>
            <thead><tr><th>ID</th><th>Label</th><th>Scope</th><th>Created</th><th>Expires</th><th>Last Used</th><th></th></tr></thead>
            <tbody>
              ${list.map(t => `
                <tr>
                  <td class="nowrap"><code>${esc(t.id)}</code></td>
                  <td>${esc(t.label)}</td>
                  <td class="nowrap"><span class="pill ${t.scope === 'trust-admin' ? 'warn' : (t.scope === 'client-release' ? 'accent' : 'ok')}">${esc(t.scope || 'pack-publish')}</span></td>
                  <td class="muted nowrap" title="${esc(t.created_at)}">${esc(fmtTime(t.created_at))}</td>
                  <td class="muted nowrap" title="${esc(t.expires_at)}">${esc(fmtTime(t.expires_at))}</td>
                  <td class="muted nowrap" title="${esc(t.last_used_at || '')}">${t.last_used_at ? esc(fmtTime(t.last_used_at)) : 'Never'}</td>
                  <td class="nowrap"><button class="btn sm danger" data-action="revoke-token" data-token-id="${esc(t.id)}">Revoke</button></td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
      `, !silent);
    }
  } catch (err) {
    if (!silent) toast('Failed to load active tokens: ' + err.message, 'err');
  }
  await loadExpiredTokens({ silent });
}

async function loadExpiredTokens(opts = {}) {
  if (opts.user !== undefined) {
    EXPIRED_TOKENS_STATE.user = opts.user;
    EXPIRED_TOKENS_STATE.page = 1;
  }
  if (opts.page !== undefined) {
    EXPIRED_TOKENS_STATE.page = Math.max(1, opts.page);
  }
  if (opts.perPage !== undefined) {
    EXPIRED_TOKENS_STATE.perPage = opts.perPage;
    EXPIRED_TOKENS_STATE.page = 1;
  }
  if (!EXPIRED_TOKENS_STATE.user && ME && ME.user) {
    EXPIRED_TOKENS_STATE.user = ME.user;
  }
  const qs = new URLSearchParams({
    page: String(EXPIRED_TOKENS_STATE.page),
    per_page: String(EXPIRED_TOKENS_STATE.perPage),
  });
  if (EXPIRED_TOKENS_STATE.user) qs.set('user', EXPIRED_TOKENS_STATE.user);

  let data;
  try {
    data = await api('/api/admin/tokens/expired?' + qs.toString());
  } catch (err) {
    if (!opts.silent) toast('Failed to load expired tokens: ' + err.message, 'err');
    return;
  }

  EXPIRED_TOKENS_STATE.page = data.page;
  EXPIRED_TOKENS_STATE.user = data.selected_user;

  const userSel = document.getElementById('expiredTokensUser');
  if (userSel) {
    const totalAll = (data.users || []).reduce((acc, u) => acc + (u.count || 0), 0);
    const optsHtml = (data.users || []).map(u => {
      const isMe = ME && u.user.toLowerCase() === String(ME.user || '').toLowerCase();
      const label = `${u.user}${isMe ? ' (you)' : ''} (${u.count})`;
      return `<option value="${esc(u.user)}">${esc(label)}</option>`;
    }).join('') + `<option value="*">All users (${totalAll})</option>`;
    userSel.innerHTML = optsHtml;
    userSel.value = data.selected_user;
  }

  const showUserCol = data.selected_user === '*';
  const tblEl = document.getElementById('expiredTokensTable');
  const pagerEl = document.getElementById('expiredTokensPager');
  if (!data.items || !data.items.length) {
    const who = showUserCol ? 'any user' : data.selected_user;
    swapContent(tblEl, `<p class="muted">No expired or revoked CLI tokens recorded for <b>${esc(who)}</b>.</p>`, !opts.silent);
    if (pagerEl) pagerEl.innerHTML = '';
    return;
  }

  const tableHtml = `
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>ID</th>
            ${showUserCol ? '<th>User</th>' : ''}
            <th>Label</th>
            <th>Scope</th>
            <th>Status</th>
            <th>Created</th>
            <th>Ended At</th>
            <th>Last Used</th>
          </tr>
        </thead>
        <tbody>
          ${data.items.map(t => {
            const isRevoked = t.status === 'revoked';
            const endedIso = isRevoked ? t.revoked_at : t.expires_at;
            const endedTitle = isRevoked
              ? `Revoked: ${t.revoked_at} (original expiry: ${t.expires_at})`
              : `Expired: ${t.expires_at}`;
            return `
              <tr>
                <td class="nowrap"><code>${esc(t.id)}</code></td>
                ${showUserCol ? `<td class="nowrap"><b>${esc(t.user)}</b></td>` : ''}
                <td>${esc(t.label)}</td>
                <td class="nowrap"><span class="pill accent">${esc(t.scope || 'pack-publish')}</span></td>
                <td class="nowrap"><span class="pill ${isRevoked ? 'err' : 'warn'} nowrap">${isRevoked ? 'Revoked' : 'Expired'}</span></td>
                <td class="muted nowrap" title="${esc(t.created_at)}">${esc(fmtTime(t.created_at))}</td>
                <td class="muted nowrap" title="${esc(endedTitle)}">${esc(fmtTime(endedIso))}</td>
                <td class="muted nowrap" title="${esc(t.last_used_at || '')}">${t.last_used_at ? esc(fmtTime(t.last_used_at)) : 'Never'}</td>
              </tr>
            `;
          }).join('')}
        </tbody>
      </table>
    </div>
  `;
  swapContent(tblEl, tableHtml, !opts.silent);

  if (pagerEl) {
    const startIdx = (data.page - 1) * data.per_page + 1;
    const endIdx = Math.min(data.total, data.page * data.per_page);
    pagerEl.innerHTML = `
      <div class="pager">
        <span class="muted">Showing <b>${startIdx}–${endIdx}</b> of <b>${data.total}</b></span>
        <div class="row-inline">
          <button type="button" class="btn sm" data-action="expired-tokens-page" data-page="${data.page - 1}" ${data.page <= 1 ? 'disabled' : ''}>&larr; Prev</button>
          <span class="muted">Page <b>${data.page}</b> / <b>${data.total_pages}</b></span>
          <button type="button" class="btn sm" data-action="expired-tokens-page" data-page="${data.page + 1}" ${data.page >= data.total_pages ? 'disabled' : ''}>Next &rarr;</button>
        </div>
      </div>
    `;
  }
}

async function mintToken() {
  const label = document.getElementById('tokLabel').value;
  const ttl_mins = parseInt(document.getElementById('tokTtl').value, 10) || 15;
  const scopeEl = document.getElementById('tokScope');
  const scope = scopeEl ? scopeEl.value : 'pack-publish';
  let res;
  try {
    res = await api('/api/admin/tokens', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ label, ttl_mins, scope }),
    });
  } catch (err) {
    toast('Failed to mint token: ' + err.message, 'err');
    return;
  }
  toast('CLI push token minted', 'ok');
  const base = (ME && ME.public_base_url) || location.origin;
  const cmd = `export PACKSYNC_PUSH_TOKEN="${res.token}"\npacksync-srv push ./packs-src/my-pack --server ${base} --key ~/keys/op.key --token-env PACKSYNC_PUSH_TOKEN`;
  document.getElementById('newTokenBox').innerHTML = `
    <div class="alert ok">
      <b>Token minted (shown once — expires ${esc(res.info.expires_at)}):</b>
      <pre>${esc(cmd)}</pre>
      <button class="btn sm" data-copy="${esc(res.token)}" data-copy-label="Copied CLI push token">Copy Token</button>
      <button class="btn sm" data-copy="${esc(cmd)}" data-copy-label="Copied push command">Copy Full Command</button>
    </div>
  `;
  loadTokens();
}

async function revokeToken(id) {
  try {
    await api(`/api/admin/tokens/${encodeURIComponent(id)}`, { method: 'DELETE' });
    toast('Token revoked', 'ok');
    loadTokens();
  } catch (err) {
    toast('Failed to revoke token: ' + err.message, 'err');
  }
}

// Verify, GC, Audit
async function runVerify() {
  const out = document.getElementById('verifyOut');
  out.innerHTML = '<div class="alert info">Re-hashing all blobs &amp; verifying Ed25519 + ML-DSA-87 signatures...</div>';
  try {
    const r = await api('/api/admin/verify', { method: 'POST' });
    if (r.ok) {
      const histNote = (r.protected_commits_verified || r.archived_commits)
        ? ` · ${r.protected_commits_verified || 0} protected history commit(s) verified${r.archived_commits ? ` (${r.archived_commits} archived)` : ''}`
        : '';
      out.innerHTML = `<div class="alert ok"><b>VERIFY OK:</b> ${r.blobs_verified} blob(s), ${r.manifests_verified} manifest(s), all Ed25519 + ML-DSA-87 signatures valid${histNote}.</div>`;
    } else {
      out.innerHTML = `<div class="alert err"><b>VERIFY FAILED (${r.errors.length} error(s)):</b><ul>${r.errors.map(e => `<li>${esc(e)}</li>`).join('')}</ul></div>`;
    }
  } catch (err) {
    out.innerHTML = `<div class="alert err">${esc(err.message)}</div>`;
  }
}

async function runGc(dryRun) {
  const grace_secs = parseInt(document.getElementById('gcGrace').value, 10) || 86400;
  const klVal = parseInt(document.getElementById('gcKeepLast')?.value ?? '', 10);
  const kdVal = parseInt(document.getElementById('gcKeepDays')?.value ?? '', 10);
  const body = { grace_secs, dry_run: dryRun };
  if (!isNaN(klVal) && klVal >= 0) body.history_keep_last = klVal;
  if (!isNaN(kdVal) && kdVal >= 0) body.history_keep_days = kdVal;
  const out = document.getElementById('gcOut');
  try {
    const r = await api('/api/admin/gc', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    out.innerHTML = `<div class="alert ${dryRun ? 'info' : 'ok'}">
      <b>${dryRun ? 'GC Dry Run' : 'GC Complete'}:</b>
      ${r.deleted_blobs.length} blob(s) ${dryRun ? 'eligible' : 'deleted'} (${fmtBytes(r.freed_bytes)}),
      ${r.newly_marked} newly unreferenced, ${r.waiting_in_grace} within ${r.grace_secs}s grace period.
      <div class="muted" style="margin-top:0.35rem;font-size:0.82rem">
        Retained storage: <b>${r.live_blob_count ?? 0}</b> live (${fmtBytes(r.live_blob_bytes ?? 0)}) ·
        <b>${r.draft_blob_count ?? 0}</b> draft (${fmtBytes(r.draft_blob_bytes ?? 0)}) ·
        <b>${r.history_only_blob_count ?? 0}</b> history-only (${fmtBytes(r.history_only_blob_bytes ?? 0)}) ·
        Commits: <b>${r.protected_commits ?? 0}</b> protected / <b>${r.archived_commits ?? 0}</b> archived
        (policy: last ${r.history_keep_last ?? 20}, ${r.history_keep_days ?? 30}d)
      </div>
    </div>`;
    if (!dryRun) {
      refreshStatus();
      if (ACTIVE_TAB === 'history') loadHistoryTab();
    }
  } catch (err) {
    out.innerHTML = `<div class="alert err">${esc(err.message)}</div>`;
  }
}

function fmtTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    year: 'numeric', month: 'short', day: '2-digit',
    hour: '2-digit', minute: '2-digit', second: '2-digit'
  });
}

let AUDIT_ENTRIES = [];
let AUDIT_MODAL_RAW_OPEN = false;

function splitFilePath(p) {
  const s = String(p || '');
  const slash = s.lastIndexOf('/');
  const dir = slash >= 0 ? s.slice(0, slash + 1) : '';
  const name = slash >= 0 ? s.slice(slash + 1) : s;
  const dot = name.lastIndexOf('.');
  const base = dot > 0 ? name.slice(0, dot) : name;
  const ext = dot > 0 ? name.slice(dot).toLowerCase() : '';
  // Normalize filename stem by removing trailing version / loader / mc version suffixes
  let stem = base.toLowerCase();
  stem = stem.replace(/([-_+.\s]+(fabric|neoforge|forge|quilt|mc\d[\d.]*|v?\d[\d.+a-z-]*))+$/i, '');
  stem = stem.replace(/[-_+.\s]+$/g, '');
  if (!stem) stem = base.toLowerCase();
  return { path: s, dir, name, base, ext, stem };
}

function commonPrefixLen(a, b) {
  const n = Math.min(a.length, b.length);
  let i = 0;
  while (i < n && a[i] === b[i]) i++;
  return i;
}

function classifyVariantDiff(addedList, updatedList, removedList) {
  const added = Array.isArray(addedList) ? [...addedList] : [];
  const updated = Array.isArray(updatedList) ? [...updatedList] : [];
  const removed = Array.isArray(removedList) ? [...removedList] : [];

  const remMeta = removed.map((p, i) => ({ idx: i, ...splitFilePath(p), matched: false }));
  const addMeta = added.map((p, i) => ({ idx: i, ...splitFilePath(p), matched: false }));
  const replaced = [];

  // Pass 1: match by same directory, same extension, and normalized stem
  for (const r of remMeta) {
    let best = null;
    let bestScore = -1;
    for (const a of addMeta) {
      if (a.matched) continue;
      if (a.dir !== r.dir || a.ext !== r.ext) continue;
      if (a.stem !== r.stem) continue;
      const score = commonPrefixLen(r.base.toLowerCase(), a.base.toLowerCase());
      if (score > bestScore) {
        bestScore = score;
        best = a;
      }
    }
    if (best) {
      r.matched = true;
      best.matched = true;
      replaced.push({ from: r.path, to: best.path });
    }
  }

  // Pass 2: pure 1-for-1 same-directory/extension swap (e.g. +1 -1 replacing one file with another)
  const totalRemByDir = new Map();
  const totalAddByDir = new Map();
  for (const r of remMeta) {
    const key = r.dir + '|' + r.ext;
    totalRemByDir.set(key, (totalRemByDir.get(key) || 0) + 1);
  }
  for (const a of addMeta) {
    const key = a.dir + '|' + a.ext;
    totalAddByDir.set(key, (totalAddByDir.get(key) || 0) + 1);
  }
  for (const r of remMeta) {
    if (r.matched) continue;
    const key = r.dir + '|' + r.ext;
    if (totalRemByDir.get(key) === 1 && totalAddByDir.get(key) === 1) {
      const a = addMeta.find(x => !x.matched && (x.dir + '|' + x.ext) === key);
      if (a) {
        r.matched = true;
        a.matched = true;
        replaced.push({ from: r.path, to: a.path });
      }
    }
  }

  replaced.sort((x, y) => x.to.localeCompare(y.to));
  return {
    added: addMeta.filter(a => !a.matched).map(a => a.path),
    replaced,
    updated,
    removed: remMeta.filter(r => !r.matched).map(r => r.path),
  };
}

function renderDiffSummaryBadges(diff) {
  const bits = [];
  if (diff.added.length) {
    bits.push(`<span class="diff-add" title="${esc(diff.added.join('\n'))}">+${diff.added.length}</span>`);
  }
  if (diff.replaced.length) {
    const tip = diff.replaced.map(r => `${r.from} → ${r.to}`).join('\n');
    bits.push(`<span class="diff-rep" title="${esc(tip)}">&#8644; ${diff.replaced.length} replaced</span>`);
  }
  if (diff.updated.length) {
    bits.push(`<span class="diff-upd" title="${esc(diff.updated.join('\n'))}">~${diff.updated.length}</span>`);
  }
  if (diff.removed.length) {
    bits.push(`<span class="diff-rem" title="${esc(diff.removed.join('\n'))}">-${diff.removed.length}</span>`);
  }
  return bits.length ? bits.join(' ') : '<span class="muted">no file changes</span>';
}

function formatReplacedLineHtml(pair) {
  const f = splitFilePath(pair.from);
  const t = splitFilePath(pair.to);
  if (f.dir && f.dir === t.dir) {
    return `<div class="diff-rep">&#8644; <span class="muted">${esc(f.dir)}</span><span class="diff-old">${esc(f.name)}</span><span class="diff-arrow">&rarr;</span><span class="diff-new">${esc(t.name)}</span></div>`;
  }
  return `<div class="diff-rep">&#8644; <span class="diff-old">${esc(pair.from)}</span><span class="diff-arrow">&rarr;</span><span class="diff-new">${esc(pair.to)}</span></div>`;
}

function renderDiffFileList(diff, emptyMsg = 'No file changes') {
  const items = [];
  for (const r of diff.replaced) items.push(formatReplacedLineHtml(r));
  for (const x of diff.added) items.push(`<div class="diff-add">+ ${esc(x)}</div>`);
  for (const x of diff.updated) items.push(`<div class="diff-upd">~ ${esc(x)}</div>`);
  for (const x of diff.removed) items.push(`<div class="diff-rem">- ${esc(x)}</div>`);
  if (!items.length) return `<div class="muted">${esc(emptyMsg)}</div>`;
  return `<div class="diff-list">${items.join('')}</div>`;
}

function resolveKeyLabel(kid) {
  if (!kid || !STATUS || !Array.isArray(STATUS.trusted_keys)) return null;
  const hit = STATUS.trusted_keys.find(k => k.key_id === kid);
  return hit && hit.label ? hit.label : null;
}

function auditActionTitle(action) {
  const map = {
    'publish': 'Local Publish',
    'remote-publish': 'Release Published (Bundle)',
    'remote-unpublish': 'Pack Unpublished (Bundle)',
    'push-publish': 'Release Published (CLI Push)',
    'push-unpublish': 'Pack Unpublished (CLI Push)',
    'unpublish': 'Pack Unpublished',
    'resign': 'Manifests Re-signed',
    'draft-import-mrpack': 'Imported .mrpack Draft',
    'gc': 'Garbage Collection',
    'token-mint': 'CLI Push Token Minted',
    'token-revoke': 'CLI Push Token Revoked',
    'key-add': 'Trusted Key Added',
    'key-remove': 'Trusted Key Removed',
    'auth-login': 'Admin Sign-In',
    'auth-logout': 'Admin Sign-Out',
    'auth-denied': 'Authentication Denied',
    'bundle-preview-rejected': 'Bundle Preview Rejected',
    'bundle-apply-rejected': 'Bundle Apply Rejected',
    'publish-rejected': 'CLI Publish Rejected',
    'client-root-update': 'Root Trust Updated',
    'client-keys-update': 'Operational Keyset Updated',
    'client-release-update': 'Client Core Release Published',
    'client-proposal-preview-rejected': 'Trust Proposal Preview Rejected',
    'client-proposal-apply-rejected': 'Trust Proposal Commit Rejected',
  };
  return map[action] || action;
}

function renderAuditDetails(e, idx) {
  const d = e.details || {};
  const lines = [];
  const metaPills = [];
  if (d.index_revision != null) metaPills.push(`<span class="pill">index rev ${esc(d.index_revision)}</span>`);
  if (d.has_installer_jar) metaPills.push(`<span class="pill accent">installer JAR updated</span>`);
  if (d.launcher_bundles) metaPills.push(`<span class="pill">${esc(d.launcher_bundles)} launcher bundle(s)</span>`);
  if (d.auth_via) metaPills.push(`<span class="pill">${esc(d.auth_via)}</span>`);
  if (d.ip) metaPills.push(`<span class="pill">ip ${esc(d.ip)}</span>`);
  if (d.token_id) metaPills.push(`<span class="pill">token ${esc(d.token_id)}</span>`);
  if (d.label) metaPills.push(`<span class="pill">${esc(d.label)}</span>`);
  if (d.dry_run != null) metaPills.push(`<span class="pill">${d.dry_run ? 'dry-run' : 'live'}</span>`);
  if (d.deleted_count != null) metaPills.push(`<span class="pill">deleted ${esc(d.deleted_count)} (${fmtBytes(d.freed_bytes || 0)})</span>`);
  if (d.expires_days != null) metaPills.push(`<span class="pill warn">expires ${esc(d.expires_days)}d</span>`);
  if (d.manifests != null && !d.packs && !d.variants) {
    metaPills.push(`<span class="pill">${esc(d.manifests)} manifest(s)</span>`);
  }
  if (metaPills.length) lines.push(`<div class="audit-line">${metaPills.join('')}</div>`);

  // Local publish format
  if (d.packs && typeof d.packs === 'object' && !Array.isArray(d.packs)) {
    for (const [pname, pinfo] of Object.entries(d.packs)) {
      const vars = pinfo.variants || {};
      for (const [vname, v] of Object.entries(vars)) {
        const diff = classifyVariantDiff(v.added, v.updated, v.removed);
        lines.push(`<div class="audit-line"><b>${esc(pname)}/${esc(vname)}</b> <span class="muted">rev ${esc(v.revision)} · ${esc(v.files)} files</span> · ${renderDiffSummaryBadges(diff)}</div>`);
      }
      if ((pinfo.removed_variants || []).length) {
        lines.push(`<div class="audit-line diff-rem">Removed variants: ${pinfo.removed_variants.map(v => esc(pname + '/' + v)).join(', ')}</div>`);
      }
    }
  }

  // Remote/push publish format
  if (Array.isArray(d.variants) && d.variants.length) {
    for (const v of d.variants) {
      const diff = classifyVariantDiff(v.added, v.updated, v.removed);
      lines.push(`<div class="audit-line"><b>${esc(v.pack)}/${esc(v.variant)}</b> <span class="muted">rev ${esc(v.old_revision)} &rarr; ${esc(v.new_revision)} · ${esc(v.file_count)} files</span> · ${renderDiffSummaryBadges(diff)}</div>`);
    }
  }

  if (Array.isArray(d.removed_variants) && d.removed_variants.length) {
    lines.push(`<div class="audit-line diff-rem">Removed variants: ${d.removed_variants.map(x => esc(x[0] + '/' + x[1])).join(', ')}</div>`);
  }
  if (Array.isArray(d.removed_packs) && d.removed_packs.length) {
    lines.push(`<div class="audit-line diff-rem">Unpublished packs: ${d.removed_packs.map(esc).join(', ')}</div>`);
  }
  if (e.action === 'draft-import-mrpack' && d.pack) {
    lines.push(`<div class="audit-line">Imported <b>${esc(d.pack)}</b> <span class="muted">(${esc(d.modrinth_files ?? 0)} Modrinth · ${esc(d.override_files ?? 0)} overrides · ${esc(d.skipped_files ?? 0)} skipped)</span></div>`);
  } else if (d.pack && !d.removed_packs) {
    lines.push(`<div class="audit-line diff-rem">Unpublished pack: <b>${esc(d.pack)}</b></div>`);
  }
  if (Array.isArray(d.added_keys) && d.added_keys.length) {
    lines.push(`<div class="audit-line diff-add">Added ${d.added_keys.length} key(s): ${d.added_keys.map(k => `<code>${esc(String(k).slice(0, 12))}…</code>`).join(' ')}</div>`);
  }
  if (d.removed_key) {
    lines.push(`<div class="audit-line diff-rem">Removed key: <code>${esc(String(d.removed_key).slice(0, 12))}…</code></div>`);
  }
  if (e.action === 'client-root-update' && d.version != null) {
    lines.push(`<div class="audit-line">Root <b>v${esc(d.version)}</b> <span class="muted">(threshold ${esc(d.threshold)}-of-${Array.isArray(d.key_ids) ? d.key_ids.length : '?'})</span></div>`);
  } else if (e.action === 'client-keys-update' && d.revision != null) {
    lines.push(`<div class="audit-line">Operational keyset <b>rev ${esc(d.revision)}</b> <span class="muted">(${Array.isArray(d.key_ids) ? d.key_ids.length : '?'} key(s), expires ${esc(d.expires || '—')})</span></div>`);
  } else if (e.action === 'client-release-update' && d.version != null) {
    lines.push(`<div class="audit-line"><code>packsync-core.jar</code> <b>v${esc(d.version)}</b> <span class="muted">(rev ${esc(d.revision)}, ${fmtBytes(Number(d.size) || 0)}, Java ${esc(d.min_java || 17)}+)</span></div>`);
  }
  if (d.installer_sha256) {
    lines.push(`<div class="audit-line"><span class="muted">Installer SHA-256:</span> <code>${esc(String(d.installer_sha256).slice(0, 16))}…</code></div>`);
  }
  if (d.reason) {
    lines.push(`<div class="audit-line diff-rem">${esc(d.reason)}</div>`);
  }

  return `
    <div class="audit-summary">
      ${lines.join('') || '<span class="muted">No additional details</span>'}
      <div class="audit-line" style="margin-top:0.2rem">
        <button type="button" class="btn sm primary" data-action="view-audit-entry" data-idx="${idx}">View</button>
        <button type="button" class="btn sm" data-action="toggle-audit-raw" data-idx="${idx}">View raw</button>
      </div>
    </div>
  `;
}

function toggleAuditRaw(idx, btn) {
  const row = document.getElementById('audit-raw-row-' + idx);
  if (!row) return;
  const isOpen = row.classList.contains('open');
  if (isOpen) {
    row.classList.remove('visible');
    if (btn) btn.textContent = 'View raw';
    setTimeout(() => {
      if (!row.classList.contains('visible')) row.classList.remove('open');
    }, prefersReducedMotion() ? 0 : 155);
  } else {
    row.classList.add('open');
    if (btn) btn.textContent = 'Hide raw';
    requestAnimationFrame(() => row.classList.add('visible'));
  }
}

function formatAnyValueHtml(val) {
  if (val === null || val === undefined) return '<span class="muted">—</span>';
  if (typeof val === 'boolean') return `<span class="pill ${val ? 'accent' : ''}">${val ? 'Yes' : 'No'}</span>`;
  if (typeof val === 'number') return `<code>${esc(val)}</code>`;
  if (typeof val === 'string') return esc(val);
  if (Array.isArray(val)) {
    if (!val.length) return '<span class="muted">(empty)</span>';
    if (val.every(x => typeof x !== 'object' || x === null)) {
      return `<div class="chip-wrap">${val.map(x => `<code>${esc(x)}</code>`).join(' ')}</div>`;
    }
    return `<pre class="audit-raw-pre" style="max-height:180px">${esc(JSON.stringify(val, null, 2))}</pre>`;
  }
  return `<pre class="audit-raw-pre" style="max-height:180px">${esc(JSON.stringify(val, null, 2))}</pre>`;
}

function humanizeKey(k) {
  return String(k).replace(/_/g, ' ').replace(/(^|\s)\w/g, c => c.toUpperCase());
}

function openAuditModal(idx) {
  const e = AUDIT_ENTRIES[idx];
  if (!e) return;
  AUDIT_MODAL_RAW_OPEN = false;
  const rawJson = JSON.stringify(e, null, 2);

  document.getElementById('auditModalTitle').textContent = `${auditActionTitle(e.action)} — ${e.user || 'unknown'}`;
  const rawBtn = document.getElementById('auditModalRawBtn');
  if (rawBtn) rawBtn.textContent = 'Show Raw JSON';
  const copyBtn = document.getElementById('auditModalCopyBtn');
  if (copyBtn) {
    copyBtn.dataset.copy = rawJson;
    copyBtn.dataset.copyLabel = 'Copied audit entry JSON';
  }

  const d = (e.details && typeof e.details === 'object' && !Array.isArray(e.details)) ? e.details : {};
  const consumedDetailKeys = new Set();
  const consumedRootKeys = new Set(['timestamp', 'user', 'action', 'key_ids', 'details']);

  // Top-level summary grid
  const topKvs = [
    { k: 'Timestamp', v: `<div>${esc(fmtTime(e.timestamp))}</div><div class="muted" style="font-size:0.75rem;font-family:var(--mono)">${esc(e.timestamp || '—')}</div>` },
    { k: 'User', v: `<b>${esc(e.user || '—')}</b>` },
    { k: 'Action', v: `<span class="pill accent">${esc(e.action)}</span>` },
  ];
  if (Array.isArray(e.key_ids) && e.key_ids.length) {
    topKvs.push({
      k: 'Signing Key(s)',
      wide: true,
      v: e.key_ids.map(kid => {
        const lbl = resolveKeyLabel(kid);
        return `<div class="audit-line" style="margin-bottom:0.2rem">${lbl ? `<b>${esc(lbl)}</b>` : ''}<button type="button" class="key-chip" title="${esc(kid)} (click to copy)" data-copy="${esc(kid)}" data-copy-label="Copied full Key ID">${esc(kid)}</button></div>`;
      }).join(''),
    });
  }

  // Known detail metadata fields
  const detailFields = [
    ['index_revision', 'Index Revision', v => `<span class="pill accent">rev ${esc(v)}</span>`],
    ['auth_via', 'Authenticated Via', v => `<span class="pill">${esc(v)}</span>`],
    ['ip', 'Client IP', v => `<code>${esc(v)}</code>`],
    ['sub', 'OIDC Subject (sub)', v => `<code>${esc(v)}</code>`],
    ['token_id', 'Token ID', v => `<code>${esc(v)}</code>`],
    ['label', 'Label', v => esc(v)],
    ['expires_at', 'Expires At', v => `${esc(fmtTime(v))} <span class="muted" style="font-size:0.75rem">(${esc(v)})</span>`],
    ['expires_days', 'Expiry Days', v => `<span class="pill warn">${esc(v)} day(s)</span>`],
    ['dry_run', 'Mode', v => `<span class="pill ${v ? 'warn' : 'pq'}">${v ? 'Dry Run' : 'Live Execution'}</span>`],
    ['grace_secs', 'GC Grace Period', v => `${esc(v)} seconds`],
    ['deleted_count', 'Deleted Blobs', v => `<b>${esc(v)}</b>`],
    ['freed_bytes', 'Freed Storage', v => `<b>${esc(fmtBytes(Number(v) || 0))}</b> <span class="muted">(${esc(v)} B)</span>`],
    ['manifests', 'Manifests Re-signed', v => `<b>${esc(v)}</b>`],
    ['forbidden', 'Access Forbidden', v => `<span class="pill ${v ? 'err' : 'warn'}">${v ? '403 Forbidden' : '401 Unauthorized'}</span>`],
    ['pack', e.action === 'draft-import-mrpack' ? 'Imported Pack' : 'Pack', v => `<b>${esc(v)}</b>`],
    ['modrinth_files', 'Modrinth CDN Files', v => `<b>${esc(v)}</b>`],
    ['override_files', 'Override Files', v => `<b>${esc(v)}</b>`],
    ['skipped_files', 'Skipped Files', v => `<b>${esc(v)}</b>`],
    ['has_installer_jar', 'Installer JAR Updated', v => `<span class="pill ${v ? 'accent' : ''}">${v ? 'Yes (packsync-installer.jar)' : 'No'}</span>`],
    ['launcher_bundles', 'Launcher Bundles Updated', v => `<b>${esc(v)}</b>`],
    ['installer_sha256', 'Installer SHA-256', v => `<button type="button" class="key-chip" title="${esc(v)} (click to copy)" data-copy="${esc(v)}" data-copy-label="Copied Installer SHA-256">${esc(v)}</button>`, true],
    ['removed_key', 'Removed Key ID', v => `<button type="button" class="key-chip" title="${esc(v)} (click to copy)" data-copy="${esc(v)}" data-copy-label="Copied Key ID">${esc(v)}</button>`, true],
  ];
  for (const [key, label, fmt, wide] of detailFields) {
    if (d[key] !== undefined && d[key] !== null) {
      consumedDetailKeys.add(key);
      topKvs.push({ k: label, v: fmt(d[key]), wide: Boolean(wide) });
    }
  }

  let sectionsHtml = '';

  if (d.reason !== undefined && d.reason !== null) {
    consumedDetailKeys.add('reason');
    sectionsHtml += `<div class="alert err"><b>Reason:</b> ${esc(d.reason)}</div>`;
  }

  if (Array.isArray(d.added_keys) && d.added_keys.length) {
    consumedDetailKeys.add('added_keys');
    sectionsHtml += `
      <div class="audit-section">
        <h3>Added Trusted Key(s)</h3>
        <div class="chip-wrap">${d.added_keys.map(k => `<button type="button" class="key-chip" data-copy="${esc(k)}" data-copy-label="Copied Key ID">${esc(k)}</button>`).join(' ')}</div>
      </div>
    `;
  }

  if (Array.isArray(d.aux_files) && d.aux_files.length) {
    consumedDetailKeys.add('aux_files');
    sectionsHtml += `
      <div class="audit-section">
        <h3>Updated Installer &amp; Launcher Archives (${d.aux_files.length})</h3>
        <div class="table-wrap"><table>
          <thead><tr><th>Archive Path</th><th>SHA-256</th></tr></thead>
          <tbody>${d.aux_files.map(a => `<tr>
            <td><code>${esc(a.path)}</code></td>
            <td><button type="button" class="key-chip" title="${esc(a.sha256)} (click to copy)" data-copy="${esc(a.sha256)}" data-copy-label="Copied SHA-256">${esc(a.sha256)}</button></td>
          </tr>`).join('')}</tbody>
        </table></div>
      </div>
    `;
  }

  // Variant diffs: remote / push format
  if (Array.isArray(d.variants)) {
    consumedDetailKeys.add('variants');
    if (d.variants.length) {
      sectionsHtml += `
        <div class="audit-section">
          <h3>Updated Variants (${d.variants.length})</h3>
          ${d.variants.map(v => {
            const diff = classifyVariantDiff(v.added, v.updated, v.removed);
            const signerName = v.signer_label || resolveKeyLabel(v.signer_key_id);
            const metaBits = [
              `rev ${esc(v.old_revision)} &rarr; <b>rev ${esc(v.new_revision)}</b>`,
              v.file_count != null ? `${esc(v.file_count)} files` : null,
              v.total_bytes != null ? fmtBytes(Number(v.total_bytes)) : null,
              v.expires ? `expires ${esc(fmtTime(v.expires))}` : null,
            ].filter(Boolean).join(' · ');
            return `
              <div class="card" style="background:var(--surface-2);margin:0.55rem 0;padding:0.9rem 1rem">
                <div class="card-head" style="margin-bottom:0.45rem">
                  <div>
                    <b>${esc(v.pack)} / ${esc(v.variant)}</b>
                    <div class="muted" style="font-size:0.8rem">${metaBits}</div>
                    ${v.signer_key_id ? `<div class="muted" style="font-size:0.78rem;margin-top:0.2rem">Signed by ${signerName ? `<b>${esc(signerName)}</b> ` : ''}<button type="button" class="key-chip" data-copy="${esc(v.signer_key_id)}" data-copy-label="Copied Key ID">${esc(v.signer_key_id.slice(0, 12))}…</button></div>` : ''}
                  </div>
                  <div>${renderDiffSummaryBadges(diff)}</div>
                </div>
                ${renderDiffFileList(diff, 'No file changes (metadata/revision bump only)')}
              </div>
            `;
          }).join('')}
        </div>
      `;
    }
  }

  // Variant diffs: local CLI publish format
  if (d.packs && typeof d.packs === 'object' && !Array.isArray(d.packs)) {
    consumedDetailKeys.add('packs');
    const packCards = [];
    for (const [pname, pinfo] of Object.entries(d.packs)) {
      const vars = (pinfo && pinfo.variants) || {};
      for (const [vname, v] of Object.entries(vars)) {
        const diff = classifyVariantDiff(v.added, v.updated, v.removed);
        packCards.push(`
          <div class="card" style="background:var(--surface-2);margin:0.55rem 0;padding:0.9rem 1rem">
            <div class="card-head" style="margin-bottom:0.45rem">
              <div>
                <b>${esc(pname)} / ${esc(vname)}</b>
                <span class="muted" style="margin-left:0.45rem;font-size:0.82rem">rev ${esc(v.revision)} · ${esc(v.files)} files</span>
              </div>
              <div>${renderDiffSummaryBadges(diff)}</div>
            </div>
            ${renderDiffFileList(diff, 'No file changes (metadata/revision bump only)')}
          </div>
        `);
      }
      if (pinfo && Array.isArray(pinfo.removed_variants) && pinfo.removed_variants.length) {
        packCards.push(`<div class="alert err"><b>Removed variants from ${esc(pname)}:</b> ${pinfo.removed_variants.map(vn => `<code>${esc(pname + '/' + vn)}</code>`).join(', ')}</div>`);
      }
    }
    if (packCards.length) {
      sectionsHtml += `<div class="audit-section"><h3>Published Packs &amp; Variants</h3>${packCards.join('')}</div>`;
    }
  }

  if (Array.isArray(d.removed_variants)) {
    consumedDetailKeys.add('removed_variants');
    if (d.removed_variants.length) {
      sectionsHtml += `<div class="alert err"><b>Removed Variants:</b> ${d.removed_variants.map(x => `<code>${esc(x[0] + '/' + x[1])}</code>`).join(', ')}</div>`;
    }
  }
  if (Array.isArray(d.removed_packs)) {
    consumedDetailKeys.add('removed_packs');
    if (d.removed_packs.length) {
      sectionsHtml += `<div class="alert err"><b>Unpublished Packs:</b> ${d.removed_packs.map(x => `<code>${esc(x)}</code>`).join(', ')}</div>`;
    }
  }

  // Catch-all for any remaining/unrecognized keys so 100% of JSON is always represented
  const extraKvs = [];
  for (const [k, v] of Object.entries(d)) {
    if (consumedDetailKeys.has(k)) continue;
    extraKvs.push({ k: humanizeKey(k), v: formatAnyValueHtml(v) });
  }
  for (const [k, v] of Object.entries(e)) {
    if (consumedRootKeys.has(k)) continue;
    extraKvs.push({ k: humanizeKey(k), v: formatAnyValueHtml(v) });
  }
  if (e.details !== undefined && (typeof e.details !== 'object' || e.details === null || Array.isArray(e.details))) {
    extraKvs.push({ k: 'Details', v: formatAnyValueHtml(e.details) });
  }
  if (extraKvs.length) {
    sectionsHtml += `
      <div class="audit-section">
        <h3>Additional Details</h3>
        <div class="audit-kv-grid">
          ${extraKvs.map(item => `<div class="audit-kv"><div class="k">${esc(item.k)}</div><div class="v">${item.v}</div></div>`).join('')}
        </div>
      </div>
    `;
  }

  document.getElementById('auditModalBody').innerHTML = `
    <div id="auditModalHuman" class="fade-swap">
      <div class="audit-kv-grid">
        ${topKvs.map(item => `<div class="audit-kv${item.wide ? ' wide' : ''}"><div class="k">${esc(item.k)}</div><div class="v">${item.v}</div></div>`).join('')}
      </div>
      ${sectionsHtml}
    </div>
    <div id="auditModalRawWrap" class="fade-swap" style="display:none">
      <pre class="audit-raw-pre" style="max-height:60vh">${esc(rawJson)}</pre>
    </div>
  `;
  document.getElementById('auditModal').classList.add('open');
}

function toggleAuditModalRaw() {
  const human = document.getElementById('auditModalHuman');
  const raw = document.getElementById('auditModalRawWrap');
  const btn = document.getElementById('auditModalRawBtn');
  if (!human || !raw) return;
  AUDIT_MODAL_RAW_OPEN = !AUDIT_MODAL_RAW_OPEN;
  if (btn) btn.textContent = AUDIT_MODAL_RAW_OPEN ? 'Show Readable View' : 'Show Raw JSON';
  const outgoing = AUDIT_MODAL_RAW_OPEN ? human : raw;
  const incoming = AUDIT_MODAL_RAW_OPEN ? raw : human;
  if (prefersReducedMotion()) {
    outgoing.style.display = 'none';
    incoming.style.display = 'block';
    return;
  }
  outgoing.classList.add('fading');
  setTimeout(() => {
    outgoing.style.display = 'none';
    outgoing.classList.remove('fading');
    incoming.classList.add('fading');
    incoming.style.display = 'block';
    requestAnimationFrame(() => incoming.classList.remove('fading'));
  }, 115);
}


function auditEntryKey(e) {
  return `${e.timestamp || ''}|${e.user || ''}|${e.action || ''}`;
}

async function loadAudit(silent = false) {
  let entries;
  try {
    entries = await api('/api/admin/audit');
  } catch (err) {
    if (!silent) toast('Failed to load audit log: ' + err.message, 'err');
    return;
  }
  // Remember which raw JSON rows are currently expanded so live SSE refreshes don't close them
  const openKeys = new Set();
  document.querySelectorAll('.audit-raw-row.open').forEach(r => {
    if (r.dataset.entryKey) openKeys.add(r.dataset.entryKey);
  });

  AUDIT_ENTRIES = entries;
  const target = document.getElementById('auditTable');
  if (!entries.length) {
    swapContent(target, '<p class="muted">No audit entries yet.</p>', !silent);
    return;
  }
  const html = `
    <div class="table-wrap">
      <table>
        <thead><tr><th>Time</th><th>User</th><th>Action</th><th>Key ID(s)</th><th>Details</th></tr></thead>
        <tbody>
          ${entries.map((e, idx) => {
            const rawJson = JSON.stringify(e, null, 2);
            const ekey = auditEntryKey(e);
            const isOpen = openKeys.has(ekey);
            return `
              <tr>
                <td class="muted nowrap" title="${esc(e.timestamp)}">${esc(fmtTime(e.timestamp))}</td>
                <td class="nowrap"><b>${esc(e.user)}</b></td>
                <td class="nowrap"><span class="pill accent nowrap">${esc(e.action)}</span></td>
                <td class="nowrap">${(e.key_ids || []).map(k =>
                  `<button type="button" class="key-chip" title="${esc(k)} (click to copy)" data-copy="${esc(k)}" data-copy-label="Copied full Key ID">${esc(k.slice(0,12))}…</button>`
                ).join(' ')}</td>
                <td>${renderAuditDetails(e, idx).replace('>View raw<', isOpen ? '>Hide raw<' : '>View raw<')}</td>
              </tr>
              <tr id="audit-raw-row-${idx}" class="audit-raw-row${isOpen ? ' open visible' : ''}" data-entry-key="${esc(ekey)}">
                <td colspan="5" class="audit-raw-cell">
                  <div class="audit-raw-box">
                    <div class="audit-raw-head">
                      <span class="muted" style="font-size:0.78rem">Raw Audit JSON — <b>${esc(e.action)}</b> (${esc(e.timestamp)})</span>
                      <button type="button" class="btn sm" data-copy="${esc(rawJson)}" data-copy-label="Copied raw audit JSON">Copy JSON</button>
                    </div>
                    <pre class="audit-raw-pre">${esc(rawJson)}</pre>
                  </div>
                </td>
              </tr>
            `;
          }).join('')}
        </tbody>
      </table>
    </div>
  `;
  swapContent(target, html, !silent);
}


// =============================================================================
// Pack Builder (Drafts + Modrinth + Custom File Uploads + Unsigned Export)
// =============================================================================

let DRAFT = null;
let SAVED_DRAFT_SNAPSHOT = null;
let LIVE_DRAFT_SNAPSHOT = null;
let LIVE_DRAFT_NAME = null;
let DIFF_COMPARE_MODE = 'auto'; // 'auto' | 'live' | 'saved'
let DIFF_COLLAPSED = false;
let LIVE_FETCH_SEQ = 0;

function cloneDraft(d) {
  return d ? JSON.parse(JSON.stringify(d)) : null;
}

function livePackExists(name) {
  return Boolean(name && STATUS && Array.isArray(STATUS.packs) && STATUS.packs.some(p => p.name === name));
}

async function fetchLiveDraftSnapshot(name, force = false) {
  const cleanName = (name || '').trim();
  if (!cleanName || !livePackExists(cleanName)) {
    if (LIVE_DRAFT_NAME !== null || LIVE_DRAFT_SNAPSHOT !== null) {
      LIVE_DRAFT_NAME = null;
      LIVE_DRAFT_SNAPSHOT = null;
      renderDraftDiff();
      renderDraftFilesTable();
    }
    return;
  }
  if (!force && LIVE_DRAFT_NAME === cleanName && LIVE_DRAFT_SNAPSHOT) {
    renderDraftDiff();
    return;
  }
  const seq = ++LIVE_FETCH_SEQ;
  try {
    const snap = await api('/api/admin/packs/' + encodeURIComponent(cleanName) + '/live-draft');
    if (seq !== LIVE_FETCH_SEQ) return;
    if (!DRAFT || (DRAFT.name || '').trim() !== cleanName) return;
    LIVE_DRAFT_NAME = cleanName;
    LIVE_DRAFT_SNAPSHOT = snap;
    renderDraftDiff();
    renderDraftFilesTable();
  } catch {
    if (seq !== LIVE_FETCH_SEQ) return;
    LIVE_DRAFT_NAME = null;
    LIVE_DRAFT_SNAPSHOT = null;
    renderDraftDiff();
    renderDraftFilesTable();
  }
}

function globToRegExp(glob) {
  const norm = String(glob || '').toLowerCase();
  let re = '^';
  for (let i = 0; i < norm.length; i++) {
    const ch = norm[i];
    if (ch === '*') {
      if (norm[i + 1] === '*') {
        re += '.*';
        i++;
        if (norm[i + 1] === '/') i++;
      } else {
        re += '[^/]*';
      }
    } else if (ch === '?') {
      re += '[^/]';
    } else if (/[.+^${}()|[\]\\]/.test(ch)) {
      re += '\\' + ch;
    } else {
      re += ch;
    }
  }
  return new RegExp(re + '$');
}

function globMatchesPath(pattern, relPath) {
  const p = String(pattern || '').trim();
  if (!p) return false;
  const target = String(relPath || '').toLowerCase();
  if (p.toLowerCase() === target) return true;
  try { return globToRegExp(p).test(target); } catch { return false; }
}

function resolveDraftVariantFiles(draft, vn) {
  if (!draft || !draft.variants || !draft.variants[vn]) return new Map();
  const chain = [];
  const seen = new Set();
  let cur = vn;
  while (cur && draft.variants[cur] && !seen.has(cur)) {
    seen.add(cur);
    chain.unshift(draft.variants[cur]);
    cur = draft.variants[cur].extends || null;
  }
  const map = new Map();
  for (const f of (draft.files || [])) {
    map.set(f.path.toLowerCase(), f);
  }
  for (const v of chain) {
    const excludes = v.exclude || [];
    if (excludes.length) {
      for (const [k, f] of Array.from(map.entries())) {
        if (excludes.some(pat => globMatchesPath(pat, f.path))) {
          map.delete(k);
        }
      }
    }
    for (const ov of (v.overlays || [])) {
      map.set(ov.path.toLowerCase(), ov);
    }
  }
  return map;
}

function computeFileListDiff(oldFiles, newFiles) {
  const oldMap = new Map();
  for (const f of (oldFiles || [])) oldMap.set(f.path.toLowerCase(), f);
  const newMap = new Map();
  for (const f of (newFiles || [])) newMap.set(f.path.toLowerCase(), f);

  const rawAdded = [];
  const rawRemoved = [];
  const updated = [];

  for (const [k, nf] of newMap.entries()) {
    const of = oldMap.get(k);
    if (!of) {
      rawAdded.push(nf);
    } else if ((of.sha256 || '') !== (nf.sha256 || '')) {
      updated.push({ path: nf.path, oldSize: of.size || 0, newSize: nf.size || 0, file: nf });
    }
  }
  for (const [k, of] of oldMap.entries()) {
    if (!newMap.has(k)) rawRemoved.push(of);
  }

  // Match replacements by Modrinth project_id first when available
  const matchedRem = new Set();
  const matchedAdd = new Set();
  const replaced = [];
  for (let ri = 0; ri < rawRemoved.length; ri++) {
    const rf = rawRemoved[ri];
    if (!rf.modrinth_project_id) continue;
    const ai = rawAdded.findIndex((af, idx) =>
      !matchedAdd.has(idx) && af.modrinth_project_id && af.modrinth_project_id === rf.modrinth_project_id
    );
    if (ai >= 0) {
      matchedRem.add(ri);
      matchedAdd.add(ai);
      replaced.push({
        from: rf.path,
        to: rawAdded[ai].path,
        oldSize: rf.size || 0,
        newSize: rawAdded[ai].size || 0,
        file: rawAdded[ai],
      });
    }
  }

  // Pass 1: match remaining files by same directory, extension, and normalized filename stem
  const remMeta = rawRemoved
    .map((f, i) => ({ f, i, ...splitFilePath(f.path), matched: matchedRem.has(i) }));
  const addMeta = rawAdded
    .map((f, i) => ({ f, i, ...splitFilePath(f.path), matched: matchedAdd.has(i) }));

  for (const r of remMeta) {
    if (r.matched) continue;
    let best = null;
    let bestScore = -1;
    for (const a of addMeta) {
      if (a.matched) continue;
      if (a.dir !== r.dir || a.ext !== r.ext || a.stem !== r.stem) continue;
      if (r.f.modrinth_project_id && a.f.modrinth_project_id && r.f.modrinth_project_id !== a.f.modrinth_project_id) continue;
      const score = commonPrefixLen(r.base.toLowerCase(), a.base.toLowerCase());
      if (score > bestScore) { bestScore = score; best = a; }
    }
    if (best) {
      r.matched = true;
      best.matched = true;
      replaced.push({
        from: r.path,
        to: best.path,
        oldSize: r.f.size || 0,
        newSize: best.f.size || 0,
        file: best.f,
      });
    }
  }

  // Pass 2: pure 1-for-1 same-directory/extension swap only when total raw removed & added in that dir+ext are both 1
  const totalRemByDir = new Map();
  const totalAddByDir = new Map();
  for (const r of remMeta) { const k = r.dir + '|' + r.ext; totalRemByDir.set(k, (totalRemByDir.get(k) || 0) + 1); }
  for (const a of addMeta) { const k = a.dir + '|' + a.ext; totalAddByDir.set(k, (totalAddByDir.get(k) || 0) + 1); }
  for (const r of remMeta) {
    if (r.matched) continue;
    const k = r.dir + '|' + r.ext;
    if (totalRemByDir.get(k) === 1 && totalAddByDir.get(k) === 1) {
      const a = addMeta.find(x => !x.matched && (x.dir + '|' + x.ext) === k);
      if (a && !(r.f.modrinth_project_id && a.f.modrinth_project_id && r.f.modrinth_project_id !== a.f.modrinth_project_id)) {
        r.matched = true;
        a.matched = true;
        replaced.push({
          from: r.path,
          to: a.path,
          oldSize: r.f.size || 0,
          newSize: a.f.size || 0,
          file: a.f,
        });
      }
    }
  }

  replaced.sort((a, b) => a.to.localeCompare(b.to));
  const added = addMeta.filter(a => !a.matched).map(a => ({ path: a.path, size: a.f.size || 0, file: a.f }))
    .sort((a, b) => a.path.localeCompare(b.path));
  const removed = remMeta.filter(r => !r.matched).map(r => ({ path: r.path, size: r.f.size || 0, file: r.f }))
    .sort((a, b) => a.path.localeCompare(b.path));
  updated.sort((a, b) => a.path.localeCompare(b.path));

  return { added, replaced, updated, removed };
}

function activeDiffBaseline() {
  const hasLive = Boolean(LIVE_DRAFT_SNAPSHOT && DRAFT && (DRAFT.name || '').trim() === LIVE_DRAFT_NAME);
  const hasSaved = Boolean(SAVED_DRAFT_SNAPSHOT);
  let mode = DIFF_COMPARE_MODE;
  if (mode === 'live' && !hasLive) mode = hasSaved ? 'saved' : 'new';
  else if (mode === 'saved' && !hasSaved) mode = hasLive ? 'live' : 'new';
  else if (mode === 'auto') mode = hasLive ? 'live' : (hasSaved ? 'saved' : 'new');

  if (mode === 'live') return { mode: 'live', label: 'Live Published Pack', baseline: LIVE_DRAFT_SNAPSHOT, hasLive, hasSaved };
  if (mode === 'saved') return { mode: 'saved', label: 'Last Saved Draft', baseline: SAVED_DRAFT_SNAPSHOT, hasLive, hasSaved };
  return { mode: 'new', label: 'New Pack', baseline: null, hasLive, hasSaved };
}

function computeDraftDiff(baseline, current) {
  const base = baseline || { name: '', minecraft: null, loader: null, description: null, clean: [], expires_days: null, files: [], variants: {} };
  const metaChanges = [];
  const checkMeta = (label, a, b) => {
    const sa = a == null ? '' : String(a);
    const sb = b == null ? '' : String(b);
    if (sa !== sb) metaChanges.push({ label, from: sa || '(none)', to: sb || '(none)' });
  };
  if (baseline) {
    checkMeta('Pack Name', base.name, current.name);
    checkMeta('Minecraft', base.minecraft, current.minecraft);
    checkMeta('Loader', base.loader || 'vanilla', current.loader || 'vanilla');
    checkMeta('Description', base.description || '', current.description || '');
    checkMeta('Clean Folders', (base.clean || []).join(', '), (current.clean || []).join(', '));
    checkMeta('Expiry Days', base.expires_days != null ? base.expires_days : '', current.expires_days != null ? current.expires_days : '');
  }

  const baseFiles = computeFileListDiff(base.files || [], current.files || []);
  const oldVars = Object.keys(base.variants || {});
  const newVars = Object.keys(current.variants || {});
  const allVars = Array.from(new Set([...oldVars, ...newVars])).sort();

  const variantDiffs = [];
  for (const vn of allVars) {
    const hadVar = Boolean(base.variants && base.variants[vn]);
    const hasVar = Boolean(current.variants && current.variants[vn]);
    const oldMap = hadVar ? resolveDraftVariantFiles(base, vn) : new Map();
    const newMap = hasVar ? resolveDraftVariantFiles(current, vn) : new Map();
    const vdiff = computeFileListDiff(Array.from(oldMap.values()), Array.from(newMap.values()));
    const oldExt = hadVar ? (base.variants[vn].extends || '') : '';
    const newExt = hasVar ? (current.variants[vn].extends || '') : '';
    const changed = !hadVar || !hasVar || oldExt !== newExt ||
      vdiff.added.length || vdiff.replaced.length || vdiff.updated.length || vdiff.removed.length;
    if (changed) {
      variantDiffs.push({
        name: vn,
        status: !hadVar ? 'added' : (!hasVar ? 'removed' : 'modified'),
        extendsChanged: hadVar && hasVar && oldExt !== newExt ? { from: oldExt || '(none)', to: newExt || '(none)' } : null,
        diff: vdiff,
      });
    }
  }

  const totalChanges = metaChanges.length +
    baseFiles.added.length + baseFiles.replaced.length + baseFiles.updated.length + baseFiles.removed.length +
    variantDiffs.length;

  return { metaChanges, baseFiles, variantDiffs, totalChanges };
}

function renderRichFileDiffList(diff, emptyMsg = 'No file changes') {
  const items = [];
  for (const r of diff.replaced) {
    const f = splitFilePath(r.from);
    const t = splitFilePath(r.to);
    const sz = (r.oldSize || r.newSize) ? ` <span class="muted">(${fmtBytes(r.oldSize)} &rarr; ${fmtBytes(r.newSize)})</span>` : '';
    if (f.dir && f.dir === t.dir) {
      items.push(`<div class="diff-rep">&#8644; <span class="muted">${esc(f.dir)}</span><span class="diff-old">${esc(f.name)}</span><span class="diff-arrow">&rarr;</span><span class="diff-new">${esc(t.name)}</span>${sz}</div>`);
    } else {
      items.push(`<div class="diff-rep">&#8644; <span class="diff-old">${esc(r.from)}</span><span class="diff-arrow">&rarr;</span><span class="diff-new">${esc(r.to)}</span>${sz}</div>`);
    }
  }
  for (const x of diff.added) {
    items.push(`<div class="diff-add">+ ${esc(x.path)}${x.size ? ` <span class="muted">(${fmtBytes(x.size)})</span>` : ''}</div>`);
  }
  for (const x of diff.updated) {
    items.push(`<div class="diff-upd">~ ${esc(x.path)} <span class="muted">(${fmtBytes(x.oldSize)} &rarr; ${fmtBytes(x.newSize)})</span></div>`);
  }
  for (const x of diff.removed) {
    items.push(`<div class="diff-rem">- ${esc(x.path)}${x.size ? ` <span class="muted">(${fmtBytes(x.size)})</span>` : ''}</div>`);
  }
  if (!items.length) return `<div class="muted">${esc(emptyMsg)}</div>`;
  return `<div class="diff-list diff-scroll">${items.join('')}</div>`;
}

function renderRichDiffSummaryBadges(diff) {
  const bits = [];
  if (diff.added.length) bits.push(`<span class="pill ok">+${diff.added.length} added</span>`);
  if (diff.replaced.length) bits.push(`<span class="pill rep">&#8644; ${diff.replaced.length} replaced</span>`);
  if (diff.updated.length) bits.push(`<span class="pill warn">~${diff.updated.length} updated</span>`);
  if (diff.removed.length) bits.push(`<span class="pill err">-${diff.removed.length} removed</span>`);
  return bits.length ? bits.join(' ') : '<span class="muted">No file changes</span>';
}

function getCurrentFileDiffStatusMap() {
  const out = new Map();
  if (!DRAFT) return out;
  const { baseline } = activeDiffBaseline();
  if (!baseline) return out;
  const diff = computeFileListDiff(baseline.files || [], DRAFT.files || []);
  for (const x of diff.added) out.set(x.path.toLowerCase(), { kind: 'added', label: 'ADDED', cls: 'ok' });
  for (const x of diff.updated) out.set(x.path.toLowerCase(), { kind: 'updated', label: 'UPDATED', cls: 'warn', title: `${fmtBytes(x.oldSize)} → ${fmtBytes(x.newSize)}` });
  for (const r of diff.replaced) out.set(r.to.toLowerCase(), { kind: 'replaced', label: 'REPLACED', cls: 'rep', title: `Replaces ${r.from}` });
  return out;
}

function renderDraftDiff() {
  const card = document.getElementById('builderDiffCard');
  if (!card) return;
  if (!DRAFT) {
    card.style.display = 'none';
    return;
  }
  const { mode, label, baseline, hasLive, hasSaved } = activeDiffBaseline();
  if (!baseline) {
    card.style.display = 'none';
    return;
  }
  const d = computeDraftDiff(baseline, DRAFT);
  card.style.display = '';
  card.classList.toggle('has-changes', d.totalChanges > 0);

  const toggleHtml = (hasLive && hasSaved) ? `
    <div class="seg-group" role="group" aria-label="Diff baseline">
      <button type="button" class="seg-btn ${mode === 'live' ? 'active' : ''}" data-action="set-diff-mode" data-mode="live">vs. Live Pack</button>
      <button type="button" class="seg-btn ${mode === 'saved' ? 'active' : ''}" data-action="set-diff-mode" data-mode="saved">vs. Saved Draft</button>
    </div>
  ` : `<span class="pill accent">vs. ${esc(label)}</span>`;

  const summaryHtml = d.totalChanges === 0
    ? '<span class="pill ok">No pending changes</span>'
    : `${d.metaChanges.length ? `<span class="pill accent">${d.metaChanges.length} metadata</span> ` : ''}${renderRichDiffSummaryBadges(d.baseFiles)}${d.variantDiffs.length ? ` <span class="pill">${d.variantDiffs.length} variant(s) affected</span>` : ''}`;

  if (d.totalChanges === 0) {
    card.innerHTML = `
      <div class="card-head" style="margin-bottom:0">
        <div class="row-inline">
          <h3 style="margin:0">Changes Diff</h3>
          ${toggleHtml}
          ${summaryHtml}
        </div>
        <span class="muted">Matches ${esc(label.toLowerCase())}</span>
      </div>
    `;
    return;
  }

  const bodyHtml = DIFF_COLLAPSED ? '' : `
    <div class="diff-grid">
      ${d.metaChanges.length ? `
        <div class="diff-section">
          <div class="diff-section-head"><span>Metadata Changes</span></div>
          <div class="diff-list">
            ${d.metaChanges.map(m => `
              <div class="diff-meta-row">
                <span class="muted">${esc(m.label)}:</span>
                <span class="diff-old">${esc(m.from)}</span>
                <span class="diff-arrow">&rarr;</span>
                <span class="diff-new">${esc(m.to)}</span>
              </div>
            `).join('')}
          </div>
        </div>
      ` : ''}
      ${(d.baseFiles.added.length || d.baseFiles.replaced.length || d.baseFiles.updated.length || d.baseFiles.removed.length) ? `
        <div class="diff-section">
          <div class="diff-section-head">
            <span>Base Pack Files</span>
            <span>${renderRichDiffSummaryBadges(d.baseFiles)}</span>
          </div>
          ${renderRichFileDiffList(d.baseFiles)}
        </div>
      ` : ''}
      ${d.variantDiffs.length ? `
        <div class="diff-section">
          <div class="diff-section-head">
            <span>Per-Variant Effective Changes (with inheritance, excludes &amp; overlays)</span>
          </div>
          <div class="diff-grid" style="margin-top:0.35rem">
            ${d.variantDiffs.map(vd => `
              <div style="background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:0.55rem 0.75rem">
                <div class="diff-section-head" style="margin-bottom:0.3rem">
                  <span>
                    <b>${esc(vd.name)}</b>
                    ${vd.status === 'added' ? ' <span class="pill ok">NEW VARIANT</span>' : (vd.status === 'removed' ? ' <span class="pill err">REMOVED VARIANT</span>' : '')}
                    ${vd.extendsChanged ? ` <span class="muted">extends: <span class="diff-old">${esc(vd.extendsChanged.from)}</span> &rarr; <span class="diff-new">${esc(vd.extendsChanged.to)}</span></span>` : ''}
                  </span>
                  <span>${renderRichDiffSummaryBadges(vd.diff)}</span>
                </div>
                ${renderRichFileDiffList(vd.diff, 'Variant configuration changed (no effective file changes)')}
              </div>
            `).join('')}
          </div>
        </div>
      ` : ''}
    </div>
  `;

  card.innerHTML = `
    <div class="card-head" style="margin-bottom:${DIFF_COLLAPSED ? '0' : '0.2rem'}">
      <div class="row-inline">
        <h3 style="margin:0">Changes Diff</h3>
        ${toggleHtml}
        ${summaryHtml}
      </div>
      <button type="button" class="btn sm" data-action="toggle-diff-collapse">${DIFF_COLLAPSED ? 'Show details' : 'Hide details'}</button>
    </div>
    ${bodyHtml}
  `;
}

function emptyDraft(name = 'new-pack') {
  return {
    name,
    minecraft: '1.21.1',
    loader: 'fabric 0.16.10',
    description: '',
    clean: ['mods'],
    expires_days: null,
    files: [],
    variants: { full: { extends: null, exclude: [], overlays: [], clean: null } },
  };
}

async function initBuilder() {
  await ensureMcVersionsLoaded();
  // Populate live pack import selector
  const impSel = document.getElementById('importLiveSelect');
  const prevImp = impSel.value;
  impSel.innerHTML = '<option value="">Import live pack…</option>' +
    ((STATUS && STATUS.packs) || []).map(p => `<option value="${esc(p.name)}">${esc(p.name)}</option>`).join('');
  if (prevImp) impSel.value = prevImp;

  try {
    const drafts = await api('/api/admin/drafts');
    const sel = document.getElementById('draftSelect');
    const cur = DRAFT ? DRAFT.name : sel.value;
    sel.innerHTML = '<option value="">— Select saved draft —</option>' +
      drafts.map(d => `<option value="${esc(d.name)}">${esc(d.name)} (${d.files} files · ${d.variants} var)</option>`).join('');
    if (cur && drafts.some(d => d.name === cur)) sel.value = cur;
    if (!DRAFT) {
      if (drafts.length) {
        await loadDraft(drafts[0].name);
      } else {
        DRAFT = emptyDraft('my-pack');
        renderDraft();
      }
    }
  } catch (err) {
    toast('Failed to load drafts: ' + err.message, 'err');
  }
}

function newDraft() {
  DRAFT = emptyDraft('my-pack');
  SAVED_DRAFT_SNAPSHOT = null;
  LIVE_DRAFT_SNAPSHOT = null;
  LIVE_DRAFT_NAME = null;
  DIFF_COMPARE_MODE = 'auto';
  document.getElementById('draftSelect').value = '';
  document.getElementById('builderExportBox').innerHTML = '';
  const rn = document.getElementById('builderRemoteNotice'); if (rn) rn.innerHTML = '';
  renderDraft();
  toast('Started new pack draft', 'ok');
}

async function loadDraft(name) {
  try {
    DRAFT = await api('/api/admin/drafts/' + encodeURIComponent(name));
    if (!DRAFT.variants || !Object.keys(DRAFT.variants).length) {
      DRAFT.variants = { full: { extends: null, exclude: [], overlays: [], clean: null } };
    }
    SAVED_DRAFT_SNAPSHOT = cloneDraft(DRAFT);
    DIFF_COMPARE_MODE = 'auto';
    document.getElementById('draftSelect').value = DRAFT.name;
    document.getElementById('builderExportBox').innerHTML = '';
    const rn = document.getElementById('builderRemoteNotice'); if (rn) rn.innerHTML = '';
    renderDraft();
    fetchLiveDraftSnapshot(DRAFT.name, false);
  } catch (err) {
    toast('Failed to load draft: ' + err.message, 'err');
  }
}

async function importLivePack() {
  const pack = document.getElementById('importLiveSelect').value;
  if (!pack) { toast('Pick a live pack to import first', 'err'); return; }
  try {
    DRAFT = await api('/api/admin/drafts/import/' + encodeURIComponent(pack), { method: 'POST' });
    SAVED_DRAFT_SNAPSHOT = cloneDraft(DRAFT);
    LIVE_DRAFT_SNAPSHOT = cloneDraft(DRAFT);
    LIVE_DRAFT_NAME = DRAFT.name;
    DIFF_COMPARE_MODE = 'live';
    toast(`Imported live pack '${pack}' into draft`, 'ok');
    await initBuilder();
    renderDraft();
  } catch (err) {
    toast('Import failed: ' + err.message, 'err');
  }
}

function renderImportProgressUi(box, filename, filesize) {
  box.innerHTML = `
    <div class="prog-card">
      <div class="prog-steps">
        <span class="prog-step active" id="impStep-upload">1. Upload</span>
        <span class="prog-step" id="impStep-parsing">2. Parse Index</span>
        <span class="prog-step" id="impStep-modrinth">3. Verify Modrinth CDN</span>
        <span class="prog-step" id="impStep-overrides">4. Stage Overrides</span>
        <span class="prog-step" id="impStep-saving">5. Save Draft</span>
      </div>
      <div class="prog-head">
        <b id="impProgLabel">Uploading ${esc(filename)} (${fmtBytes(filesize)})…</b>
        <span id="impProgPct" class="muted">0%</span>
      </div>
      <div class="prog-track"><div id="impProgFill" class="prog-fill"></div></div>
      <div id="impProgDetail" class="prog-detail">Connecting…</div>
    </div>
  `;
}

function setImportStep(stage) {
  const order = ['upload', 'parsing', 'modrinth', 'overrides', 'saving'];
  const idx = order.indexOf(stage);
  for (let i = 0; i < order.length; i++) {
    const el = document.getElementById('impStep-' + order[i]);
    if (!el) continue;
    el.classList.remove('active', 'done');
    if (i < idx) el.classList.add('done');
    else if (i === idx) el.classList.add('active');
  }
}

function updateImportProgress(stage, label, pct, detail, indeterminate = false) {
  setImportStep(stage);
  const lbl = document.getElementById('impProgLabel');
  const pctEl = document.getElementById('impProgPct');
  const fill = document.getElementById('impProgFill');
  const det = document.getElementById('impProgDetail');
  if (lbl) lbl.textContent = label;
  if (pctEl) pctEl.textContent = indeterminate ? '…' : `${Math.round(pct)}%`;
  if (fill) {
    fill.classList.toggle('indet', indeterminate);
    if (!indeterminate) fill.style.width = `${Math.max(0, Math.min(100, pct))}%`;
  }
  if (det && detail != null) det.textContent = detail;
}

function uploadMrpackStreaming(url, file, onEvent) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open('POST', url, true);
    xhr.setRequestHeader('Content-Type', 'application/octet-stream');
    xhr.setRequestHeader('Accept', 'application/x-ndjson');
    if (ME && ME.csrf_token) xhr.setRequestHeader('X-CSRF-Token', ME.csrf_token);

    const startedAt = Date.now();
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable && e.total > 0) {
        const pct = (e.loaded / e.total) * 100;
        const elapsedSec = Math.max(0.1, (Date.now() - startedAt) / 1000);
        const speed = fmtBytes(e.loaded / elapsedSec) + '/s';
        updateImportProgress(
          'upload',
          `Uploading ${file.name}…`,
          pct,
          `${fmtBytes(e.loaded)} / ${fmtBytes(e.total)} · ${speed}`,
          false
        );
      }
    };
    xhr.upload.onload = () => {
      updateImportProgress('parsing', 'Upload complete — waiting for server to parse .mrpack…', 0, 'Streaming to server complete; inspecting archive…', true);
    };

    let processedLen = 0;
    let finalResult = null;
    let streamError = null;

    const drainLines = (flush) => {
      const txt = xhr.responseText || '';
      if (txt.length <= processedLen) return;
      const chunk = txt.slice(processedLen);
      const lines = chunk.split('\n');
      const completeCount = flush ? lines.length : lines.length - 1;
      let consumed = 0;
      for (let i = 0; i < completeCount; i++) {
        const line = lines[i];
        consumed += line.length + (i < lines.length - 1 ? 1 : 0);
        const trimmed = line.trim();
        if (!trimmed) continue;
        try {
          const ev = JSON.parse(trimmed);
          if (ev.type === 'done') finalResult = ev.result;
          else if (ev.type === 'error') streamError = ev.error || 'Import failed';
          else onEvent(ev);
        } catch {}
      }
      processedLen += consumed;
    };

    xhr.onprogress = () => drainLines(false);
    xhr.onload = () => {
      if (xhr.status === 401) {
        location.href = '/auth/login';
        reject(new Error('Authentication required'));
        return;
      }
      drainLines(true);
      if (xhr.status < 200 || xhr.status >= 300) {
        let msg = `HTTP ${xhr.status}`;
        try { msg = JSON.parse(xhr.responseText).error || msg; } catch { if (xhr.responseText) msg = xhr.responseText.slice(0, 300); }
        reject(new Error(msg));
        return;
      }
      if (streamError) {
        reject(new Error(streamError));
        return;
      }
      if (finalResult) {
        resolve(finalResult);
        return;
      }
      // Fallback for plain JSON response
      try {
        const parsed = JSON.parse(xhr.responseText);
        if (parsed.error) reject(new Error(parsed.error));
        else resolve(parsed);
      } catch {
        reject(new Error('Unexpected end of import stream'));
      }
    };
    xhr.onerror = () => reject(new Error('Network error during .mrpack upload'));
    xhr.ontimeout = () => reject(new Error('Upload timed out'));
    xhr.send(file);
  });
}

async function importMrpackFile(input) {
  const file = input.files && input.files[0];
  if (!file) return;
  input.value = '';
  const btn = document.getElementById('mrpackImportBtn');
  const box = document.getElementById('builderExportBox');
  if (btn) { btn.disabled = true; btn.textContent = 'Importing .mrpack…'; }
  renderImportProgressUi(box, file.name, file.size);
  try {
    const curName = (document.getElementById('bName')?.value || '').trim();
    const qs = (curName && curName !== 'my-pack' && curName !== 'new-pack')
      ? ('?name=' + encodeURIComponent(curName))
      : '';
    const res = await uploadMrpackStreaming('/api/admin/drafts/import-mrpack' + qs, file, (ev) => {
      if (ev.type === 'stage') {
        updateImportProgress(ev.stage, ev.message || ev.stage, 0, ev.message || '', true);
      } else if (ev.type === 'progress') {
        const pct = ev.total > 0 ? (ev.done / ev.total) * 100 : 0;
        const label = ev.stage === 'modrinth'
          ? `Verifying Modrinth CDN mods (${ev.done} / ${ev.total})…`
          : `Staging override files (${ev.done} / ${ev.total})…`;
        updateImportProgress(ev.stage, label, pct, ev.item || '', false);
      }
    });
    const prevSame = (DRAFT && res.draft && DRAFT.name === res.draft.name) ? cloneDraft(DRAFT) : null;
    DRAFT = res.draft;
    if (!DRAFT.variants || !Object.keys(DRAFT.variants).length) {
      DRAFT.variants = { full: { extends: null, exclude: [], overlays: [], clean: null } };
    }
    SAVED_DRAFT_SNAPSHOT = prevSame || cloneDraft(DRAFT);
    DIFF_COMPARE_MODE = 'auto';
    await initBuilder();
    renderDraft();
    fetchLiveDraftSnapshot(DRAFT.name, true);
    const st = res.stats || {};
    const warns = res.warnings || [];
    box.innerHTML = `
      <div class="alert ok">
        <b>Imported <code>${esc(file.name)}</code> into draft <code>${esc(DRAFT.name)}</code></b> —
        ${esc(st.modrinth_files || 0)} Modrinth CDN file(s), ${esc(st.override_files || 0)} staged override(s)${st.skipped_files ? `, ${esc(st.skipped_files)} skipped` : ''}.
      </div>
      ${warns.length ? `<div class="alert info"><b>Import notes (${warns.length}):</b><ul>${warns.slice(0, 30).map(w => `<li>${esc(w)}</li>`).join('')}${warns.length > 30 ? `<li>…and ${warns.length - 30} more</li>` : ''}</ul></div>` : ''}
    `;
    toast(`Imported ${file.name} (${(st.modrinth_files || 0) + (st.override_files || 0)} files)`, 'ok');
  } catch (err) {
    box.innerHTML = `<div class="alert err"><b>.mrpack import failed:</b> ${esc(err.message)}</div>`;
    toast('Import .mrpack failed: ' + err.message, 'err');
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = 'Import .mrpack'; }
  }
}

let MC_VERSIONS = null;
const LOADER_VER_CACHE = new Map();

function parseLoaderField(raw) {
  if (!raw || !raw.trim()) return { kind: 'vanilla', version: '' };
  const parts = raw.trim().split(/\s+/);
  const kind = parts[0].toLowerCase();
  const allowed = ['fabric', 'neoforge', 'forge', 'quilt', 'vanilla'];
  if (!allowed.includes(kind)) return { kind: 'fabric', version: parts[1] || '' };
  return { kind, version: parts[1] || '' };
}

async function ensureMcVersionsLoaded() {
  if (MC_VERSIONS) return MC_VERSIONS;
  try {
    const res = await api('/api/admin/versions/minecraft');
    MC_VERSIONS = res.versions || ['1.21.1', '1.20.1'];
  } catch {
    MC_VERSIONS = ['1.21.5', '1.21.4', '1.21.1', '1.20.4', '1.20.1', '1.19.4', '1.19.2', '1.18.2'];
  }
  return MC_VERSIONS;
}

function populateMcSelect(selected) {
  const sel = document.getElementById('bMc');
  const list = MC_VERSIONS ? [...MC_VERSIONS] : ['1.21.1', '1.20.1'];
  if (selected && !list.includes(selected)) list.unshift(selected);
  sel.innerHTML = list.map(v => `<option value="${esc(v)}">${esc(v)}</option>`).join('');
  sel.value = selected && list.includes(selected) ? selected : list[0];
}

async function refreshLoaderVersions(kind, mc, desiredVersion = '') {
  const sel = document.getElementById('bLoaderVer');
  if (!kind || kind === 'vanilla') {
    sel.disabled = true;
    sel.innerHTML = '<option value="">(none — vanilla)</option>';
    sel.value = '';
    return;
  }
  sel.disabled = false;
  const cacheKey = kind + '@' + (mc || '');
  let versions = LOADER_VER_CACHE.get(cacheKey);
  if (!versions) {
    sel.innerHTML = desiredVersion
      ? `<option value="${esc(desiredVersion)}">${esc(desiredVersion)} (loading…)</option>`
      : '<option value="">Loading versions…</option>';
    try {
      const params = new URLSearchParams({ loader: kind });
      if (mc) params.set('minecraft', mc);
      const res = await api('/api/admin/versions/loader?' + params.toString());
      versions = res.versions || [];
      LOADER_VER_CACHE.set(cacheKey, versions);
    } catch {
      versions = [];
    }
  }
  const list = [...versions];
  if (desiredVersion && !list.includes(desiredVersion)) list.unshift(desiredVersion);
  if (!list.length) {
    sel.innerHTML = '<option value="">(no versions found for MC ' + esc(mc || '?') + ')</option>';
    return;
  }
  sel.innerHTML = list.map(v => `<option value="${esc(v)}">${esc(v)}</option>`).join('');
  sel.value = desiredVersion && list.includes(desiredVersion) ? desiredVersion : list[0];
}

async function onMcOrLoaderChanged() {
  const mc = document.getElementById('bMc').value;
  const kind = document.getElementById('bLoaderKind').value;
  await refreshLoaderVersions(kind, mc, '');
  syncDraftFromInputs();
  renderDraftDiff();
}

function syncDraftFromInputs() {
  if (!DRAFT) DRAFT = emptyDraft();
  DRAFT.name = document.getElementById('bName').value.trim();
  DRAFT.minecraft = document.getElementById('bMc').value.trim() || null;
  const kind = document.getElementById('bLoaderKind').value;
  const ver = document.getElementById('bLoaderVer').value.trim();
  if (kind === 'vanilla') {
    DRAFT.loader = null;
  } else {
    DRAFT.loader = ver ? (kind + ' ' + ver) : kind;
  }
  DRAFT.description = document.getElementById('bDesc').value.trim() || null;
  DRAFT.clean = document.getElementById('bClean').value.split(',').map(s => s.trim()).filter(Boolean);
  const exp = document.getElementById('bExpDays').value.trim();
  DRAFT.expires_days = exp ? parseInt(exp, 10) : null;
}

async function saveCurrentDraft(silent = false) {
  syncDraftFromInputs();
  if (!DRAFT.name) { toast('Pack name is required', 'err'); return false; }
  try {
    await api('/api/admin/drafts/' + encodeURIComponent(DRAFT.name), {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(DRAFT),
    });
    SAVED_DRAFT_SNAPSHOT = cloneDraft(DRAFT);
    if (!silent) toast(`Saved draft '${DRAFT.name}'`, 'ok');
    await initBuilder();
    renderDraftDiff();
    renderDraftFilesTable();
    return true;
  } catch (err) {
    toast('Save failed: ' + err.message, 'err');
    return false;
  }
}

async function deleteCurrentDraft() {
  if (!DRAFT || !DRAFT.name) return;
  if (!confirm(`Delete draft '${DRAFT.name}'? (Does not affect already published packs.)`)) return;
  try {
    await api('/api/admin/drafts/' + encodeURIComponent(DRAFT.name), { method: 'DELETE' });
    toast(`Deleted draft '${DRAFT.name}'`, 'ok');
    DRAFT = null;
    SAVED_DRAFT_SNAPSHOT = null;
    LIVE_DRAFT_SNAPSHOT = null;
    LIVE_DRAFT_NAME = null;
    await initBuilder();
  } catch (err) {
    toast('Delete failed: ' + err.message, 'err');
  }
}

const VARIANT_SEARCH_STATE = new Map();
let DRAFT_FILES_SEARCH_STATE = { q: '', matchedPaths: null, timer: null };

function localFallbackMatchFiles(files, q) {
  const terms = q.toLowerCase().split(/\s+/).filter(Boolean);
  if (!terms.length) return null;
  const set = new Set();
  for (const f of files) {
    const hay = `${f.path} ${f.title || ''} ${f.source || ''} ${f.environment || ''}`.toLowerCase();
    if (terms.every(t => hay.includes(t))) set.add(f.path.toLowerCase());
  }
  return set;
}

async function queryDraftFilesFts(q) {
  const files = (DRAFT && DRAFT.files) || [];
  const localSet = localFallbackMatchFiles(files, q);
  if (!DRAFT || !DRAFT.name || !/^[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9_-])?$/.test(DRAFT.name)) {
    return localSet;
  }
  try {
    const res = await api(`/api/admin/drafts/${encodeURIComponent(DRAFT.name)}/files/search?q=${encodeURIComponent(q)}`);
    const merged = new Set((res.paths || []).map(p => p.toLowerCase()));
    if (localSet) {
      for (const p of localSet) merged.add(p);
    }
    return merged;
  } catch {
    return localSet;
  }
}

function renderDraftFilesTable() {
  const files = (DRAFT && DRAFT.files) || [];
  document.getElementById('bFileCount').textContent = files.length;
  const metaEl = document.getElementById('draftFilesSearchMeta');
  if (!files.length) {
    if (metaEl) metaEl.textContent = '';
    document.getElementById('bFilesTable').innerHTML = '<p class="muted">No files yet — search Modrinth or drop custom files above.</p>';
    return;
  }
  const matched = DRAFT_FILES_SEARCH_STATE.matchedPaths;
  const indexed = files
    .map((f, idx) => ({ f, idx }))
    .filter(({ f }) => !matched || matched.has(f.path.toLowerCase()));
  if (metaEl) {
    metaEl.textContent = DRAFT_FILES_SEARCH_STATE.q ? `${indexed.length} / ${files.length} match(es)` : '';
  }
  if (!indexed.length) {
    document.getElementById('bFilesTable').innerHTML = '<p class="muted">No files match your search query.</p>';
    return;
  }
  document.getElementById('bFilesTable').innerHTML = `
    <div style="max-height:420px;overflow-y:auto">
      <table>
        <thead><tr><th>Path</th><th>Source</th><th>Side</th><th>Size</th><th>SHA-256</th><th></th></tr></thead>
        <tbody>
          ${(() => {
            const diffMap = getCurrentFileDiffStatusMap();
            return indexed.map(({ f, idx }) => {
              const st = diffMap.get(f.path.toLowerCase());
              const badge = st ? ` <span class="pill ${st.cls}"${st.title ? ` title="${esc(st.title)}"` : ''}>${st.label}</span>` : '';
              return `
            <tr>
              <td><code>${esc(f.path)}</code>${badge}${f.title ? ` <span class="muted">(${esc(f.title)})</span>` : ''}</td>
              <td class="nowrap"><span class="pill ${f.source === 'modrinth' ? 'pq' : 'accent'}">${esc(f.source === 'modrinth' ? 'Modrinth CDN' : 'Local Blob')}</span></td>
              <td class="nowrap">${f.environment ? `<span class="pill">${esc(f.environment)}</span>` : '<span class="muted">—</span>'}</td>
              <td class="nowrap muted">${fmtBytes(f.size)}</td>
              <td class="nowrap"><button type="button" class="key-chip" title="${esc(f.sha256)} (click to copy)" data-copy="${esc(f.sha256)}" data-copy-label="Copied SHA-256">${esc(f.sha256.slice(0,12))}…</button></td>
              <td><button class="btn sm danger" data-action="remove-draft-file" data-idx="${idx}">Remove</button></td>
            </tr>`;
            }).join('');
          })()}
        </tbody>
      </table>
    </div>
  `;
}

function onDraftFilesSearchInput() {
  const inp = document.getElementById('draftFilesSearchInput');
  const q = (inp ? inp.value : '').trim();
  const clr = document.getElementById('draftFilesSearchClear');
  if (clr) clr.style.display = q ? 'inline-flex' : 'none';
  DRAFT_FILES_SEARCH_STATE.q = q;
  clearTimeout(DRAFT_FILES_SEARCH_STATE.timer);
  if (!q) {
    DRAFT_FILES_SEARCH_STATE.matchedPaths = null;
    renderDraftFilesTable();
    return;
  }
  DRAFT_FILES_SEARCH_STATE.timer = setTimeout(async () => {
    const matched = await queryDraftFilesFts(q);
    if (DRAFT_FILES_SEARCH_STATE.q !== q) return;
    DRAFT_FILES_SEARCH_STATE.matchedPaths = matched;
    renderDraftFilesTable();
  }, 150);
}

function clearDraftFilesSearch() {
  const inp = document.getElementById('draftFilesSearchInput');
  if (inp) inp.value = '';
  onDraftFilesSearchInput();
}

function renderDraft() {
  if (!DRAFT) return;
  document.getElementById('bName').value = DRAFT.name || '';
  populateMcSelect(DRAFT.minecraft || '1.21.1');
  const parsedLoader = parseLoaderField(DRAFT.loader);
  document.getElementById('bLoaderKind').value = parsedLoader.kind;
  refreshLoaderVersions(parsedLoader.kind, DRAFT.minecraft || document.getElementById('bMc').value, parsedLoader.version);
  document.getElementById('bDesc').value = DRAFT.description || '';
  document.getElementById('bClean').value = (DRAFT.clean || []).join(', ');
  document.getElementById('bExpDays').value = DRAFT.expires_days != null ? DRAFT.expires_days : '';

  renderDraftDiff();
  renderDraftFilesTable();
  renderDraftVariants();
}

function removeDraftFile(idx) {
  DRAFT.files.splice(idx, 1);
  renderDraft();
}

function getVariantSearchState(vn) {
  let st = VARIANT_SEARCH_STATE.get(vn);
  if (!st) {
    st = { q: '', excludedOnly: false, clientOnly: false, matchedPaths: null, timer: null };
    VARIANT_SEARCH_STATE.set(vn, st);
  }
  return st;
}

function renderVariantChips(vn) {
  const box = document.getElementById('vchips-' + vn);
  const meta = document.getElementById('vmeta-' + vn);
  if (!box || !DRAFT || !DRAFT.variants || !DRAFT.variants[vn]) return;
  const v = DRAFT.variants[vn];
  const baseFiles = DRAFT.files || [];
  const exSet = new Set((v.exclude || []).map(x => x.toLowerCase()));
  const st = getVariantSearchState(vn);

  if (!baseFiles.length) {
    box.innerHTML = '<span class="muted">Add base files first</span>';
    if (meta) meta.textContent = '';
    return;
  }

  const filtered = baseFiles.filter(f => {
    const pl = f.path.toLowerCase();
    if (st.matchedPaths && !st.matchedPaths.has(pl)) return false;
    if (st.excludedOnly && !exSet.has(pl)) return false;
    if (st.clientOnly && String(f.environment || '').toLowerCase() !== 'client') return false;
    return true;
  });

  if (meta) {
    const exCount = baseFiles.filter(f => exSet.has(f.path.toLowerCase())).length;
    meta.textContent = (st.q || st.excludedOnly || st.clientOnly)
      ? `Showing ${filtered.length} of ${baseFiles.length} (${exCount} excluded)`
      : `${baseFiles.length} files (${exCount} excluded)`;
  }

  if (!filtered.length) {
    box.innerHTML = '<span class="muted">No files match the current search/filter.</span>';
    return;
  }

  box.innerHTML = filtered.map(f => {
    const isEx = exSet.has(f.path.toLowerCase());
    return `<button type="button" class="mod-toggle ${isEx ? 'excluded' : ''}" data-action="toggle-variant-exclude" data-variant="${esc(vn)}" data-path="${esc(f.path)}">${esc(f.path)}</button>`;
  }).join('');
}

function onVariantSearchInput(vn, value) {
  const st = getVariantSearchState(vn);
  const q = value.trim();
  st.q = q;
  const clr = document.getElementById('vclear-' + vn);
  if (clr) clr.style.display = q ? 'inline-flex' : 'none';
  clearTimeout(st.timer);
  if (!q) {
    st.matchedPaths = null;
    renderVariantChips(vn);
    return;
  }
  st.timer = setTimeout(async () => {
    const matched = await queryDraftFilesFts(q);
    if (st.q !== q) return;
    st.matchedPaths = matched;
    renderVariantChips(vn);
  }, 150);
}

function clearVariantSearch(vn) {
  const inp = document.getElementById('vsearch-' + vn);
  if (inp) inp.value = '';
  onVariantSearchInput(vn, '');
}

function toggleVariantFilter(vn, which, btn) {
  const st = getVariantSearchState(vn);
  if (which === 'excluded') st.excludedOnly = !st.excludedOnly;
  else if (which === 'client') st.clientOnly = !st.clientOnly;
  if (btn) btn.classList.toggle('active', which === 'excluded' ? st.excludedOnly : st.clientOnly);
  renderVariantChips(vn);
}

function renderDraftVariants() {
  const vars = DRAFT.variants || {};
  const vnames = Object.keys(vars);
  const baseFiles = DRAFT.files || [];
  document.getElementById('bVariantsBox').innerHTML = vnames.map(vn => {
    const v = vars[vn];
    const st = getVariantSearchState(vn);
    const otherVars = vnames.filter(o => o !== vn);
    return `
      <div class="card" style="background:var(--surface-2);margin-bottom:0.8rem">
        <div class="card-head">
          <div class="row-inline">
            <b>${esc(vn)}</b>
            <label class="muted">extends:
              <select data-change="set-variant-extends" data-variant="${esc(vn)}" style="margin-left:0.3rem">
                <option value="">(none)</option>
                ${otherVars.map(o => `<option value="${esc(o)}" ${v.extends === o ? 'selected' : ''}>${esc(o)}</option>`).join('')}
              </select>
            </label>
          </div>
          ${vnames.length > 1 ? `<button class="btn sm danger" data-action="remove-draft-variant" data-variant="${esc(vn)}">Remove Variant</button>` : ''}
        </div>
        <div class="row-inline" style="margin-bottom:0.45rem">
          <input id="vsearch-${esc(vn)}" type="text" value="${esc(st.q)}" data-variant-search="${esc(vn)}" placeholder="Search files to exclude (FTS5): mod name, path, client, modrinth…" style="flex:1;min-width:220px">
          <button id="vclear-${esc(vn)}" type="button" class="btn sm" style="display:${st.q ? 'inline-flex' : 'none'}" data-action="clear-variant-search" data-variant="${esc(vn)}">Clear</button>
          <button type="button" class="btn sm filter-pill ${st.excludedOnly ? 'active' : ''}" data-action="toggle-variant-filter" data-variant="${esc(vn)}" data-filter="excluded">Excluded only</button>
          <button type="button" class="btn sm filter-pill ${st.clientOnly ? 'active' : ''}" data-action="toggle-variant-filter" data-variant="${esc(vn)}" data-filter="client">Client-only</button>
          <span id="vmeta-${esc(vn)}" class="muted"></span>
        </div>
        <div class="muted" style="font-size:0.8rem">Click a file below to toggle exclusion from <b>${esc(vn)}</b>:</div>
        <div id="vchips-${esc(vn)}" class="chip-wrap variant-chips"></div>
        <div class="row-inline" style="margin-top:0.5rem">
          <input id="glob-${esc(vn)}" type="text" placeholder="Add exclude glob (e.g. shaderpacks/**)" style="width:270px">
          <button class="btn sm" data-action="add-variant-glob" data-variant="${esc(vn)}">+ Exclude Glob</button>
          <span class="muted">${(v.exclude || []).filter(g => !baseFiles.some(f => f.path.toLowerCase() === g.toLowerCase())).map(g =>
            `<span class="pill warn" style="cursor:pointer" title="Click to remove glob" data-action="remove-variant-glob" data-variant="${esc(vn)}" data-glob="${esc(g)}">${esc(g)} &times;</span>`
          ).join(' ')}</span>
        </div>
        <div style="margin-top:0.75rem;padding-top:0.65rem;border-top:1px solid var(--border)">
          <div class="row-inline">
            <span class="muted"><b>Variant Overlays:</b></span>
            <input id="ovpath-${esc(vn)}" type="text" placeholder="overlay path (e.g. config/sodium-options.json)" style="width:270px">
            <input id="ovfile-${esc(vn)}" type="file" style="display:none" data-change="upload-variant-overlay" data-variant="${esc(vn)}">
            <button class="btn sm" data-action="trigger-click" data-target="ovfile-${esc(vn)}">Upload Overlay File</button>
          </div>
          <div id="ovprog-${esc(vn)}" style="margin-top:0.5rem"></div>
          ${(v.overlays || []).length ? `<div class="chip-wrap" style="margin-top:0.45rem">${v.overlays.map((ov, oi) =>
            `<span class="pill accent">${esc(ov.path)} (${fmtBytes(ov.size)}) <button type="button" style="background:none;border:none;color:#fda4af;margin-left:4px;cursor:pointer;padding:0" data-action="remove-variant-overlay" data-variant="${esc(vn)}" data-idx="${oi}">&times;</button></span>`
          ).join('')}</div>` : ''}
        </div>
      </div>
    `;
  }).join('');
  for (const vn of vnames) renderVariantChips(vn);
}

function addDraftVariant() {
  const inp = document.getElementById('newVarName');
  const vn = inp.value.trim().toLowerCase();
  if (!/^[a-z0-9][a-z0-9_-]*$/.test(vn)) {
    toast('Variant name must match ^[a-z0-9][a-z0-9_-]*$', 'err');
    return;
  }
  if (DRAFT.variants[vn]) { toast('Variant already exists', 'err'); return; }
  DRAFT.variants[vn] = { extends: null, exclude: [], overlays: [], clean: null };
  inp.value = '';
  renderDraftVariants();
  renderDraftDiff();
}

function removeDraftVariant(vn) {
  delete DRAFT.variants[vn];
  renderDraftVariants();
  renderDraftDiff();
}

function setVariantExtends(vn, val) {
  DRAFT.variants[vn].extends = val || null;
  renderDraftDiff();
}

function toggleVariantExclude(vn, path) {
  const ex = DRAFT.variants[vn].exclude || (DRAFT.variants[vn].exclude = []);
  const i = ex.findIndex(x => x.toLowerCase() === path.toLowerCase());
  if (i >= 0) ex.splice(i, 1);
  else ex.push(path);
  renderVariantChips(vn);
  renderDraftDiff();
}

function addVariantGlob(vn) {
  const inp = document.getElementById('glob-' + vn);
  const g = inp.value.trim();
  if (!g) return;
  const ex = DRAFT.variants[vn].exclude || (DRAFT.variants[vn].exclude = []);
  if (!ex.includes(g)) ex.push(g);
  inp.value = '';
  renderDraftVariants();
  renderDraftDiff();
}

function removeVariantGlob(vn, g) {
  DRAFT.variants[vn].exclude = (DRAFT.variants[vn].exclude || []).filter(x => x !== g);
  renderDraftVariants();
  renderDraftDiff();
}

function removeVariantOverlay(vn, idx) {
  DRAFT.variants[vn].overlays.splice(idx, 1);
  renderDraftVariants();
  renderDraftDiff();
}

async function uploadVariantOverlay(vn, input) {
  const file = input.files && input.files[0];
  if (!file) return;
  let relPath = document.getElementById('ovpath-' + vn).value.trim();
  if (!relPath) {
    relPath = file.name.toLowerCase().endsWith('.jar') ? ('mods/' + file.name) : ('config/' + file.name);
  }
  const progBox = document.getElementById('ovprog-' + vn);
  const progId = 'ovp-' + vn;
  renderSimpleProgressUi(
    progBox,
    progId,
    `Uploading overlay ${relPath} (${fmtBytes(file.size)})…`,
    'Connecting…',
    0,
    false
  );
  try {
    const df = await uploadWithProgress('/api/admin/drafts/upload?path=' + encodeURIComponent(relPath), file, {
      contentType: 'application/octet-stream',
      onUploadProgress: ({ loaded, total, pct, speedBytesPerSec }) => {
        updateSimpleProgressUi(
          progId,
          `Uploading overlay ${relPath}…`,
          pct,
          `${fmtBytes(loaded)} / ${fmtBytes(total)} · ${fmtBytes(speedBytesPerSec)}/s`,
          false
        );
      },
      onProcessing: () => {
        updateSimpleProgressUi(
          progId,
          `Hashing & staging ${relPath}…`,
          100,
          'Upload complete — verifying on server…',
          true
        );
      },
    });
    const ovs = DRAFT.variants[vn].overlays || (DRAFT.variants[vn].overlays = []);
    const i = ovs.findIndex(x => x.path.toLowerCase() === df.path.toLowerCase());
    if (i >= 0) ovs[i] = df; else ovs.push(df);
    input.value = '';
    document.getElementById('ovpath-' + vn).value = '';
    renderDraftVariants();
    renderDraftDiff();
    toast(`Uploaded overlay ${df.path} for ${vn}`, 'ok');
  } catch (err) {
    if (progBox) progBox.innerHTML = `<div class="alert err" style="margin:0">Overlay upload failed: ${esc(err.message)}</div>`;
    toast('Overlay upload failed: ' + err.message, 'err');
  }
}

// Custom base pack file uploader (multi-file drag & drop)
const cdz = document.getElementById('customDrop');
const cfi = document.getElementById('customFileInput');
cdz.addEventListener('click', () => cfi.click());
cdz.addEventListener('dragover', e => { e.preventDefault(); cdz.classList.add('drag'); });
cdz.addEventListener('dragleave', () => cdz.classList.remove('drag'));
cdz.addEventListener('drop', e => {
  e.preventDefault(); cdz.classList.remove('drag');
  if (e.dataTransfer.files.length) uploadCustomFiles(e.dataTransfer.files);
});
cfi.addEventListener('change', () => {
  if (cfi.files.length) uploadCustomFiles(cfi.files);
  cfi.value = '';
});

async function uploadCustomFiles(fileList) {
  if (!DRAFT) DRAFT = emptyDraft();
  const files = Array.from(fileList || []);
  if (!files.length) return;
  const prefixRaw = document.getElementById('uploadPrefix').value.trim().replace(/^\/+|\/+$/g, '');
  const statusEl = document.getElementById('customUploadStatus');
  const totalBytes = files.reduce((acc, f) => acc + (f.size || 0), 0);
  let completedBytes = 0;
  let added = 0;
  const failed = [];

  renderSimpleProgressUi(
    statusEl,
    'customUpProg',
    `Uploading ${files.length} file(s) (${fmtBytes(totalBytes)})…`,
    'Starting upload…',
    0,
    false
  );

  for (let fi = 0; fi < files.length; fi++) {
    const file = files[fi];
    let relPath;
    if (prefixRaw) {
      relPath = (prefixRaw.includes('.') && files.length === 1) ? prefixRaw : (prefixRaw + '/' + file.name);
    } else {
      relPath = file.name.toLowerCase().endsWith('.jar') ? ('mods/' + file.name) : ('config/' + file.name);
    }
    const baseBytes = completedBytes;
    const label = files.length > 1
      ? `Uploading (${fi + 1}/${files.length}) ${relPath}…`
      : `Uploading ${relPath}…`;
    updateSimpleProgressUi(
      'customUpProg',
      label,
      totalBytes > 0 ? (baseBytes / totalBytes) * 100 : (fi / files.length) * 100,
      `${fmtBytes(baseBytes)} / ${fmtBytes(totalBytes)}`,
      false
    );
    try {
      const df = await uploadWithProgress('/api/admin/drafts/upload?path=' + encodeURIComponent(relPath), file, {
        contentType: 'application/octet-stream',
        onUploadProgress: ({ loaded, total, speedBytesPerSec }) => {
          const overallLoaded = baseBytes + loaded;
          const pct = totalBytes > 0
            ? (overallLoaded / totalBytes) * 100
            : ((fi + (total > 0 ? loaded / total : 0)) / files.length) * 100;
          updateSimpleProgressUi(
            'customUpProg',
            label,
            pct,
            `${fmtBytes(overallLoaded)} / ${fmtBytes(totalBytes)} · ${fmtBytes(speedBytesPerSec)}/s`,
            false
          );
        },
        onProcessing: () => {
          updateSimpleProgressUi(
            'customUpProg',
            `Inspecting & hashing ${relPath}…`,
            totalBytes > 0 ? ((baseBytes + (file.size || 0)) / totalBytes) * 100 : ((fi + 1) / files.length) * 100,
            'Upload complete — staging blob and reading mod metadata…',
            true
          );
        },
      });
      const i = DRAFT.files.findIndex(x => x.path.toLowerCase() === df.path.toLowerCase());
      if (i >= 0) DRAFT.files[i] = df; else DRAFT.files.push(df);
      added++;
    } catch (err) {
      failed.push(`${relPath}: ${err.message}`);
      toast(`Upload failed (${relPath}): ${err.message}`, 'err');
    }
    completedBytes += (file.size || 0);
  }

  if (failed.length) {
    statusEl.innerHTML = `<div class="alert err" style="margin:0"><b>${failed.length} upload(s) failed:</b> ${esc(failed.join('; '))}</div>`;
  } else {
    statusEl.innerHTML = '';
  }
  if (added) {
    renderDraft();
    toast(`Uploaded ${added} custom file(s) to blob store`, 'ok');
  }
}

// Modrinth search & rich project detail / version picker modal
let MR_MODAL_STATE = null;

function sanitizeHtmlToFragment(dirtyHtml) {
  const ALLOWED_TAGS = new Set([
    'H1','H2','H3','H4','H5','H6','P','DIV','SPAN','BR','HR','CENTER',
    'STRONG','B','EM','I','U','S','DEL','CODE','PRE','BLOCKQUOTE',
    'UL','OL','LI','A','IMG','TABLE','THEAD','TBODY','TR','TH','TD',
    'DETAILS','SUMMARY','SUB','SUP','KBD'
  ]);
  const DROP_SUBTREE = new Set(['SCRIPT','STYLE','IFRAME','OBJECT','EMBED','SVG','MATH','FORM','INPUT','TEXTAREA','SELECT','BUTTON','NOSCRIPT']);
  const doc = new DOMParser().parseFromString(dirtyHtml, 'text/html');
  function cleanNode(node) {
    if (node.nodeType === Node.TEXT_NODE) {
      return document.createTextNode(node.textContent);
    }
    if (node.nodeType !== Node.ELEMENT_NODE) return null;
    const tag = node.tagName.toUpperCase();
    if (DROP_SUBTREE.has(tag)) return null;
    if (!ALLOWED_TAGS.has(tag)) {
      const frag = document.createDocumentFragment();
      for (const ch of Array.from(node.childNodes)) {
        const cleaned = cleanNode(ch);
        if (cleaned) frag.appendChild(cleaned);
      }
      return frag;
    }
    const el = document.createElement(tag === 'CENTER' ? 'div' : tag.toLowerCase());
    if (tag === 'CENTER') el.style.textAlign = 'center';
    if (tag === 'A') {
      const href = safeUrl(node.getAttribute('href'), true);
      if (href) {
        el.setAttribute('href', href);
        el.setAttribute('target', '_blank');
        el.setAttribute('rel', 'noopener noreferrer');
      }
    } else if (tag === 'IMG') {
      const rawSrc = node.getAttribute('src');
      const cdnSrc = safeModrinthCdnUrl(rawSrc);
      if (cdnSrc) {
        el.setAttribute('src', cdnSrc);
        el.setAttribute('loading', 'lazy');
        if (node.hasAttribute('alt')) el.setAttribute('alt', node.getAttribute('alt'));
        if (node.hasAttribute('title')) el.setAttribute('title', node.getAttribute('title'));
        const w = node.getAttribute('width');
        if (w && /^\d+(px|%)?$/.test(w.trim())) el.setAttribute('width', w.trim());
        const h = node.getAttribute('height');
        if (h && /^\d+(px|%)?$/.test(h.trim())) el.setAttribute('height', h.trim());
      } else {
        // Do not auto-load third-party HTTPS images in /admin (prevents IP beacons & LAN probing)
        const extSrc = safeUrl(rawSrc, false);
        if (!extSrc) return null;
        let host = 'external';
        try { host = new URL(extSrc).hostname || host; } catch {}
        const alt = (node.getAttribute('alt') || '').trim();
        const link = document.createElement('a');
        link.setAttribute('href', extSrc);
        link.setAttribute('target', '_blank');
        link.setAttribute('rel', 'noopener noreferrer');
        link.textContent = alt ? `[External image: ${alt} (${host})]` : `[External image: ${host}]`;
        return link;
      }
    }
    const align = (node.getAttribute('align') || '').toLowerCase();
    if (['left', 'center', 'right'].includes(align)) el.style.textAlign = align;
    if ((tag === 'TD' || tag === 'TH')) {
      for (const attr of ['colspan', 'rowspan']) {
        const v = node.getAttribute(attr);
        if (v && /^\d+$/.test(v)) el.setAttribute(attr, v);
      }
    }
    if (tag === 'DETAILS' && node.hasAttribute('open')) el.setAttribute('open', '');
    for (const ch of Array.from(node.childNodes)) {
      const cleaned = cleanNode(ch);
      if (cleaned) el.appendChild(cleaned);
    }
    return el;
  }
  const frag = document.createDocumentFragment();
  for (const ch of Array.from(doc.body.childNodes)) {
    const cleaned = cleanNode(ch);
    if (cleaned) frag.appendChild(cleaned);
  }
  return frag;
}

function renderSafeMarkdown(src) {
  if (!src || !String(src).trim()) return document.createDocumentFragment();
  const codeBlocks = [];
  let text = String(src).replace(/\r\n/g, '\n');

  // Protect fenced code blocks first
  text = text.replace(/```[^\n]*\n([\s\S]*?)```/g, (_, code) => {
    const idx = codeBlocks.length;
    codeBlocks.push(`<pre><code>${esc(code.replace(/\n$/, ''))}</code></pre>`);
    return `\n\n@@CODEBLOCK_${idx}@@\n\n`;
  });

  // Protect inline code spans
  const inlineCodes = [];
  const protectInlineCode = (s) => s.replace(/`([^`\n]+)`/g, (_, c) => {
    const idx = inlineCodes.length;
    inlineCodes.push(`<code>${esc(c)}</code>`);
    return `@@INLINECODE_${idx}@@`;
  });

  // Inline Markdown formatter (preserves existing HTML tags for DOM sanitizer)
  const formatInline = (s) => {
    let x = protectInlineCode(s);
    // Linked image: [![alt](img)](href)
    x = x.replace(/\[!\[([^\]]*)\]\((https?:\/\/[^\s)]+)\)\]\((https?:\/\/[^\s)]+)\)/g,
      (_, alt, img, href) => `<a href="${esc(href)}"><img src="${esc(img)}" alt="${esc(alt)}"></a>`);
    // Image: ![alt](url)
    x = x.replace(/!\[([^\]]*)\]\((https?:\/\/[^\s)]+)\)/g,
      (_, alt, img) => `<img src="${esc(img)}" alt="${esc(alt)}">`);
    // Link: [text](url)
    x = x.replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g,
      (_, label, href) => `<a href="${esc(href)}">${label}</a>`);
    // Bold, italic, strikethrough (avoid mangling URLs/HTML attributes by matching outside tags)
    x = x.split(/(<[^>]+>)/g).map(part => {
      if (part.startsWith('<')) return part;
      let p = part;
      p = p.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
      p = p.replace(/~~([^~]+)~~/g, '<del>$1</del>');
      p = p.replace(/(^|[\s(])\*([^*\n]+)\*(?=[\s).,!?:;]|$)/g, '$1<em>$2</em>');
      return p;
    }).join('');
    x = x.replace(/@@INLINECODE_(\d+)@@/g, (_, i) => inlineCodes[parseInt(i, 10)] || '');
    return x;
  };

  const lines = text.split('\n');
  let html = '';
  let listTag = null;
  let inBq = false;
  let tableBuf = [];

  const flushList = () => { if (listTag) { html += `</${listTag}>`; listTag = null; } };
  const flushBq = () => { if (inBq) { html += '</blockquote>'; inBq = false; } };
  const flushTable = () => {
    if (!tableBuf.length) return;
    const rows = tableBuf.map(r => r.replace(/^\||\|$/g, '').split('|').map(c => c.trim()));
    if (rows.length >= 2 && rows[1].every(c => /^:?-{2,}:?$/.test(c))) {
      html += '<table><thead><tr>' + rows[0].map(c => `<th>${formatInline(c)}</th>`).join('') + '</tr></thead><tbody>';
      for (const r of rows.slice(2)) {
        html += '<tr>' + r.map(c => `<td>${formatInline(c)}</td>`).join('') + '</tr>';
      }
      html += '</tbody></table>';
    } else {
      html += tableBuf.map(r => `<p>${formatInline(r)}</p>`).join('');
    }
    tableBuf = [];
  };

  const BLOCK_HTML_RE = /^<\/?(p|div|center|details|summary|table|thead|tbody|tr|th|td|ul|ol|li|h[1-6]|blockquote|hr|br|pre|img|a)\b/i;

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (/^\|.*\|$/.test(line)) {
      flushList(); flushBq();
      tableBuf.push(line);
      continue;
    }
    flushTable();

    if (!line) {
      flushList(); flushBq();
      continue;
    }
    if (/^@@CODEBLOCK_(\d+)@@$/.test(line)) {
      flushList(); flushBq();
      html += line;
      continue;
    }
    if (/^([-*_])\1{2,}$/.test(line)) {
      flushList(); flushBq();
      html += '<hr>';
      continue;
    }
    const hm = line.match(/^(#{1,6})\s+(.*)$/);
    if (hm) {
      flushList(); flushBq();
      const lvl = hm[1].length;
      html += `<h${lvl}>${formatInline(hm[2])}</h${lvl}>`;
      continue;
    }
    const bqm = line.match(/^>\s?(.*)$/);
    if (bqm) {
      flushList();
      if (!inBq) { html += '<blockquote>'; inBq = true; }
      html += `<p>${formatInline(bqm[1])}</p>`;
      continue;
    }
    flushBq();

    const ulm = line.match(/^[-*+]\s+(.*)$/);
    if (ulm) {
      if (listTag !== 'ul') { flushList(); html += '<ul>'; listTag = 'ul'; }
      html += `<li>${formatInline(ulm[1])}</li>`;
      continue;
    }
    const olm = line.match(/^\d+\.\s+(.*)$/);
    if (olm) {
      if (listTag !== 'ol') { flushList(); html += '<ol>'; listTag = 'ol'; }
      html += `<li>${formatInline(olm[1])}</li>`;
      continue;
    }
    flushList();

    if (BLOCK_HTML_RE.test(line)) {
      html += formatInline(rawLine) + '\n';
    } else {
      html += `<p>${formatInline(line)}</p>`;
    }
  }
  flushTable(); flushList(); flushBq();
  html = html.replace(/@@CODEBLOCK_(\d+)@@/g, (_, i) => codeBlocks[parseInt(i, 10)] || '');
  return sanitizeHtmlToFragment(html);
}

function mountSafeMarkdown(el, src) {
  el.textContent = '';
  if (!src || !String(src).trim()) {
    const sp = document.createElement('span');
    sp.className = 'muted';
    sp.textContent = 'No description provided.';
    el.appendChild(sp);
    return;
  }
  const frag = renderSafeMarkdown(src);
  if (!frag.childNodes.length) {
    const sp = document.createElement('span');
    sp.className = 'muted';
    sp.textContent = 'No description provided.';
    el.appendChild(sp);
    return;
  }
  el.appendChild(frag);
}

async function searchModrinth() {
  syncDraftFromInputs();
  const q = document.getElementById('mrQuery').value.trim();
  const box = document.getElementById('mrResults');
  box.innerHTML = '<div class="muted">Searching Modrinth…</div>';
  try {
    const params = new URLSearchParams({ q, limit: '15' });
    if (DRAFT.minecraft) params.set('minecraft', DRAFT.minecraft);
    if (DRAFT.loader) params.set('loader', DRAFT.loader);
    const data = await api('/api/admin/modrinth/search?' + params.toString());
    const hits = data.hits || [];
    if (!hits.length) {
      box.innerHTML = '<div class="muted">No matching mods found for this Minecraft version &amp; loader.</div>';
      return;
    }
    box.innerHTML = hits.map(h => `
      <div class="mr-item" data-action="open-modrinth-modal" data-project-id="${esc(h.project_id)}" data-title="${esc(h.title || '')}" data-author="${esc(h.author || '')}">
        <img class="mr-icon" src="${esc(safeModrinthCdnUrl(h.icon_url) || '')}" alt="">
        <div class="mr-meta">
          <div class="mr-title">
            <span>${esc(h.title)}</span>
            <span class="pill">client: ${esc(h.client_side || '?')}</span>
            <span class="pill">server: ${esc(h.server_side || '?')}</span>
          </div>
          <div class="mr-desc">${esc(h.description || '')}</div>
          <div class="row-inline">
            <span class="muted">by ${esc(h.author || '?')} · ${esc(Number(h.downloads || 0).toLocaleString())} downloads</span>
            <span style="margin-left:auto;color:var(--accent);font-size:0.8rem;font-weight:600">Details &amp; Versions &rarr;</span>
          </div>
        </div>
      </div>
    `).join('');
  } catch (err) {
    box.innerHTML = `<div class="alert err">${esc(err.message)}</div>`;
  }
}

async function openModrinthModal(projectId, fallbackTitle, author) {
  syncDraftFromInputs();
  const modal = document.getElementById('mrModal');
  const titleEl = document.getElementById('mrModalTitle');
  const bodyEl = document.getElementById('mrModalBody');
  titleEl.textContent = fallbackTitle || projectId;
  bodyEl.innerHTML = '<div class="alert info">Loading Modrinth project details &amp; compatible versions…</div>';
  modal.classList.add('open');

  try {
    const params = new URLSearchParams();
    if (DRAFT.minecraft) params.set('minecraft', DRAFT.minecraft);
    if (DRAFT.loader) params.set('loader', DRAFT.loader);
    const [proj, versions] = await Promise.all([
      api(`/api/admin/modrinth/project/${encodeURIComponent(projectId)}`),
      api(`/api/admin/modrinth/project/${encodeURIComponent(projectId)}/versions?` + params.toString()),
    ]);

    MR_MODAL_STATE = { proj, versions: versions || [], author };
    titleEl.textContent = proj.title || fallbackTitle || projectId;

    const links = [];
    if (proj.slug) links.push(`<a class="btn sm" href="https://modrinth.com/mod/${esc(encodeURIComponent(proj.slug))}" target="_blank" rel="noopener noreferrer">Modrinth &#8599;</a>`);
    if (safeUrl(proj.source_url)) links.push(`<a class="btn sm" href="${esc(safeUrl(proj.source_url))}" target="_blank" rel="noopener noreferrer">Source &#8599;</a>`);
    if (safeUrl(proj.issues_url)) links.push(`<a class="btn sm" href="${esc(safeUrl(proj.issues_url))}" target="_blank" rel="noopener noreferrer">Issues &#8599;</a>`);
    if (safeUrl(proj.wiki_url)) links.push(`<a class="btn sm" href="${esc(safeUrl(proj.wiki_url))}" target="_blank" rel="noopener noreferrer">Wiki &#8599;</a>`);

    const cats = (proj.categories || []).map(c => `<span class="pill">${esc(c)}</span>`).join(' ');
    const lic = proj.license && (proj.license.name || proj.license.id);

    const versionSection = (versions && versions.length) ? `
      <div class="card" style="background:var(--surface-2);margin:0.85rem 0">
        <div class="card-head" style="margin-bottom:0.5rem">
          <b>Select Version</b>
          <span class="muted">${versions.length} compatible build(s) for MC ${esc(DRAFT.minecraft || 'any')}${DRAFT.loader ? ' · ' + esc(DRAFT.loader.split(' ')[0]) : ''}</span>
        </div>
        <div class="row-inline">
          <select id="mrModalVerSel" style="flex:1;min-width:220px" data-change="mr-version-preview">
            ${versions.slice(0, 40).map((v, idx) => {
              const pf = (v.files || []).find(f => f.primary) || (v.files || [])[0];
              const sz = pf && pf.size ? ' · ' + fmtBytes(pf.size) : '';
              return `<option value="${idx}">${esc(v.version_number)} [${esc(v.version_type)}]${sz}</option>`;
            }).join('')}
          </select>
          <button id="mrModalAddBtn" class="btn success" data-action="add-modrinth-from-modal">+ Add to Pack</button>
        </div>
        <div id="mrModalVerMeta" class="muted" style="margin-top:0.5rem;font-size:0.82rem"></div>
        <div id="mrModalDepsBox" style="margin-top:0.55rem"></div>
        <div id="mrModalChangelog" class="mr-changelog" style="display:none"></div>
      </div>
    ` : `<div class="alert err">No compatible versions found for Minecraft <b>${esc(DRAFT.minecraft || '?')}</b> / <b>${esc(DRAFT.loader || 'any')}</b>.</div>`;

    bodyEl.innerHTML = `
      <div class="mr-modal-head">
        <img class="mr-icon" src="${esc(safeModrinthCdnUrl(proj.icon_url) || '')}" alt="">
        <div style="flex:1;min-width:0">
          <div class="muted" style="margin-bottom:0.35rem">${esc(proj.description || '')}</div>
          <div class="chip-wrap">
            <span class="pill accent">client: ${esc(proj.client_side || '?')}</span>
            <span class="pill accent">server: ${esc(proj.server_side || '?')}</span>
            <span class="pill">${esc(Number(proj.downloads || 0).toLocaleString())} downloads</span>
            <span class="pill">${esc(Number(proj.followers || 0).toLocaleString())} followers</span>
            ${lic ? `<span class="pill">License: ${esc(lic)}</span>` : ''}
            ${author ? `<span class="pill">by ${esc(author)}</span>` : ''}
          </div>
          ${cats ? `<div class="chip-wrap">${cats}</div>` : ''}
          ${links.length ? `<div class="row-inline" style="margin-top:0.5rem">${links.join('')}</div>` : ''}
        </div>
      </div>
      ${versionSection}
      <h3 style="margin:0.85rem 0 0.45rem;font-size:0.95rem">Description</h3>
      <div id="mrModalDescBody" class="mr-body"></div>
    `;
    mountSafeMarkdown(document.getElementById('mrModalDescBody'), proj.body);
    if (versions && versions.length) updateMrModalVersionPreview();
  } catch (err) {
    bodyEl.innerHTML = `<div class="alert err">Failed to load project: ${esc(err.message)}</div>`;
  }
}

let MR_DEPS_SEQ = 0;

function updateMrAddButtonLabel() {
  const btn = document.getElementById('mrModalAddBtn');
  if (!btn || btn.disabled) return;
  const checked = document.querySelectorAll('#mrModalDepsBox input[type="checkbox"]:checked').length;
  btn.textContent = checked > 0 ? `+ Add with ${checked} dep${checked > 1 ? 's' : ''}` : '+ Add to Pack';
}

async function updateMrModalVersionPreview() {
  if (!MR_MODAL_STATE) return;
  const sel = document.getElementById('mrModalVerSel');
  const v = MR_MODAL_STATE.versions[parseInt(sel.value, 10)];
  if (!v) return;
  const pf = (v.files || []).find(f => f.primary) || (v.files || [])[0];
  const pub = v.date_published ? fmtTime(v.date_published) : '';
  const reqDeps = (v.dependencies || []).filter(d => d.dependency_type === 'required');

  document.getElementById('mrModalVerMeta').innerHTML =
    `File: <code>${esc(pf ? pf.filename : '?')}</code>` +
    (pub ? ` · Published ${esc(pub)}` : '');

  const depsBox = document.getElementById('mrModalDepsBox');
  MR_MODAL_STATE.resolvedDeps = [];
  const cl = document.getElementById('mrModalChangelog');
  if (v.changelog && v.changelog.trim()) {
    cl.style.display = 'block';
    cl.textContent = v.changelog.trim().slice(0, 1200);
  } else {
    cl.style.display = 'none';
  }

  if (!reqDeps.length) {
    depsBox.innerHTML = '';
    updateMrAddButtonLabel();
    return;
  }

  const seq = ++MR_DEPS_SEQ;
  depsBox.innerHTML = `<div><span class="pill warn">${reqDeps.length} required dep(s)</span> <span class="muted">Checking pack for missing dependencies…</span></div>`;
  try {
    const res = await api('/api/admin/modrinth/deps', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        version_id: v.id,
        minecraft: DRAFT.minecraft || null,
        loader: DRAFT.loader || null,
        existing_project_ids: (DRAFT.files || []).map(f => f.modrinth_project_id).filter(Boolean),
        existing_paths: (DRAFT.files || []).map(f => f.path),
      }),
    });
    if (seq !== MR_DEPS_SEQ) return;
    const resolved = res.dependencies || [];
    MR_MODAL_STATE.resolvedDeps = resolved;
    const missing = resolved.filter(d => !d.already_present);
    const present = resolved.filter(d => d.already_present);

    if (!missing.length) {
      depsBox.innerHTML = `<div class="row-inline"><span class="pill pq">✓ All ${resolved.length} required dep(s) already in pack</span> <span class="muted">${present.map(d => esc(d.title)).join(', ')}</span></div>`;
    } else {
      depsBox.innerHTML = `
        <div style="margin-bottom:0.35rem"><span class="pill warn">${reqDeps.length} required dep(s)</span> <span class="muted">Select missing dependencies to add automatically:</span></div>
        <div style="display:flex;flex-direction:column;gap:0.3rem;padding:0.55rem 0.7rem;background:#0a0e16;border:1px solid var(--border);border-radius:8px">
          ${missing.map((d, di) => `
            <label style="display:flex;align-items:center;gap:0.5rem;font-size:0.84rem;cursor:${d.version_id ? 'pointer' : 'not-allowed'}">
              <input type="checkbox" data-dep-idx="${di}" ${d.version_id ? 'checked' : 'disabled'} data-change="mr-dep-toggle">
              <b>${esc(d.title)}</b>
              ${d.version_number ? `<span class="pill accent">${esc(d.version_number)}</span>` : '<span class="pill err">no compatible build found</span>'}
              ${d.client_side ? `<span class="muted" style="font-size:0.78rem">client:${esc(d.client_side)} server:${esc(d.server_side || '?')}</span>` : ''}
            </label>
          `).join('')}
          ${present.length ? `<div class="muted" style="font-size:0.78rem;margin-top:0.15rem">Already in pack: ${present.map(d => esc(d.title)).join(', ')}</div>` : ''}
        </div>
      `;
    }
    updateMrAddButtonLabel();
  } catch (err) {
    if (seq !== MR_DEPS_SEQ) return;
    depsBox.innerHTML = `<div><span class="pill warn">${reqDeps.length} required dep(s)</span> <span class="muted">(could not resolve details: ${esc(err.message)})</span></div>`;
    updateMrAddButtonLabel();
  }
}

async function addModrinthFromModal() {
  if (!MR_MODAL_STATE) return;
  const sel = document.getElementById('mrModalVerSel');
  const btn = document.getElementById('mrModalAddBtn');
  const v = MR_MODAL_STATE.versions[parseInt(sel.value, 10)];
  const proj = MR_MODAL_STATE.proj;
  if (!v) return;

  const missingDeps = (MR_MODAL_STATE.resolvedDeps || []).filter(d => !d.already_present);
  const chosenDeps = Array.from(document.querySelectorAll('#mrModalDepsBox input[type="checkbox"]:checked'))
    .map(cb => missingDeps[parseInt(cb.dataset.depIdx, 10)])
    .filter(d => d && d.version_id);

  btn.disabled = true;
  btn.textContent = chosenDeps.length
    ? `Resolving mod + ${chosenDeps.length} dep(s)…`
    : 'Verifying SHA-512 & hashing…';
  try {
    const items = [
      {
        version_id: v.id,
        title: proj.title || proj.slug,
        client_side: proj.client_side || null,
        server_side: proj.server_side || null,
      },
      ...chosenDeps.map(d => ({
        version_id: d.version_id,
        title: d.title,
        client_side: d.client_side || null,
        server_side: d.server_side || null,
      })),
    ];

    const addedNames = [];
    for (const item of items) {
      const df = await api('/api/admin/modrinth/resolve', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(item),
      });
      const i = DRAFT.files.findIndex(x => x.path.toLowerCase() === df.path.toLowerCase());
      if (i >= 0) DRAFT.files[i] = df; else DRAFT.files.push(df);
      addedNames.push(item.title || df.path);
    }

    renderDraft();
    btn.textContent = '✓ Added to Pack';
    const summary = addedNames.length > 1
      ? `Added ${addedNames[0]} + ${addedNames.length - 1} dep(s): ${addedNames.slice(1).join(', ')}`
      : `Added ${addedNames[0]} (${v.version_number})`;
    toast(summary, 'ok');
    setTimeout(() => document.getElementById('mrModal').classList.remove('open'), 450);
  } catch (err) {
    btn.disabled = false;
    updateMrAddButtonLabel();
    toast('Failed to add mod: ' + err.message, 'err');
  }
}

async function exportUnsigned() {
  const saved = await saveCurrentDraft(true);
  if (!saved) return;
  const box = document.getElementById('builderExportBox');
  box.innerHTML = '<div class="alert info">Validating draft &amp; generating unsigned proposal…</div>';
  try {
    const res = await api(`/api/admin/drafts/${encodeURIComponent(DRAFT.name)}/export-unsigned`, { method: 'POST' });
    const jsonText = JSON.stringify(res.proposal, null, 2) + '\n';
    const blob = new Blob([jsonText], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = res.filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 5000);

    const base = (ME && ME.public_base_url) || location.origin;
    const signCmd = `packsync-srv sign ${res.filename} --server ${base} --key ~/keys/op.key -o release.psbundle`;
    const signPushCmd = `packsync-srv sign ${res.filename} --server ${base} --key ~/keys/op.key --push --token-env PACKSYNC_PUSH_TOKEN`;
    box.innerHTML = `
      <div class="alert ok">
        <b>Downloaded <code>${esc(res.filename)}</code></b> (index rev ${res.proposal.index_payload.revision}).
        Review and sign locally on your machine with your private key:
        <pre>${esc(signCmd)}</pre>
        <div class="row-inline" style="margin-top:0.4rem">
          <button class="btn sm" data-copy="${esc(signCmd)}" data-copy-label="Copied sign command">Copy Sign Command</button>
          <button class="btn sm" data-copy="${esc(signPushCmd)}" data-copy-label="Copied sign+push command">Copy Sign+Push Command</button>
          <button class="btn sm primary" data-action="activate-tab" data-tab="publish">Go to Publish Release &rarr;</button>
        </div>
      </div>
      ${(res.warnings || []).length ? `<div class="alert err"><b>Warnings:</b><ul>${res.warnings.map(w => `<li>${esc(w)}</li>`).join('')}</ul></div>` : ''}
    `;
    toast(`Exported ${res.filename}`, 'ok');
  } catch (err) {
    box.innerHTML = `<div class="alert err"><b>Export failed:</b> ${esc(err.message)}</div>`;
  }
}


// =============================================================================
// Live Updates via Server-Sent Events (SSE)
// =============================================================================

let SSE_SOURCE = null;
let SSE_HIDE_TIMER = null;
let SSE_REFRESH_TIMERS = {};
let SSE_PROBE_IN_FLIGHT = false;

function setLiveIndicator(state, text) {
  const dot = document.getElementById('liveDot');
  const lbl = document.getElementById('liveText');
  if (dot) {
    dot.classList.remove('ok', 'warn');
    if (state === 'ok') dot.classList.add('ok');
    else if (state === 'warn') dot.classList.add('warn');
  }
  if (lbl) lbl.textContent = text;
}

function disconnectEvents() {
  clearTimeout(SSE_HIDE_TIMER);
  if (SSE_SOURCE) {
    try { SSE_SOURCE.close(); } catch {}
    SSE_SOURCE = null;
  }
}

function scheduleDebounced(key, fn, delayMs = 250) {
  clearTimeout(SSE_REFRESH_TIMERS[key]);
  SSE_REFRESH_TIMERS[key] = setTimeout(() => {
    delete SSE_REFRESH_TIMERS[key];
    fn();
  }, delayMs);
}

async function refreshDraftSelectorOnly() {
  try {
    const drafts = await api('/api/admin/drafts');
    const sel = document.getElementById('draftSelect');
    if (!sel) return;
    const cur = DRAFT ? DRAFT.name : sel.value;
    sel.innerHTML = '<option value="">— Select saved draft —</option>' +
      drafts.map(d => `<option value="${esc(d.name)}">${esc(d.name)} (${d.files} files · ${d.variants} var)</option>`).join('');
    if (cur && drafts.some(d => d.name === cur)) sel.value = cur;
  } catch {}
}

function handleLiveEvent(ev) {
  if (!ev || typeof ev !== 'object') return;
  const fromOther = Boolean(ev.actor && ME && ev.actor !== ME.user);
  if (fromOther && ev.summary) {
    toast(`${ev.actor}: ${ev.summary}`, 'ok');
  }

  switch (ev.kind) {
    case 'packs':
    case 'storage':
    case 'keys':
    case 'client':
    case 'resync':
      scheduleDebounced('status', () => refreshStatus().catch(() => {}));
      if (ACTIVE_TAB === 'storage') {
        scheduleDebounced('audit', () => loadAudit(true));
      }
      if (ACTIVE_TAB === 'builder') {
        scheduleDebounced('drafts', () => refreshDraftSelectorOnly());
      }
      if (ACTIVE_TAB === 'history') {
        scheduleDebounced('history', () => loadHistoryTab(true));
      }
      if (ev.kind === 'resync' && ACTIVE_TAB === 'tokens') {
        scheduleDebounced('tokens', () => loadTokens(true));
      }
      break;
    case 'history':
      if (ACTIVE_TAB === 'history') {
        scheduleDebounced('history', () => loadHistoryTab(true));
      }
      if (ACTIVE_TAB === 'storage') {
        scheduleDebounced('audit', () => loadAudit(true));
      }
      break;
    case 'audit':
      if (ACTIVE_TAB === 'storage') {
        scheduleDebounced('audit', () => loadAudit(true));
      }
      break;
    case 'tokens':
      if (ACTIVE_TAB === 'tokens') {
        scheduleDebounced('tokens', () => loadTokens(true));
      }
      if (ACTIVE_TAB === 'storage') {
        scheduleDebounced('audit', () => loadAudit(true));
      }
      break;
    case 'drafts':
      if (ACTIVE_TAB === 'builder') {
        scheduleDebounced('drafts', () => refreshDraftSelectorOnly());
        if (fromOther && DRAFT && ev.target && ev.target === DRAFT.name) {
          const box = document.getElementById('builderRemoteNotice');
          if (box) {
            const deleted = ev.action === 'draft-delete';
            box.innerHTML = `
              <div class="alert ${deleted ? 'err' : 'info'}" style="margin-top:0.75rem;margin-bottom:0">
                <b>${esc(ev.actor)}</b> ${deleted ? 'deleted' : 'updated'} draft <code>${esc(ev.target)}</code> on the server.
                Your local unsaved edits were preserved.
                <div class="row-inline" style="margin-top:0.45rem">
                  ${deleted ? '' : `<button type="button" class="btn sm primary" data-action="reload-remote-draft" data-draft="${esc(ev.target)}">Reload from server</button>`}
                  <button type="button" class="btn sm" data-action="clear-el" data-target="builderRemoteNotice">Dismiss</button>
                </div>
              </div>
            `;
          }
        }
      }
      break;
  }
}

function connectEvents() {
  if (SSE_SOURCE || typeof EventSource === 'undefined') return;
  setLiveIndicator('warn', 'Connecting…');
  const es = new EventSource('/api/admin/events');
  SSE_SOURCE = es;

  es.addEventListener('ready', () => {
    setLiveIndicator('ok', 'Live');
  });
  es.addEventListener('open', () => {
    setLiveIndicator('ok', 'Live');
  });
  es.addEventListener('update', (msg) => {
    try {
      const ev = JSON.parse(msg.data);
      handleLiveEvent(ev);
    } catch {}
  });
  es.onerror = () => {
    setLiveIndicator('warn', 'Reconnecting…');
    if (SSE_PROBE_IN_FLIGHT) return;
    SSE_PROBE_IN_FLIGHT = true;
    fetch('/api/admin/me', { cache: 'no-store' })
      .then(r => {
        if (r.status === 401) {
          disconnectEvents();
          location.href = '/auth/login';
        }
      })
      .catch(() => {})
      .finally(() => { SSE_PROBE_IN_FLIGHT = false; });
  };
}

function initLiveEvents() {
  connectEvents();
  window.addEventListener('beforeunload', disconnectEvents);
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) {
      clearTimeout(SSE_HIDE_TIMER);
      // Pause SSE after 30s in a background tab so multiple background tabs don't hold HTTP/1.1 sockets
      SSE_HIDE_TIMER = setTimeout(() => {
        if (document.hidden) {
          disconnectEvents();
          setLiveIndicator('', 'Paused');
        }
      }, 30000);
    } else {
      clearTimeout(SSE_HIDE_TIMER);
      if (!SSE_SOURCE) {
        connectEvents();
        refreshStatus().catch(() => {});
        if (ACTIVE_TAB === 'storage') loadAudit(true);
        if (ACTIVE_TAB === 'tokens') loadTokens(true);
      }
    }
  });
}


// =============================================================================
// Client Self-Update & Dynamic Trust (TUF-lite) Panel
// =============================================================================
let PENDING_PROPOSAL = null;

function expiryBadge(days, expired) {
  if (expired || (typeof days === 'number' && days < 0)) {
    return '<span class="pill err">EXPIRED</span>';
  }
  if (typeof days === 'number' && days < 30) {
    return `<span class="pill warn">Expires in ${days}d (&lt;30d!)</span>`;
  }
  if (typeof days === 'number') {
    return `<span class="pill ok">${days}d remaining</span>`;
  }
  return '<span class="muted">—</span>';
}

async function refreshClientTrust() {
  const box = document.getElementById('clientTrustStatus');
  const banner = document.getElementById('clientTrustBanner');
  if (!box) return;
  try {
    const st = await api('/api/admin/client/status');
    let alerts = [];
    if (st.error) {
      alerts.push(`<div class="alert err"><b>Client trust verification error:</b> ${esc(st.error)}</div>`);
    }
    if (st.keyset_error) {
      alerts.push(`<div class="alert warn"><b>Operational keyset needs re-signing:</b> ${esc(st.keyset_error)}</div>`);
    }
    if (st.release_error) {
      alerts.push(`<div class="alert warn"><b>Client core release needs re-signing:</b> ${esc(st.release_error)}</div>`);
    }
    if (st.keys && (st.keys.expired || st.keys.expiry_warning)) {
      alerts.push(`<div class="alert ${st.keys.expired ? 'err' : 'warn'}"><b>Operational keyset (<code>/client/keys.json</code>) ${st.keys.expired ? 'has EXPIRED' : 'expires in ' + st.keys.days_remaining + ' day(s)'}!</b> Refresh and co-sign with 2-of-3 Root keys before ${esc(st.keys.expires)}.</div>`);
    }
    if (st.release && (st.release.expired || st.release.expiry_warning)) {
      alerts.push(`<div class="alert ${st.release.expired ? 'err' : 'warn'}"><b>Client core release (<code>/client/release.json</code>) ${st.release.expired ? 'has EXPIRED' : 'expires in ' + st.release.days_remaining + ' day(s)'}!</b> Re-sign before ${esc(st.release.expires)}.</div>`);
    }
    banner.innerHTML = alerts.join('');

    if (!st.configured && !st.root) {
      box.innerHTML = `<p class="muted">Self-update dynamic trust is not initialized yet. Run <code>packsync-srv root init</code>, <code>packsync-srv keyset propose</code>, and <code>packsync-srv client propose</code> offline, then co-sign and upload the <code>.psproposal</code> files below.</p>`;
      return;
    }

    const r = st.root;
    const k = st.keys;
    const rel = st.release;
    box.innerHTML = `
      <div class="stats" style="margin-bottom:0.85rem">
        <div class="stat"><div class="label">Root Version</div><div class="val">${r ? 'v' + r.version : '—'}</div><div class="muted">${r ? r.threshold + ' of ' + r.keys.length + ' threshold' : ''}</div></div>
        <div class="stat"><div class="label">Operational Keyset</div><div class="val">${k ? 'rev ' + k.revision : 'Not set'}</div><div>${k ? expiryBadge(k.days_remaining, k.expired) : ''}</div></div>
        <div class="stat"><div class="label">Client Core Release</div><div class="val">${rel ? esc(rel.version) + ' (r' + rel.revision + ')' : 'Not set'}</div><div>${rel ? expiryBadge(rel.days_remaining, rel.expired) : ''}</div></div>
      </div>
      ${r ? `
        <h4 style="margin:0.6rem 0 0.35rem">Cold Root Keys (v${r.version}, threshold ${r.threshold}-of-${r.keys.length})</h4>
        <div class="table-wrap"><table>
          <thead><tr><th>Label</th><th>Key ID</th><th>Algorithm</th></tr></thead>
          <tbody>${r.keys.map(rk => `<tr>
            <td><b>${esc(rk.label || '(unlabeled)')}</b></td>
            <td><button type="button" class="key-chip" data-copy="${esc(rk.key_id)}" data-copy-label="Copied Root Key ID">${esc(rk.key_id)}</button></td>
            <td><span class="pill pq">${esc(rk.alg)}</span></td>
          </tr>`).join('')}</tbody>
        </table></div>
      ` : ''}
      ${k ? `
        <h4 style="margin:0.9rem 0 0.35rem">Active Operational Keys (rev ${k.revision} · thresholds: client=${k.thresholds.client}, pack=${k.thresholds.pack}, index=${k.thresholds.index} · expires ${esc(k.expires)})</h4>
        <div class="table-wrap"><table>
          <thead><tr><th>Label</th><th>Key ID</th><th>Roles</th><th>Packs Scope</th><th>Bound Principals</th></tr></thead>
          <tbody>${k.keys.map(ok => `<tr>
            <td><b>${esc(ok.label || '(unlabeled)')}</b></td>
            <td><button type="button" class="key-chip" data-copy="${esc(ok.key_id)}" data-copy-label="Copied Op Key ID">${esc(ok.key_id)}</button></td>
            <td>${ok.roles.map(role => `<span class="pill accent">${esc(role)}</span>`).join(' ')}</td>
            <td>${ok.packs ? esc(ok.packs.join(', ')) : '<span class="muted">*</span>'}</td>
            <td>${ok.principals && ok.principals.length ? ok.principals.map(p => `<span class="pill ok nowrap">${esc(p)}</span>`).join(' ') : '<span class="muted">—</span>'}</td>
          </tr>`).join('')}</tbody>
        </table></div>
      ` : ''}
      ${rel ? `
        <h4 style="margin:0.9rem 0 0.35rem">Current <code>packsync-core.jar</code> Release</h4>
        <div class="table-wrap"><table>
          <tbody>
            <tr><th>Version / Revision</th><td><b>${esc(rel.version)}</b> (rev ${rel.revision})</td></tr>
            <tr><th>SHA-256</th><td><button type="button" class="key-chip" data-copy="${esc(rel.sha256)}" data-copy-label="Copied SHA-256">${esc(rel.sha256)}</button></td></tr>
            <tr><th>Size / Min Java</th><td>${fmtBytes(rel.size)} · Java ${rel.min_java}+ · Blob: ${rel.blob_present ? '<span class="pill ok">Present</span>' : '<span class="pill err">Missing!</span>'}</td></tr>
            <tr><th>Expires</th><td>${esc(rel.expires)} ${expiryBadge(rel.days_remaining, rel.expired)}</td></tr>
            ${rel.notes ? `<tr><th>Release Notes</th><td>${esc(rel.notes)}</td></tr>` : ''}
          </tbody>
        </table></div>
      ` : ''}
    `;
  } catch (err) {
    box.innerHTML = `<div class="alert err">Failed to load client trust status: ${esc(err.message)}</div>`;
  }
}

async function handleProposalFile(file) {
  const box = document.getElementById('proposalPreviewBox');
  if (!file || !box) return;
  renderSimpleProgressUi(
    box,
    'propPrevProg',
    `Uploading ${file.name} (${fmtBytes(file.size)})…`,
    'Parsing proposal JSON…',
    0,
    false
  );
  PENDING_PROPOSAL = null;
  try {
    const text = await file.text();
    const parsed = JSON.parse(text);
    const payloadStr = JSON.stringify(parsed);
    const prev = await uploadWithProgress('/api/admin/client/proposal/preview', payloadStr, {
      contentType: 'application/json',
      onUploadProgress: ({ loaded, total, pct, speedBytesPerSec }) => {
        updateSimpleProgressUi(
          'propPrevProg',
          `Uploading ${file.name}…`,
          pct,
          `${fmtBytes(loaded)} / ${fmtBytes(total)} · ${fmtBytes(speedBytesPerSec)}/s`,
          false
        );
      },
      onProcessing: () => {
        updateSimpleProgressUi(
          'propPrevProg',
          'Verifying threshold Ed25519 + ML-DSA-87 signatures…',
          100,
          'Upload complete — validating proposal & computing diff on server…',
          true
        );
      },
    });
    PENDING_PROPOSAL = parsed;
    box.innerHTML = `
      <div class="alert ${prev.ready_to_apply ? 'ok' : 'warn'}">
        <div><b>Proposal:</b> <code>${esc(prev.kind)}</code> (<code>${esc(prev.ctx)}</code>) · Verified signers: <b>${prev.verified_signers.length}</b> / ${prev.required_threshold}</div>
        ${prev.validation_error ? `<div style="margin-top:0.35rem"><b>Not ready:</b> ${esc(prev.validation_error)}</div>` : '<div style="margin-top:0.35rem">All cryptographic thresholds &amp; invariants verified. Ready to commit.</div>'}
        <pre style="margin-top:0.5rem">${esc(JSON.stringify({ summary: prev.summary, diff: prev.diff, verified_signers: prev.verified_signers }, null, 2))}</pre>
        ${prev.ready_to_apply ? `<div class="row-inline" style="margin-top:0.5rem"><button class="btn primary" data-action="commit-client-proposal">Commit ${esc(prev.kind)} Proposal</button></div>` : ''}
      </div>
    `;
  } catch (err) {
    box.innerHTML = `<div class="alert err">Proposal validation failed: ${esc(err.message)}</div>`;
  }
}

let COMMITTING_PROPOSAL = false;
async function commitClientProposal(btn) {
  if (!PENDING_PROPOSAL || COMMITTING_PROPOSAL) return;
  COMMITTING_PROPOSAL = true;
  if (btn) btn.disabled = true;
  try {
    const res = await api('/api/admin/client/proposal/apply', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(PENDING_PROPOSAL),
    });
    PENDING_PROPOSAL = null;
    document.getElementById('proposalPreviewBox').innerHTML =
      `<div class="alert ok"><b>Committed ${esc(res.committed_path)}</b> (v/rev ${res.version_or_revision}, signers: ${esc(res.verified_signers.join(', '))})</div>`;
    toast('Committed ' + res.committed_path, 'ok');
    await refreshStatus();
  } catch (err) {
    if (btn) btn.disabled = false;
    toast('Commit failed: ' + err.message, 'err');
  } finally {
    COMMITTING_PROPOSAL = false;
  }
}

(function initProposalDropzone() {
  const pdz = document.getElementById('proposalDropzone');
  const pin = document.getElementById('proposalInput');
  if (!pdz || !pin) return;
  pdz.addEventListener('click', () => pin.click());
  pdz.addEventListener('dragover', e => { e.preventDefault(); pdz.classList.add('drag'); });
  pdz.addEventListener('dragleave', () => pdz.classList.remove('drag'));
  pdz.addEventListener('drop', e => {
    e.preventDefault();
    pdz.classList.remove('drag');
    if (e.dataTransfer.files && e.dataTransfer.files[0]) handleProposalFile(e.dataTransfer.files[0]);
  });
  pin.addEventListener('change', () => {
    if (pin.files && pin.files[0]) handleProposalFile(pin.files[0]);
    pin.value = '';
  });
})();

loadAll().catch(err => {
  document.body.innerHTML = `<main><div class="alert err">Failed to load Admin UI: ${esc(err.message)}</div></main>`;
});

// Delegated event listeners (strict CSP without 'unsafe-inline')
document.addEventListener('click', (e) => {
  if (e.target && e.target.dataset && e.target.dataset.modalBg) {
    e.target.classList.remove('open');
    return;
  }
  const el = e.target.closest('[data-action]');
  if (!el) return;
  const act = el.dataset.action;
  switch (act) {
    case 'logout': logout(); break;
    case 'clear-pack-search': clearPackSearch(); break;
    case 'new-draft': newDraft(); break;
    case 'import-live-pack': importLivePack(); break;
    case 'save-draft': saveCurrentDraft(); break;
    case 'delete-draft': deleteCurrentDraft(); break;
    case 'export-unsigned': exportUnsigned(); break;
    case 'search-modrinth': searchModrinth(); break;
    case 'add-draft-variant': addDraftVariant(); break;
    case 'mint-token': mintToken(); break;
    case 'refresh-client-trust': refreshClientTrust(); break;
    case 'commit-client-proposal': commitClientProposal(el); break;
    case 'run-verify': runVerify(); break;
    case 'run-gc': runGc(el.dataset.dryRun === 'true'); break;
    case 'load-audit': loadAudit(); break;
    case 'close-modal': {
      const m = document.getElementById(el.dataset.modal);
      if (m) m.classList.remove('open');
      break;
    }
    case 'trigger-click': {
      const t = document.getElementById(el.dataset.target);
      if (t) t.click();
      break;
    }
    case 'activate-tab': activateTab(el.dataset.tab, true); break;
    case 'clear-el': {
      const t = document.getElementById(el.dataset.target);
      if (t) t.innerHTML = '';
      break;
    }
    case 'edit-live-pack': editLivePack(el.dataset.pack); break;
    case 'export-unpublish-pack': exportUnpublishPack(el.dataset.pack); break;
    case 'inspect-variant': inspectVariant(el.dataset.pack, el.dataset.variant); break;
    case 'apply-pending-bundle': applyPendingBundle(); break;
    case 'cancel-pending-bundle':
      PENDING_FILE = null;
      document.getElementById('previewBox').innerHTML = '';
      bi.value = '';
      break;
    case 'revoke-token': revokeToken(el.dataset.tokenId); break;
    case 'view-audit-entry': openAuditModal(parseInt(el.dataset.idx, 10)); break;
    case 'toggle-audit-raw': toggleAuditRaw(parseInt(el.dataset.idx, 10), el); break;
    case 'toggle-audit-modal-raw': toggleAuditModalRaw(); break;
    case 'expired-tokens-page': loadExpiredTokens({ page: parseInt(el.dataset.page, 10) || 1 }); break;
    case 'reload-remote-draft': loadDraft(el.dataset.draft); break;
    case 'remove-draft-file': removeDraftFile(parseInt(el.dataset.idx, 10)); break;
    case 'remove-draft-variant': removeDraftVariant(el.dataset.variant); break;
    case 'toggle-variant-exclude': toggleVariantExclude(el.dataset.variant, el.dataset.path); break;
    case 'clear-variant-search': clearVariantSearch(el.dataset.variant); break;
    case 'toggle-variant-filter': toggleVariantFilter(el.dataset.variant, el.dataset.filter, el); break;
    case 'clear-draft-files-search': clearDraftFilesSearch(); break;
    case 'add-variant-glob': addVariantGlob(el.dataset.variant); break;
    case 'remove-variant-glob': removeVariantGlob(el.dataset.variant, el.dataset.glob); break;
    case 'remove-variant-overlay': removeVariantOverlay(el.dataset.variant, parseInt(el.dataset.idx, 10)); break;
    case 'open-modrinth-modal': openModrinthModal(el.dataset.projectId, el.dataset.title || '', el.dataset.author || ''); break;
    case 'add-modrinth-from-modal': addModrinthFromModal(); break;
    case 'set-diff-mode':
      DIFF_COMPARE_MODE = el.dataset.mode || 'auto';
      renderDraftDiff();
      renderDraftFilesTable();
      break;
    case 'toggle-diff-collapse':
      DIFF_COLLAPSED = !DIFF_COLLAPSED;
      renderDraftDiff();
      break;
    case 'open-pack-history': {
      HIST_STATE.pack = el.dataset.pack;
      HIST_STATE.ref = 'main';
      HIST_STATE.offset = 0;
      const expBox = document.getElementById('historyExportBox');
      if (expBox) expBox.innerHTML = '';
      activateTab('history', true);
      break;
    }
    case 'refresh-history': loadHistoryTab(); break;
    case 'open-create-branch-modal': openCreateBranchModal(el.dataset.from || ''); break;
    case 'submit-create-branch': submitCreateBranch(); break;
    case 'select-history-ref': {
      HIST_STATE.ref = el.dataset.ref || 'main';
      HIST_STATE.offset = 0;
      const refSel = document.getElementById('histRefSelect');
      if (refSel) refSel.value = HIST_STATE.ref;
      if (HIST_STATE.refs) renderHistoryRefs(HIST_STATE.refs);
      loadHistoryLog();
      break;
    }
    case 'history-log-page':
      HIST_STATE.offset = Math.max(0, parseInt(el.dataset.offset, 10) || 0);
      loadHistoryLog();
      break;
    case 'inspect-commit': openCommitDetailModal(el.dataset.commit); break;
    case 'toggle-commit-pin': toggleCommitPin(el.dataset.commit, el.dataset.pinned === 'true'); break;
    case 'open-tag-modal': openTagModal(el.dataset.commit); break;
    case 'submit-create-tag': submitCreateTag(); break;
    case 'delete-tag': deleteHistoryTag(el.dataset.tag); break;
    case 'delete-branch': deleteHistoryBranch(el.dataset.branch); break;
    case 'checkout-commit-draft': checkoutCommitToBuilder(el.dataset.commit); break;
    case 'restore-commit-live': exportRestoreLive(el.dataset.commit, el.dataset.label || ''); break;
    case 'restore-commit-branch': restoreCommitOnBranch(el.dataset.branch, el.dataset.commit); break;
    case 'open-diff-modal': openDiffModal(el.dataset.from || '', el.dataset.to || ''); break;
    case 'submit-diff-modal': runDiffInModal(); break;
    case 'open-publish-variant-modal': openPublishVariantModal(el.dataset.branch); break;
    case 'submit-publish-variant': submitPublishVariant(); break;
    case 'remove-live-variant': exportRemoveLiveVariant(el.dataset.variant); break;
    case 'open-merge-modal': openMergeModal(el.dataset.source); break;
    case 'submit-merge': submitMerge(el.dataset.strategy || ''); break;
    case 'open-commit-branch-modal': openCommitBranchModal(); break;
    case 'submit-commit-branch': submitCommitBranch(); break;
  }
});

document.addEventListener('change', (e) => {
  const el = e.target;
  if (!el) return;
  if (el.id === 'draftSelect') { if (el.value) loadDraft(el.value); return; }
  if (el.id === 'expiredTokensUser') { loadExpiredTokens({ user: el.value, page: 1 }); return; }
  if (el.id === 'expiredTokensPerPage') { loadExpiredTokens({ perPage: parseInt(el.value, 10) || 10, page: 1 }); return; }
  if (el.id === 'bMc' || el.id === 'bLoaderKind') { onMcOrLoaderChanged(); return; }
  if (el.id === 'bLoaderVer') { syncDraftFromInputs(); renderDraftDiff(); return; }
  if (el.id === 'mrpackImportInput') { importMrpackFile(el); return; }
  if (el.id === 'histPackSelect') {
    HIST_STATE.pack = el.value;
    HIST_STATE.ref = 'main';
    HIST_STATE.offset = 0;
    const expBox = document.getElementById('historyExportBox');
    if (expBox) expBox.innerHTML = '';
    loadHistoryPackData();
    return;
  }
  if (el.id === 'histRefSelect') {
    HIST_STATE.ref = el.value || 'main';
    HIST_STATE.offset = 0;
    if (HIST_STATE.refs) renderHistoryRefs(HIST_STATE.refs);
    loadHistoryLog();
    return;
  }
  if (el.id === 'gcKeepLast' || el.id === 'gcKeepDays') {
    el.dataset.userEdited = '1';
    return;
  }
  const act = el.dataset && el.dataset.change;
  if (act === 'set-variant-extends') setVariantExtends(el.dataset.variant, el.value);
  else if (act === 'upload-variant-overlay') uploadVariantOverlay(el.dataset.variant, el);
  else if (act === 'mr-version-preview') updateMrModalVersionPreview();
  else if (act === 'mr-dep-toggle') updateMrAddButtonLabel();
});

document.getElementById('packSearchInput').addEventListener('input', onPackSearchInput);
document.getElementById('draftFilesSearchInput').addEventListener('input', onDraftFilesSearchInput);
let LIVE_NAME_CHECK_TIMER = null;
document.addEventListener('input', (e) => {
  const el = e.target;
  if (!el) return;
  if (el.dataset && el.dataset.variantSearch) {
    onVariantSearchInput(el.dataset.variantSearch, el.value);
    return;
  }
  if (['bName', 'bClean', 'bExpDays', 'bDesc'].includes(el.id) && DRAFT) {
    syncDraftFromInputs();
    renderDraftDiff();
    if (el.id === 'bName') {
      clearTimeout(LIVE_NAME_CHECK_TIMER);
      LIVE_NAME_CHECK_TIMER = setTimeout(() => {
        if (DRAFT) fetchLiveDraftSnapshot(DRAFT.name, false);
      }, 250);
    }
  }
});
document.getElementById('mrQuery').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') searchModrinth();
});
document.addEventListener('error', (e) => {
  if (e.target && e.target.tagName === 'IMG' && e.target.classList.contains('mr-icon')) {
    e.target.style.visibility = 'hidden';
  }
}, true);

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') {
    document.querySelectorAll('.modal-bg.open').forEach(m => m.classList.remove('open'));
  }
});

// =============================================================================
// Pack Version History & Branches UI (Server-Only Git-like DAG)
// =============================================================================

const HIST_STATE = {
  pack: '',
  ref: 'main',
  limit: 30,
  offset: 0,
  packs: [],
  refs: null,
  log: null,
};

function fmtUnixTime(ts) {
  if (!ts) return '—';
  const d = new Date(ts * 1000);
  if (isNaN(d.getTime())) return String(ts);
  return d.toLocaleString(undefined, {
    year: 'numeric', month: 'short', day: '2-digit',
    hour: '2-digit', minute: '2-digit'
  });
}

function showHistoryModal(title, bodyHtml) {
  document.getElementById('historyModalTitle').textContent = title;
  document.getElementById('historyModalBody').innerHTML = bodyHtml;
  document.getElementById('historyModal').classList.add('open');
}

function closeHistoryModal() {
  const m = document.getElementById('historyModal');
  if (m) m.classList.remove('open');
}

function triggerDownloadProposal(res, containerId, noteHtml = '') {
  const jsonText = JSON.stringify(res.proposal, null, 2) + '\n';
  const blob = new Blob([jsonText], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = res.filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 5000);

  const base = (ME && ME.public_base_url) || location.origin;
  const signCmd = `packsync-srv sign ${res.filename} --server ${base} --key ~/keys/op.key -o release.psbundle`;
  const signPushCmd = `packsync-srv sign ${res.filename} --server ${base} --key ~/keys/op.key --push --token-env PACKSYNC_PUSH_TOKEN`;
  const box = document.getElementById(containerId);
  if (box) {
    box.innerHTML = `
      <div class="alert ok" style="margin-top:0.75rem;margin-bottom:0">
        <b>Downloaded <code>${esc(res.filename)}</code></b> (index rev ${res.proposal.index_payload.revision}).
        ${noteHtml}
        <div class="muted" style="margin-top:0.35rem">Review and sign offline with your private key:</div>
        <pre>${esc(signCmd)}</pre>
        <div class="row-inline" style="margin-top:0.4rem">
          <button class="btn sm" data-copy="${esc(signCmd)}" data-copy-label="Copied sign command">Copy Sign Command</button>
          <button class="btn sm" data-copy="${esc(signPushCmd)}" data-copy-label="Copied sign+push command">Copy Sign+Push Command</button>
          <button class="btn sm primary" data-action="activate-tab" data-tab="publish">Go to Publish Release &rarr;</button>
          <button class="btn sm" data-action="clear-el" data-target="${esc(containerId)}">Dismiss</button>
        </div>
      </div>
      ${(res.warnings || []).length ? `<div class="alert err"><b>Warnings:</b><ul>${res.warnings.map(w => `<li>${esc(w)}</li>`).join('')}</ul></div>` : ''}
    `;
  }
  toast(`Exported ${res.filename}`, 'ok');
}

function renderStructuredPackDiff(diff) {
  if (!diff || !diff.has_changes) {
    return '<div class="alert info">No differences between these snapshots.</div>';
  }
  let html = '<div class="diff-grid">';
  if (diff.meta_changes && diff.meta_changes.length) {
    html += `
      <div class="diff-section">
        <div class="diff-section-head"><span>Metadata Changes (${diff.meta_changes.length})</span></div>
        <div class="diff-list">
          ${diff.meta_changes.map(m => `
            <div class="diff-meta-row">
              <b>${esc(m.field)}:</b>
              <span class="diff-old">${esc(m.old)}</span>
              <span class="diff-arrow">&rarr;</span>
              <span class="diff-new">${esc(m.new)}</span>
            </div>
          `).join('')}
        </div>
      </div>
    `;
  }
  const renderFileSet = (title, fs) => {
    if (!fs) return '';
    const count = (fs.added?.length || 0) + (fs.replaced?.length || 0) + (fs.updated?.length || 0) + (fs.removed?.length || 0);
    if (!count) return '';
    return `
      <div class="diff-section">
        <div class="diff-section-head">
          <span>${esc(title)}</span>
          <span class="row-inline">
            ${fs.added.length ? `<span class="pill ok">+${fs.added.length} added</span>` : ''}
            ${fs.replaced.length ? `<span class="pill rep">&#8644;${fs.replaced.length} replaced</span>` : ''}
            ${fs.updated.length ? `<span class="pill warn">~${fs.updated.length} updated</span>` : ''}
            ${fs.removed.length ? `<span class="pill err">-${fs.removed.length} removed</span>` : ''}
          </span>
        </div>
        <div class="diff-list diff-scroll">
          ${fs.added.map(f => `<div class="diff-add">+ ${esc(f.path)} <span class="muted">(${fmtBytes(f.size)})</span></div>`).join('')}
          ${fs.replaced.map(r => `<div class="diff-rep">&#8644; <span class="diff-old">${esc(r.old_path)}</span><span class="diff-arrow">&rarr;</span><span class="diff-new">${esc(r.new_path)}</span></div>`).join('')}
          ${fs.updated.map(u => `<div class="diff-upd">~ ${esc(u.path)} <span class="muted">(${fmtBytes(u.old_size)} &rarr; ${fmtBytes(u.new_size)})</span></div>`).join('')}
          ${fs.removed.map(f => `<div class="diff-rem">- ${esc(f.path)} <span class="muted">(${fmtBytes(f.size)})</span></div>`).join('')}
        </div>
      </div>
    `;
  };
  html += renderFileSet('Base Pack Files', diff.base_files);
  if (diff.variants && diff.variants.length) {
    for (const v of diff.variants) {
      html += renderFileSet(`Variant: ${v.variant} (${v.status})`, v.files);
    }
  }
  html += '</div>';
  return html;
}

async function loadHistoryTab(silent = false) {
  try {
    const res = await api('/api/admin/history');
    HIST_STATE.packs = res.packs || [];
    const sel = document.getElementById('histPackSelect');
    if (sel) {
      const prev = HIST_STATE.pack || sel.value;
      sel.innerHTML = '<option value="">— Select pack —</option>' +
        HIST_STATE.packs.map(p => {
          const revTxt = p.main_published_rev ? `rev ${p.main_published_rev}` : 'unpublished';
          return `<option value="${esc(p.pack)}">${esc(p.pack)} (${revTxt} · ${p.commits_count} commits · ${p.branches_count} br)</option>`;
        }).join('');
      if (prev && HIST_STATE.packs.some(p => p.pack === prev)) {
        HIST_STATE.pack = prev;
        sel.value = prev;
      } else if (HIST_STATE.packs.length > 0) {
        HIST_STATE.pack = HIST_STATE.packs[0].pack;
        sel.value = HIST_STATE.pack;
      } else {
        HIST_STATE.pack = '';
      }
    }
    if (HIST_STATE.pack) {
      await loadHistoryPackData(silent);
    } else {
      document.getElementById('histBranchesBox').innerHTML = '<span class="muted">No versioned packs yet. Publish a pack or commit a draft to a branch to start tracking history.</span>';
      document.getElementById('histTagsBox').innerHTML = '';
      document.getElementById('histLogBox').innerHTML = '<span class="muted">No commits yet.</span>';
      document.getElementById('histPackLiveMeta').textContent = '';
    }
  } catch (err) {
    if (!silent) toast('History load failed: ' + err.message, 'err');
  }
}

async function loadHistoryPackData(silent = false) {
  if (!HIST_STATE.pack) return;
  try {
    const refs = await api(`/api/admin/history/${encodeURIComponent(HIST_STATE.pack)}/refs`);
    HIST_STATE.refs = refs;

    const refSel = document.getElementById('histRefSelect');
    if (refSel) {
      const cur = HIST_STATE.ref || 'main';
      let opts = '<option value="--all">All commits</option>';
      for (const b of (refs.branches || [])) {
        opts += `<option value="${esc(b.name)}">branch: ${esc(b.name)} (${esc(b.short_id)})</option>`;
      }
      for (const t of (refs.tags || [])) {
        opts += `<option value="${esc(t.name)}">tag: ${esc(t.name)} (${esc(t.short_id)})</option>`;
      }
      refSel.innerHTML = opts;
      const validValues = new Set(['--all', ...(refs.branches || []).map(b => b.name), ...(refs.tags || []).map(t => t.name)]);
      if (validValues.has(cur)) {
        refSel.value = cur;
      } else if (refs.branches && refs.branches.length) {
        HIST_STATE.ref = refs.branches[0].name;
        refSel.value = HIST_STATE.ref;
      } else {
        HIST_STATE.ref = '--all';
        refSel.value = '--all';
      }
    }

    renderHistoryRefs(refs);
    await loadHistoryLog(silent);
  } catch (err) {
    if (!silent) toast('Failed to load pack refs: ' + err.message, 'err');
  }
}

function renderHistoryRefs(refs) {
  const metaEl = document.getElementById('histPackLiveMeta');
  if (metaEl) {
    metaEl.innerHTML = refs.is_live
      ? `Live variants: ${refs.live_variants.map(v => `<span class="pill ok">${esc(v)}</span>`).join(' ')} · ${refs.total_commits} commit(s)`
      : `<span class="pill warn">Not currently live</span> · ${refs.total_commits} commit(s)`;
  }

  const bBox = document.getElementById('histBranchesBox');
  if (!refs.branches || !refs.branches.length) {
    bBox.innerHTML = '<span class="muted">No branches yet.</span>';
  } else {
    bBox.innerHTML = `
      <div class="table-wrap">
        <table>
          <thead><tr><th>Branch</th><th>HEAD</th><th>Status</th><th>Latest Message</th><th>Actions</th></tr></thead>
          <tbody>
            ${refs.branches.map(b => {
              const active = HIST_STATE.ref === b.name;
              const statusPills = [
                b.is_main ? '<span class="pill ok">Live Main</span>' : '',
                b.published_rev ? `<span class="pill accent">rev ${b.published_rev}</span>` : '',
                b.published_variant ? `<span class="pill rep">Live variant: ${esc(b.published_variant)}</span>` : '',
                (!b.is_main && (b.ahead_of_main || b.behind_main))
                  ? `<span class="pill">+${b.ahead_of_main} / -${b.behind_main} vs main</span>`
                  : ''
              ].filter(Boolean).join(' ');
              return `
                <tr>
                  <td class="nowrap">
                    <b>${esc(b.name)}</b>${active ? ' <span class="pill accent">viewing</span>' : ''}
                  </td>
                  <td class="nowrap"><code>${esc(b.short_id)}</code></td>
                  <td class="nowrap">${statusPills || '<span class="muted">—</span>'}</td>
                  <td>${esc(b.head_message)} <span class="muted">· ${esc(b.updated_by)} · ${fmtUnixTime(b.updated_at)}</span></td>
                  <td>
                    <div class="row-inline">
                      <button class="btn sm" data-action="select-history-ref" data-ref="${esc(b.name)}">Log</button>
                      <button class="btn sm" data-action="checkout-commit-draft" data-commit="${esc(b.commit_id)}" title="Load this branch HEAD into Pack Builder">Edit</button>
                      ${!b.is_main ? `<button class="btn sm primary" data-action="open-publish-variant-modal" data-branch="${esc(b.name)}" title="Export offline-signable proposal publishing this branch as a live variant">Publish as Variant</button>` : ''}
                      ${!b.is_main ? `<button class="btn sm" data-action="open-merge-modal" data-source="${esc(b.name)}">Merge…</button>` : ''}
                      ${b.published_variant ? `<button class="btn sm danger" data-action="remove-live-variant" data-variant="${esc(b.published_variant)}" title="Export proposal removing this live variant">Retire Variant</button>` : ''}
                      ${!b.is_main ? `<button class="btn sm danger" data-action="delete-branch" data-branch="${esc(b.name)}">Delete</button>` : ''}
                    </div>
                  </td>
                </tr>
              `;
            }).join('')}
          </tbody>
        </table>
      </div>
    `;
  }

  const tBox = document.getElementById('histTagsBox');
  if (!refs.tags || !refs.tags.length) {
    tBox.innerHTML = '<div class="muted" style="font-size:0.82rem">No tags yet. Tag any commit below to label milestones and permanently protect their blobs from GC.</div>';
  } else {
    tBox.innerHTML = `
      <div class="row-inline" style="gap:0.45rem">
        <span class="muted" style="font-size:0.8rem;font-weight:600;text-transform:uppercase">Tags (GC-protected):</span>
        ${refs.tags.map(t => `
          <span class="pill warn" title="${esc(t.message)} (${esc(t.short_id)} by ${esc(t.updated_by)})">
            &#127991; ${esc(t.name)} &rarr; ${esc(t.short_id)}
            <button type="button" class="btn sm" style="padding:0 0.3rem;margin-left:0.25rem;border:none;background:none;color:inherit" data-action="inspect-commit" data-commit="${esc(t.commit_id)}" title="Inspect tagged commit">view</button>
            <button type="button" class="btn sm" style="padding:0 0.25rem;border:none;background:none;color:var(--red)" data-action="delete-tag" data-tag="${esc(t.name)}" title="Delete tag">&times;</button>
          </span>
        `).join('')}
      </div>
    `;
  }
}

async function loadHistoryLog(silent = false) {
  if (!HIST_STATE.pack) return;
  try {
    const q = new URLSearchParams({
      ref: HIST_STATE.ref || 'main',
      limit: String(HIST_STATE.limit),
      offset: String(HIST_STATE.offset),
    });
    const log = await api(`/api/admin/history/${encodeURIComponent(HIST_STATE.pack)}/log?${q.toString()}`);
    HIST_STATE.log = log;
    renderHistoryLog(log);
  } catch (err) {
    if (!silent) toast('Failed to load commit log: ' + err.message, 'err');
  }
}

function commitKindPill(kind) {
  switch (kind) {
    case 'publish': return '<span class="pill ok">publish</span>';
    case 'restore': return '<span class="pill rep">restore</span>';
    case 'merge': return '<span class="pill accent">merge</span>';
    case 'snapshot': return '<span class="pill">snapshot</span>';
    case 'seed': return '<span class="pill ok">seed</span>';
    case 'unpublish': return '<span class="pill err">unpublish</span>';
    default: return `<span class="pill">${esc(kind)}</span>`;
  }
}

function renderHistoryLog(log) {
  const sub = document.getElementById('histLogSubtitle');
  if (sub) {
    sub.textContent = `(${log.ref_spec} · ${log.total} commit${log.total === 1 ? '' : 's'})`;
  }
  const pager = document.getElementById('histLogPager');
  if (pager) {
    const hasPrev = log.offset > 0;
    const hasNext = log.offset + log.commits.length < log.total;
    pager.innerHTML = (hasPrev || hasNext) ? `
      <button class="btn sm" ${hasPrev ? '' : 'disabled'} data-action="history-log-page" data-offset="${Math.max(0, log.offset - log.limit)}">&larr; Newer</button>
      <span class="muted">${log.offset + 1}–${log.offset + log.commits.length} of ${log.total}</span>
      <button class="btn sm" ${hasNext ? '' : 'disabled'} data-action="history-log-page" data-offset="${log.offset + log.limit}">Older &rarr;</button>
    ` : '';
  }

  const box = document.getElementById('histLogBox');
  if (!log.commits || !log.commits.length) {
    box.innerHTML = '<span class="muted">No commits found for this ref.</span>';
    return;
  }

  const viewingBranch = (HIST_STATE.refs && HIST_STATE.refs.branches || []).find(b => b.name === HIST_STATE.ref);
  const canDirectRestoreBranch = Boolean(viewingBranch && !viewingBranch.is_main);

  box.innerHTML = `
    <div class="table-wrap">
      <table>
        <thead><tr><th>Commit</th><th>Message &amp; Refs</th><th>Changes</th><th>Blobs / GC</th><th>Author / Time</th><th>Actions</th></tr></thead>
        <tbody>
          ${log.commits.map(c => {
            const refBadges = (c.refs || []).map(r => {
              if (r.ref_type === 'tag') return `<span class="pill warn">&#127991; ${esc(r.name)}</span>`;
              const cls = r.name === 'main' ? 'ok' : 'accent';
              return `<span class="pill ${cls}">${esc(r.name)}${r.published_variant ? ` &rarr; ${esc(r.published_variant)}` : ''}</span>`;
            }).join(' ');
            const ds = c.diff_stats;
            const diffHtml = ds ? [
              ds.added ? `<span class="diff-add">+${ds.added}</span>` : '',
              ds.replaced ? `<span class="diff-rep">&#8644;${ds.replaced}</span>` : '',
              ds.updated ? `<span class="diff-upd">~${ds.updated}</span>` : '',
              ds.removed ? `<span class="diff-rem">-${ds.removed}</span>` : '',
              ds.variants_changed ? `<span class="pill accent">${ds.variants_changed} var</span>` : '',
              ds.meta_changed ? `<span class="pill">meta</span>` : ''
            ].filter(Boolean).join(' ') || '<span class="muted">no file diff</span>' : '<span class="muted">—</span>';

            const bs = c.blob_status || {};
            const gcBadge = bs.missing_local > 0
              ? `<span class="pill err" title="${bs.missing_local} of ${bs.total_local} local blobs were pruned by GC">Archived (-${bs.missing_local} blobs)</span>${c.pinned ? ' <span class="pill warn" title="Pinned (some blobs were already pruned before pinning)">&#128204; Pinned</span>' : ''}`
              : (c.pinned
                  ? '<span class="pill warn" title="Pinned: local blobs are permanently protected from GC">&#128204; Pinned</span>'
                  : (bs.total_local === 0
                      ? '<span class="pill" title="No local server blobs (external/Modrinth CDN files only)">External only</span>'
                      : (bs.protected_by_gc
                          ? '<span class="pill ok" title="Protected by branch HEAD, tag, or GC retention window">Protected</span>'
                          : '<span class="pill" title="Outside retention window; eligible for blob pruning on next GC">Eligible for GC</span>')));

            const restoreTargetLabel = c.published_rev ? `rev ${c.published_rev} (${c.short_id})` : c.short_id;
            const isBranchRestore = Boolean(c.branch_hint && c.branch_hint !== 'main' && !c.published_rev);
            const matchingHintBranch = isBranchRestore
              ? ((HIST_STATE.refs && HIST_STATE.refs.branches) || []).find(b => !b.is_main && b.name === c.branch_hint)
              : null;
            const undoRestoreBtn = (c.kind === 'restore' && c.parent_id && !c.parent_unpublished)
              ? (canDirectRestoreBranch
                  ? `<button class="btn sm" data-action="restore-commit-branch" data-branch="${esc(viewingBranch.name)}" data-commit="${esc(c.parent_id)}" title="Undo this restore by restoring parent ${esc(c.parent_id.slice(0, 10))}">Undo Restore</button>`
                  : (isBranchRestore
                      ? (matchingHintBranch
                          ? `<button class="btn sm" data-action="restore-commit-branch" data-branch="${esc(matchingHintBranch.name)}" data-commit="${esc(c.parent_id)}" title="Undo this restore on branch '${esc(matchingHintBranch.name)}'">Undo Restore</button>`
                          : '')
                      : `<button class="btn sm" data-action="restore-commit-live" data-commit="${esc(c.parent_id)}" data-label="undo restore (${esc(c.parent_id.slice(0, 10))})" title="Export proposal undoing this restore on live main">Undo Restore</button>`))
              : '';

            return `
              <tr>
                <td class="nowrap">
                  <button type="button" class="key-chip" data-action="inspect-commit" data-commit="${esc(c.commit_id)}" title="${esc(c.commit_id)}">${esc(c.short_id)}</button>
                  <div style="margin-top:0.25rem">${commitKindPill(c.kind)}${c.published_rev ? ` <span class="pill accent">rev ${c.published_rev}</span>` : ''}</div>
                </td>
                <td>
                  <div><b>${esc(c.message)}</b></div>
                  <div class="row-inline" style="margin-top:0.25rem;gap:0.3rem">
                    ${refBadges}
                    ${c.restored_from ? `<span class="muted" style="font-size:0.78rem">restored from <code>${esc(c.restored_from.slice(0, 10))}</code></span>` : ''}
                    ${c.second_parent_id ? `<span class="muted" style="font-size:0.78rem">merged <code>${esc(c.second_parent_id.slice(0, 10))}</code></span>` : ''}
                  </div>
                </td>
                <td class="nowrap">
                  <div>${diffHtml}</div>
                  <div class="muted" style="font-size:0.76rem">${c.file_count} files · ${fmtBytes(c.total_bytes)}</div>
                </td>
                <td class="nowrap">
                  ${gcBadge}
                  <div class="muted" style="font-size:0.75rem">${bs.present_local ?? 0}/${bs.total_local ?? 0} local blobs</div>
                </td>
                <td class="nowrap">
                  <div><b>${esc(c.author)}</b></div>
                  <div class="muted" style="font-size:0.76rem">${fmtUnixTime(c.created_at)}</div>
                </td>
                <td>
                  <div class="row-inline" style="gap:0.3rem">
                    <button class="btn sm" data-action="inspect-commit" data-commit="${esc(c.commit_id)}">Diff</button>
                    ${!c.unpublished && canDirectRestoreBranch ? `<button class="btn sm primary" data-action="restore-commit-branch" data-branch="${esc(viewingBranch.name)}" data-commit="${esc(c.commit_id)}">Restore on Branch</button>` : ''}
                    ${!c.unpublished && !canDirectRestoreBranch ? `<button class="btn sm primary" data-action="restore-commit-live" data-commit="${esc(c.commit_id)}" data-label="${esc(restoreTargetLabel)}" ${bs.missing_local > 0 ? 'disabled title="Local blobs pruned; click Builder to partially recover in Pack Builder"' : ''}>Restore Live</button>` : ''}
                    ${undoRestoreBtn}
                    ${!c.unpublished ? `<button class="btn sm" data-action="checkout-commit-draft" data-commit="${esc(c.commit_id)}" title="Load snapshot into Pack Builder">Builder</button>` : ''}
                    <button class="btn sm" data-action="open-create-branch-modal" data-from="${esc(c.commit_id)}" title="Create a new branch starting at this commit">Branch</button>
                    <button class="btn sm" data-action="open-tag-modal" data-commit="${esc(c.commit_id)}">Tag</button>
                    <button class="btn sm" data-action="toggle-commit-pin" data-commit="${esc(c.commit_id)}" data-pinned="${c.pinned ? 'false' : 'true'}">${c.pinned ? 'Unpin' : 'Pin'}</button>
                  </div>
                </td>
              </tr>
            `;
          }).join('')}
        </tbody>
      </table>
    </div>
  `;
}

async function openCommitDetailModal(commitId) {
  if (!HIST_STATE.pack || !commitId) return;
  showHistoryModal(`Commit ${commitId.slice(0, 10)}`, '<div class="muted">Loading commit details…</div>');
  try {
    const det = await api(`/api/admin/history/${encodeURIComponent(HIST_STATE.pack)}/commits/${encodeURIComponent(commitId)}`);
    const c = det.commit;
    const missingHtml = (det.missing_blobs && det.missing_blobs.length)
      ? `<div class="alert err"><b>Archived — ${det.missing_blobs.length} local blob(s) pruned by GC:</b>
          <ul>${det.missing_blobs.map(m => `<li><code>${esc(m.sha256.slice(0, 16))}…</code> (${fmtBytes(m.size)}): ${m.paths.map(p => `<code>${esc(p)}</code>`).join(', ')}</li>`).join('')}</ul>
          <span class="muted">You can still load this commit into Pack Builder to recover all Modrinth mods and surviving files.</span>
         </div>`
      : '';
    const variantsList = Object.keys(det.snapshot?.draft?.variants || {});
    const body = `
      <div class="audit-kv-grid">
        <div class="audit-kv wide"><div class="k">Commit ID</div><div class="v"><code>${esc(c.commit_id)}</code></div></div>
        <div class="audit-kv"><div class="k">Message</div><div class="v"><b>${esc(c.message)}</b></div></div>
        <div class="audit-kv"><div class="k">Kind / Rev</div><div class="v">${commitKindPill(c.kind)} ${c.published_rev ? `<span class="pill accent">rev ${c.published_rev}</span>` : ''}</div></div>
        <div class="audit-kv"><div class="k">Author / Time</div><div class="v">${esc(c.author)} · ${fmtUnixTime(c.created_at)}</div></div>
        <div class="audit-kv"><div class="k">Signer Key</div><div class="v">${c.signer_key_id ? `<code>${esc(c.signer_key_id.slice(0, 16))}…</code>` : '<span class="muted">unsigned branch commit</span>'}</div></div>
        <div class="audit-kv"><div class="k">Snapshot</div><div class="v">${c.file_count} files · ${fmtBytes(c.total_bytes)} · variants: ${esc(variantsList.join(', ') || 'none')}</div></div>
        <div class="audit-kv"><div class="k">Parents</div><div class="v">${c.parent_id ? `<code>${esc(c.parent_id.slice(0, 10))}</code>` : '(root)'}${c.second_parent_id ? ` + <code>${esc(c.second_parent_id.slice(0, 10))}</code>` : ''}</div></div>
      </div>
      ${missingHtml}
      <div class="row-inline" style="margin-bottom:0.85rem">
        ${!c.unpublished ? `<button class="btn sm primary" data-action="restore-commit-live" data-commit="${esc(c.commit_id)}" data-label="${esc(c.short_id)}" ${det.missing_blobs?.length ? 'disabled' : ''}>Restore to Live (.psunsigned)</button>` : ''}
        ${!c.unpublished ? `<button class="btn sm" data-action="checkout-commit-draft" data-commit="${esc(c.commit_id)}">Load in Pack Builder</button>` : ''}
        <button class="btn sm" data-action="open-create-branch-modal" data-from="${esc(c.commit_id)}">Branch From Here</button>
        <button class="btn sm" data-action="open-tag-modal" data-commit="${esc(c.commit_id)}">Tag Commit</button>
        <button class="btn sm" data-action="toggle-commit-pin" data-commit="${esc(c.commit_id)}" data-pinned="${c.pinned ? 'false' : 'true'}">${c.pinned ? 'Unpin Blobs' : 'Pin Blobs (GC)'}</button>
      </div>
      <h3>Changes vs Parent</h3>
      ${renderStructuredPackDiff(det.diff_vs_parent)}
    `;
    showHistoryModal(`Commit ${c.short_id} — ${c.pack}`, body);
  } catch (err) {
    showHistoryModal('Commit Details', `<div class="alert err">${esc(err.message)}</div>`);
  }
}

function openCreateBranchModal(fromCommit) {
  if (!HIST_STATE.pack) return toast('Select a pack first', 'err');
  const fromDefault = fromCommit || (HIST_STATE.ref && HIST_STATE.ref !== '--all' ? HIST_STATE.ref : 'main');
  showHistoryModal(`New Branch on ${HIST_STATE.pack}`, `
    <div class="form-grid">
      <div class="field"><label>Branch Name</label><input id="hmBranchName" type="text" placeholder="e.g. beta, feature/create-6"></div>
      <div class="field"><label>Start From (branch, tag, or commit)</label><input id="hmBranchFrom" type="text" value="${esc(fromDefault)}"></div>
    </div>
    <div class="row-inline" style="margin-top:0.9rem">
      <button class="btn primary" data-action="submit-create-branch">Create Branch</button>
      <button class="btn" data-action="close-modal" data-modal="historyModal">Cancel</button>
    </div>
  `);
}

async function submitCreateBranch() {
  const name = (document.getElementById('hmBranchName')?.value || '').trim();
  const from = (document.getElementById('hmBranchFrom')?.value || '').trim() || 'main';
  if (!name) return toast('Enter a branch name', 'err');
  try {
    const b = await api(`/api/admin/history/${encodeURIComponent(HIST_STATE.pack)}/branches`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name, from }),
    });
    closeHistoryModal();
    HIST_STATE.ref = b.name;
    HIST_STATE.offset = 0;
    toast(`Created branch '${b.name}' at ${b.short_id}`, 'ok');
    await loadHistoryPackData();
  } catch (err) {
    toast(err.message, 'err');
  }
}

async function deleteHistoryBranch(branch) {
  if (!HIST_STATE.pack || !branch) return;
  if (!confirm(`Delete branch '${branch}' on '${HIST_STATE.pack}'? Existing commits stay in history until normal GC retention expires.`)) return;
  try {
    await api(`/api/admin/history/${encodeURIComponent(HIST_STATE.pack)}/branches/${encodeURIComponent(branch).replace(/%2F/g, '/')}`, { method: 'DELETE' });
    if (HIST_STATE.ref === branch) HIST_STATE.ref = 'main';
    toast(`Deleted branch '${branch}'`, 'ok');
    await loadHistoryPackData();
  } catch (err) {
    toast(err.message, 'err');
  }
}

function openTagModal(commitId) {
  if (!HIST_STATE.pack) return;
  showHistoryModal(`Tag Commit ${commitId.slice(0, 10)}`, `
    <div class="form-grid">
      <div class="field"><label>Tag Name</label><input id="hmTagName" type="text" placeholder="e.g. v1.0-stable"></div>
      <div class="field"><label>Target Commit</label><input id="hmTagTarget" type="text" value="${esc(commitId)}" readonly></div>
    </div>
    <p class="muted" style="font-size:0.82rem;margin-top:0.6rem">Tagged commits permanently protect their local blobs from GC until the tag is deleted.</p>
    <div class="row-inline" style="margin-top:0.75rem">
      <button class="btn primary" data-action="submit-create-tag">Create Tag</button>
      <button class="btn" data-action="close-modal" data-modal="historyModal">Cancel</button>
    </div>
  `);
}

async function submitCreateTag() {
  const name = (document.getElementById('hmTagName')?.value || '').trim();
  const target = (document.getElementById('hmTagTarget')?.value || '').trim();
  if (!name) return toast('Enter a tag name', 'err');
  try {
    const t = await api(`/api/admin/history/${encodeURIComponent(HIST_STATE.pack)}/tags`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name, target }),
    });
    closeHistoryModal();
    toast(`Tagged '${t.name}' -> ${t.short_id}`, 'ok');
    await loadHistoryPackData();
  } catch (err) {
    toast(err.message, 'err');
  }
}

async function deleteHistoryTag(tag) {
  if (!HIST_STATE.pack || !tag) return;
  if (!confirm(`Delete tag '${tag}'? Its commit blobs will fall back to normal GC retention.`)) return;
  try {
    await api(`/api/admin/history/${encodeURIComponent(HIST_STATE.pack)}/tags/${encodeURIComponent(tag).replace(/%2F/g, '/')}`, { method: 'DELETE' });
    toast(`Deleted tag '${tag}'`, 'ok');
    await loadHistoryPackData();
  } catch (err) {
    toast(err.message, 'err');
  }
}

async function toggleCommitPin(commitId, pinned) {
  if (!HIST_STATE.pack || !commitId) return;
  try {
    const c = await api(`/api/admin/history/${encodeURIComponent(HIST_STATE.pack)}/commits/${encodeURIComponent(commitId)}/pin`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pinned }),
    });
    if (c.pinned && c.blob_status && c.blob_status.missing_local > 0) {
      toast(`Pinned ${c.short_id} (warning: ${c.blob_status.missing_local} local blob(s) were already pruned by GC)`, 'err');
    } else {
      toast(`${c.pinned ? 'Pinned' : 'Unpinned'} commit ${c.short_id}`, 'ok');
    }
    closeHistoryModal();
    await loadHistoryLog();
  } catch (err) {
    toast(err.message, 'err');
  }
}

async function checkoutCommitToBuilder(commitId) {
  if (!HIST_STATE.pack || !commitId) return;
  try {
    const res = await api(`/api/admin/history/${encodeURIComponent(HIST_STATE.pack)}/checkout-draft`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ target: commitId, save_draft: true }),
    });
    closeHistoryModal();
    DRAFT = res.draft;
    if (!DRAFT.variants || !Object.keys(DRAFT.variants).length) {
      DRAFT.variants = { full: { extends: null, exclude: [], overlays: [], clean: null } };
    }
    SAVED_DRAFT_SNAPSHOT = cloneDraft(DRAFT);
    DIFF_COMPARE_MODE = 'auto';
    document.getElementById('builderExportBox').innerHTML = '';
    const rn = document.getElementById('builderRemoteNotice'); if (rn) rn.innerHTML = '';
    activateTab('builder', true);
    renderDraft();
    fetchLiveDraftSnapshot(DRAFT.name, false);
    if (res.missing_blobs && res.missing_blobs.length) {
      toast(`Loaded ${res.commit.short_id} (${res.missing_blobs.length} pruned local blob(s) need re-upload or removal)`, 'err');
    } else {
      toast(`Loaded commit ${res.commit.short_id} into Pack Builder`, 'ok');
    }
  } catch (err) {
    toast(err.message, 'err');
  }
}

async function exportRestoreLive(commitId, label) {
  if (!HIST_STATE.pack || !commitId) return;
  const msg = prompt(`Commit message for restoring ${label || commitId.slice(0, 10)} onto live '${HIST_STATE.pack}' (optional):`, '');
  if (msg === null) return;
  try {
    const res = await api(`/api/admin/history/${encodeURIComponent(HIST_STATE.pack)}/export-restore`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ target: commitId, message: msg.trim() || null }),
    });
    closeHistoryModal();
    triggerDownloadProposal(res, 'historyExportBox', `<div style="margin-top:0.25rem">Restoring <code>${esc(commitId.slice(0, 10))}</code> as a new monotonic revision (zero client changes; undoable anytime).</div>`);
  } catch (err) {
    toast('Restore export failed: ' + err.message, 'err');
  }
}

async function restoreCommitOnBranch(branch, commitId) {
  if (!HIST_STATE.pack || !branch || !commitId) return;
  if (!confirm(`Restore branch '${branch}' to commit ${commitId.slice(0, 10)}? This creates a new restore commit (non-destructive and undoable).`)) return;
  try {
    const res = await api(`/api/admin/history/${encodeURIComponent(HIST_STATE.pack)}/restore`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ branch, target: commitId }),
    });
    toast(`Restored '${branch}' -> ${res.commit.short_id}`, 'ok');
    await loadHistoryPackData();
  } catch (err) {
    toast('Branch restore failed: ' + err.message, 'err');
  }
}

function openDiffModal(fromDefault, toDefault) {
  if (!HIST_STATE.pack) return toast('Select a pack first', 'err');
  const refs = HIST_STATE.refs;
  const allRefs = [
    ...((refs && refs.branches) || []).map(b => b.name),
    ...((refs && refs.tags) || []).map(t => t.name),
  ];
  const f = fromDefault || (allRefs.includes('main') ? 'main' : (allRefs[0] || 'main'));
  const t = toDefault || (allRefs.find(r => r !== f) || f);
  showHistoryModal(`Compare Snapshots — ${HIST_STATE.pack}`, `
    <div class="row-inline" style="margin-bottom:0.75rem">
      <label class="muted">From: <input id="hmDiffFrom" type="text" value="${esc(f)}" placeholder="branch, tag, rev:N, or hash" style="width:200px"></label>
      <label class="muted">To: <input id="hmDiffTo" type="text" value="${esc(t)}" placeholder="branch, tag, rev:N, or hash" style="width:200px"></label>
      <button class="btn primary" data-action="submit-diff-modal">Compare</button>
    </div>
    <div id="hmDiffOut"><span class="muted">Enter any two branches, tags, <code>rev:N</code>, <code>main~1</code>, or commit hashes and click Compare.</span></div>
  `);
}

async function runDiffInModal() {
  const from = (document.getElementById('hmDiffFrom')?.value || '').trim();
  const to = (document.getElementById('hmDiffTo')?.value || '').trim();
  const out = document.getElementById('hmDiffOut');
  if (!from || !to) return toast('Enter both From and To refs', 'err');
  out.innerHTML = '<div class="muted">Computing diff…</div>';
  try {
    const q = new URLSearchParams({ from, to });
    const diff = await api(`/api/admin/history/${encodeURIComponent(HIST_STATE.pack)}/diff?${q.toString()}`);
    out.innerHTML = renderStructuredPackDiff(diff);
  } catch (err) {
    out.innerHTML = `<div class="alert err">${esc(err.message)}</div>`;
  }
}

function openPublishVariantModal(branch) {
  if (!HIST_STATE.pack || !branch) return;
  const WIN_RESERVED = new Set(['con', 'prn', 'aux', 'nul', 'com1', 'com2', 'com3', 'com4', 'com5', 'com6', 'com7', 'com8', 'com9', 'lpt1', 'lpt2', 'lpt3', 'lpt4', 'lpt5', 'lpt6', 'lpt7', 'lpt8', 'lpt9']);
  let suggested = branch.toLowerCase().replace(/[^a-z0-9_-]+/g, '-').replace(/-+/g, '-').replace(/^[^a-z0-9]+|[^a-z0-9]+$/g, '').slice(0, 48).replace(/[^a-z0-9]+$/, '');
  if (!suggested || WIN_RESERVED.has(suggested)) suggested = 'branch';
  showHistoryModal(`Publish Branch '${branch}' as Live Variant`, `
    <p class="muted" style="margin-top:0">
      Generates an offline-signable <code>.psunsigned</code> proposal adding or updating a single live variant on <code>${esc(HIST_STATE.pack)}</code>
      while keeping all other live variants untouched. Existing <code>packsync.jar</code> clients can sync it with zero client updates.
    </p>
    <div class="form-grid">
      <div class="field"><label>Source Branch</label><input id="hmPvSource" type="text" value="${esc(branch)}" readonly></div>
      <div class="field"><label>Target Live Variant Name</label><input id="hmPvTargetVar" type="text" value="${esc(suggested)}" placeholder="e.g. beta, testing"></div>
      <div class="field"><label>Source Variant in Branch (optional)</label><input id="hmPvSourceVar" type="text" placeholder="auto (full or largest)"></div>
      <div class="field"><label>Commit Message (optional)</label><input id="hmPvMessage" type="text" placeholder="Publish branch '${esc(branch)}' as variant"></div>
    </div>
    <div class="row-inline" style="margin-top:0.9rem">
      <button class="btn primary" data-action="submit-publish-variant">Export Unsigned (.psunsigned)</button>
      <button class="btn" data-action="close-modal" data-modal="historyModal">Cancel</button>
    </div>
  `);
}

async function submitPublishVariant() {
  const source = (document.getElementById('hmPvSource')?.value || '').trim();
  const target_variant = (document.getElementById('hmPvTargetVar')?.value || '').trim();
  const source_variant = (document.getElementById('hmPvSourceVar')?.value || '').trim() || null;
  const message = (document.getElementById('hmPvMessage')?.value || '').trim() || null;
  if (!target_variant) return toast('Enter a target variant name', 'err');
  try {
    const res = await api(`/api/admin/history/${encodeURIComponent(HIST_STATE.pack)}/export-variant`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ source, source_variant, target_variant, message }),
    });
    closeHistoryModal();
    triggerDownloadProposal(res, 'historyExportBox', `<div style="margin-top:0.25rem">Publishes branch <code>${esc(source)}</code> as live variant <code>${esc(HIST_STATE.pack)}/${esc(target_variant)}</code>.</div>`);
  } catch (err) {
    toast(err.message, 'err');
  }
}

async function exportRemoveLiveVariant(variant) {
  if (!HIST_STATE.pack || !variant) return;
  if (!confirm(`Generate an offline-signable proposal removing live variant '${HIST_STATE.pack}/${variant}'?`)) return;
  try {
    const res = await api(`/api/admin/history/${encodeURIComponent(HIST_STATE.pack)}/export-remove-variant`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ variant }),
    });
    triggerDownloadProposal(res, 'historyExportBox', `<div style="margin-top:0.25rem">Removes live variant <code>${esc(HIST_STATE.pack)}/${esc(variant)}</code> while preserving all other variants.</div>`);
  } catch (err) {
    toast(err.message, 'err');
  }
}

function openMergeModal(sourceBranch) {
  if (!HIST_STATE.pack || !sourceBranch) return;
  const branches = (HIST_STATE.refs && HIST_STATE.refs.branches) || [];
  const targets = branches.filter(b => b.name !== sourceBranch);
  const opts = targets.map(b => `<option value="${esc(b.name)}">${esc(b.name)}${b.is_main ? ' (live — exports .psunsigned)' : ''}</option>`).join('');
  showHistoryModal(`Merge '${sourceBranch}'`, `
    <div class="form-grid">
      <div class="field"><label>Source Branch</label><input id="hmMergeSource" type="text" value="${esc(sourceBranch)}" readonly></div>
      <div class="field"><label>Target Branch</label><select id="hmMergeTarget">${opts || '<option value="main">main (live — exports .psunsigned)</option>'}</select></div>
      <div class="field" style="grid-column:1 / -1"><label>Merge Commit Message (optional)</label><input id="hmMergeMsg" type="text" placeholder="Merge '${esc(sourceBranch)}'"></div>
    </div>
    <div id="hmMergeConflicts" style="margin-top:0.75rem"></div>
    <div class="row-inline" style="margin-top:0.9rem">
      <button class="btn primary" data-action="submit-merge" data-strategy="fail">Merge (3-Way)</button>
      <button class="btn" data-action="close-modal" data-modal="historyModal">Cancel</button>
    </div>
  `);
}

async function submitMerge(strategy) {
  const source = (document.getElementById('hmMergeSource')?.value || '').trim();
  const target = (document.getElementById('hmMergeTarget')?.value || '').trim();
  const message = (document.getElementById('hmMergeMsg')?.value || '').trim() || null;
  const confBox = document.getElementById('hmMergeConflicts');
  if (!source || !target) return;

  const isMain = target === 'main';
  const url = isMain
    ? `/api/admin/history/${encodeURIComponent(HIST_STATE.pack)}/export-merge`
    : `/api/admin/history/${encodeURIComponent(HIST_STATE.pack)}/merge`;
  const payload = isMain
    ? { source, message, three_way: true, strategy: strategy || 'fail' }
    : { source, target_branch: target, message, strategy: strategy || 'fail' };

  try {
    const resp = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': (ME && ME.csrf_token) || '' },
      body: JSON.stringify(payload),
    });
    if (resp.status === 401) {
      location.href = '/auth/login';
      throw new Error('Authentication required');
    }
    const data = await resp.json().catch(() => ({}));
    if (resp.status === 409 && Array.isArray(data.conflicts)) {
      confBox.innerHTML = `
        <div class="alert err">
          <b>${data.conflicts.length} merge conflict(s) detected:</b>
          <ul>${data.conflicts.map(c => `<li><b>[${esc(c.kind)}]</b> <code>${esc(c.target)}</code> — target: <code>${esc(c.ours || '(deleted)')}</code> vs source: <code>${esc(c.theirs || '(deleted)')}</code></li>`).join('')}</ul>
          <div class="row-inline" style="margin-top:0.5rem">
            <button class="btn sm" data-action="submit-merge" data-strategy="ours">Resolve keeping Target (ours)</button>
            <button class="btn sm primary" data-action="submit-merge" data-strategy="theirs">Resolve taking Source (theirs)</button>
          </div>
        </div>
      `;
      return;
    }
    if (!resp.ok) {
      throw new Error(data.error || `HTTP ${resp.status}`);
    }
    closeHistoryModal();
    if (isMain) {
      triggerDownloadProposal(data, 'historyExportBox', `<div style="margin-top:0.25rem">3-way merge of branch <code>${esc(source)}</code> onto live <code>main</code>.</div>`);
    } else if (data.new_commit) {
      toast(`Merged '${source}' into '${target}' -> ${data.new_commit.short_id}`, 'ok');
      await loadHistoryPackData();
    } else {
      toast(`Branch '${target}' is already up to date with '${source}'`, 'ok');
    }
  } catch (err) {
    toast('Merge failed: ' + err.message, 'err');
  }
}

async function openCommitBranchModal() {
  if (!DRAFT || !DRAFT.name) return toast('Create or load a draft first', 'err');
  syncDraftFromInputs();
  let branches = [];
  try {
    const refs = await api(`/api/admin/history/${encodeURIComponent(DRAFT.name)}/refs`);
    branches = (refs.branches || []).filter(b => !b.is_main);
  } catch {}
  const brOpts = branches.map(b => `<option value="${esc(b.name)}">${esc(b.name)} (${esc(b.short_id)})</option>`).join('');
  showHistoryModal(`Commit Draft '${DRAFT.name}' to Branch`, `
    <p class="muted" style="margin-top:0">
      Saves an immutable snapshot commit on a non-<code>main</code> branch (existing branches or a brand-new branch).
      Local uploaded blobs remain private until signed &amp; published.
    </p>
    <div class="form-grid">
      <div class="field">
        <label>Branch Name</label>
        <input id="hmCommitBranch" type="text" list="hmBranchSuggestions" value="${esc(branches[0]?.name || 'dev')}" placeholder="e.g. dev, beta, feature/mods">
        <datalist id="hmBranchSuggestions">${brOpts}</datalist>
      </div>
      <div class="field">
        <label>Commit Message</label>
        <input id="hmCommitMsg" type="text" placeholder="Describe what changed (e.g. update wizardry-spells)">
      </div>
    </div>
    <div class="row-inline" style="margin-top:0.9rem">
      <button class="btn primary" data-action="submit-commit-branch">Commit Snapshot</button>
      <button class="btn" data-action="close-modal" data-modal="historyModal">Cancel</button>
    </div>
  `);
}

async function submitCommitBranch() {
  if (!DRAFT || !DRAFT.name) return;
  syncDraftFromInputs();
  const branch = (document.getElementById('hmCommitBranch')?.value || '').trim();
  const message = (document.getElementById('hmCommitMsg')?.value || '').trim();
  if (!branch) return toast('Enter a branch name', 'err');
  if (!message) return toast('Enter a commit message', 'err');
  try {
    const c = await api(`/api/admin/history/${encodeURIComponent(DRAFT.name)}/commit`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ branch, message, draft: DRAFT, create_if_missing: true }),
    });
    closeHistoryModal();
    HIST_STATE.pack = DRAFT.name;
    HIST_STATE.ref = branch;
    toast(`Committed ${c.short_id} on '${branch}'`, 'ok');
  } catch (err) {
    toast('Commit failed: ' + err.message, 'err');
  }
}
