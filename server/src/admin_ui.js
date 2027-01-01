let ME = null;
let STATUS = null;
let PENDING_FILE = null;

function applyTheme(theme) {
  if (theme === 'light' || theme === 'dark') {
    document.documentElement.setAttribute('data-theme', theme);
  }
  const isLight = document.documentElement.getAttribute('data-theme') === 'light';
  const sun = document.getElementById('themeIconSun');
  const moon = document.getElementById('themeIconMoon');
  const btn = document.getElementById('themeToggleBtn');
  if (sun) sun.style.display = isLight ? 'none' : '';
  if (moon) moon.style.display = isLight ? '' : 'none';
  if (btn) btn.title = isLight ? 'Switch to dark theme' : 'Switch to light theme';
}
function toggleTheme() {
  const next = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
  try { localStorage.setItem('packsync_theme', next); } catch {}
  applyTheme(next);
}
(function initTheme() {
  let saved = null;
  try { saved = localStorage.getItem('packsync_theme'); } catch {}
  applyTheme(saved === 'light' ? 'light' : 'dark');
})();

function closeAccountMenu() {
  const menu = document.getElementById('accountMenu');
  const btn = document.getElementById('accountMenuBtn');
  if (menu) menu.classList.remove('open');
  if (btn) btn.setAttribute('aria-expanded', 'false');
}
function toggleAccountMenu() {
  const menu = document.getElementById('accountMenu');
  const btn = document.getElementById('accountMenuBtn');
  if (!menu) return;
  const open = menu.classList.toggle('open');
  if (btn) btn.setAttribute('aria-expanded', String(open));
}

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
  const targetBtn = e.target.closest('[data-copy-target]');
  if (targetBtn) {
    const srcEl = document.getElementById(targetBtn.dataset.copyTarget);
    if (srcEl) copyText(srcEl.textContent || '', targetBtn.dataset.copyLabel || 'Copied to clipboard', targetBtn);
    return;
  }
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

const VALID_TABS = new Set(['packs', 'builder', 'publish', 'tokens', 'keys', 'storage']);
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
    showNext(prevTab !== null && curPanel !== nextPanel);
  }

  if (ME) {
    if (tab === 'tokens') loadTokens();
    if (tab === 'storage') loadAudit();
    if (tab === 'builder') initBuilder();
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
  const av = document.getElementById('userAvatar');
  if (av && ME.user) av.textContent = String(ME.user).trim().charAt(0).toUpperCase() || '?';
  if (ME.bound_key_id) {
    const bp = document.getElementById('keyBindPill');
    const sec = document.getElementById('keyBindSection');
    const div = document.getElementById('keyBindDivider');
    if (sec) sec.style.display = '';
    if (div) div.style.display = '';
    bp.style.display = 'inline-flex';
    bp.textContent = ME.bound_key_id.slice(0, 16) + '…';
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
      const lbl = btn.querySelector('[data-dl-cli-label]');
      if (lbl) lbl.textContent = label;
      else btn.textContent = label;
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
            <button class="btn sm primary" data-action="edit-live-pack" data-pack="${esc(p.name)}">Edit Pack</button>
            <button class="btn sm danger" data-action="export-unpublish-pack" data-pack="${esc(p.name)}">Unpublish</button>
          </div>
        </div>
        ${matchedFilesHtml}
        <div class="table-wrap">
          <table class="resp-table">
            <thead><tr><th>Variant</th><th>Revision</th><th>Signed By</th><th>Files / Size</th><th>Actions</th></tr></thead>
            <tbody>
              ${p.variants.map(v => `
                <tr>
                  <td data-label="Variant"><b>${esc(v.variant)}</b></td>
                  <td data-label="Revision"><span class="pill">rev ${v.revision}</span>${v.expires ? ` <span class="pill warn" title="Expires ${esc(v.expires)}">exp</span>` : ''}</td>
                  <td data-label="Signed By" class="nowrap">${v.signer_label ? `<b>${esc(v.signer_label)}</b> ` : ''}${v.signer_key_id ? `<button type="button" class="key-chip" title="${esc(v.signer_key_id)} (click to copy)" data-copy="${esc(v.signer_key_id)}" data-copy-label="Copied Key ID ${esc(v.signer_key_id.slice(0,12))}…">${esc(v.signer_key_id.slice(0,12))}…</button>` : '<span class="muted">—</span>'}</td>
                  <td data-label="Files / Size" class="muted nowrap">${v.files} files · ${fmtBytes(v.bytes)}</td>
                  <td data-label="Actions" class="cell-stack">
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
  const pinBits = [];
  if (data.manifest.min_keys_revision != null) pinBits.push(`Min Keys Rev: <b>${esc(data.manifest.min_keys_revision)}</b>`);
  if (data.manifest.min_client_revision != null) pinBits.push(`Min Client Rev: <b>${esc(data.manifest.min_client_revision)}</b>`);
  document.getElementById('modalBody').innerHTML = `
    <p class="muted">
      Signed by <b>${esc(data.signer_label || data.signer_key_id)}</b> (<code>${esc(data.signer_key_id)}</code>) ·
      Generated: ${esc(data.manifest.generated)}
      ${data.manifest.expires ? ` · Expires: <b>${esc(data.manifest.expires)}</b>` : ' · No expiry'}
      ${pinBits.length ? ' · ' + pinBits.join(' · ') : ''}
    </p>
    <div class="table-wrap">
      <table class="resp-table">
        <thead><tr><th>Path</th><th>Size</th><th>SHA-256</th></tr></thead>
        <tbody>
          ${data.manifest.files.map(f => `
            <tr>
              <td data-label="Path" class="cell-stack"><code>${esc(f.path)}</code>${f.disabled ? ' <span class="pill warn">disabled by default</span>' : ''}</td>
              <td data-label="Size" class="nowrap muted">${fmtBytes(f.size)}</td>
              <td data-label="SHA-256" class="nowrap"><button type="button" class="key-chip" title="${esc(f.sha256)} (click to copy)" data-copy="${esc(f.sha256)}" data-copy-label="Copied SHA-256">${esc(f.sha256.slice(0, 16))}…</button></td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    </div>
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
      ${p.variants.map(v => {
        const pinsHtml = renderVariantPinPills(v);
        const warnHtml = renderVariantWarningsAlert(v);
        return `
        <div class="card-inset">
          <div class="card-head" style="margin-bottom:0.4rem">
            <span><b>${esc(v.pack)} / ${esc(v.variant)}</b>${pinsHtml ? ' ' + pinsHtml : ''}</span>
            <span>rev ${v.old_revision} &rarr; <b>rev ${v.new_revision}</b> · ${v.file_count} files (${fmtBytes(v.total_bytes)})</span>
          </div>
          ${warnHtml}
          ${renderDiffFileList(classifyVariantDiff(v.added, v.updated, v.removed), 'No file changes (metadata/revision bump only)', v.disabled_states, v.url_changes)}
        </div>
      `;
      }).join('')}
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
          <table class="resp-table">
            <thead><tr><th>ID</th><th>Label</th><th>Scope</th><th>Created</th><th>Expires</th><th>Last Used</th><th></th></tr></thead>
            <tbody>
              ${list.map(t => `
                <tr>
                  <td data-label="ID" class="nowrap"><code>${esc(t.id)}</code></td>
                  <td data-label="Label"><b>${esc(t.label)}</b></td>
                  <td data-label="Scope" class="nowrap"><span class="pill ${t.scope === 'trust-admin' ? 'warn' : (t.scope === 'client-release' ? 'accent' : 'ok')}">${esc(t.scope || 'pack-publish')}</span></td>
                  <td data-label="Created" class="muted nowrap" title="${esc(t.created_at)}">${esc(fmtTime(t.created_at))}</td>
                  <td data-label="Expires" class="muted nowrap" title="${esc(t.expires_at)}">${esc(fmtTime(t.expires_at))}</td>
                  <td data-label="Last Used" class="muted nowrap" title="${esc(t.last_used_at || '')}">${t.last_used_at ? esc(fmtTime(t.last_used_at)) : 'Never'}</td>
                  <td data-label="Action" class="nowrap"><button class="btn sm danger" data-action="revoke-token" data-token-id="${esc(t.id)}">Revoke</button></td>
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
      <table class="resp-table">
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
                <td data-label="ID" class="nowrap"><code>${esc(t.id)}</code></td>
                ${showUserCol ? `<td data-label="User" class="nowrap"><b>${esc(t.user)}</b></td>` : ''}
                <td data-label="Label"><b>${esc(t.label)}</b></td>
                <td data-label="Scope" class="nowrap"><span class="pill">${esc(t.scope || 'pack-publish')}</span></td>
                <td data-label="Status" class="nowrap"><span class="pill ${isRevoked ? 'err' : 'warn'} nowrap">${isRevoked ? 'Revoked' : 'Expired'}</span></td>
                <td data-label="Created" class="muted nowrap" title="${esc(t.created_at)}">${esc(fmtTime(t.created_at))}</td>
                <td data-label="Ended At" class="muted nowrap" title="${esc(endedTitle)}">${esc(fmtTime(endedIso))}</td>
                <td data-label="Last Used" class="muted nowrap" title="${esc(t.last_used_at || '')}">${t.last_used_at ? esc(fmtTime(t.last_used_at)) : 'Never'}</td>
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
      out.innerHTML = `<div class="alert ok"><b>VERIFY OK:</b> ${r.blobs_verified} blob(s), ${r.manifests_verified} manifest(s), all Ed25519 + ML-DSA-87 signatures valid.</div>`;
    } else {
      out.innerHTML = `<div class="alert err"><b>VERIFY FAILED (${r.errors.length} error(s)):</b><ul>${r.errors.map(e => `<li>${esc(e)}</li>`).join('')}</ul></div>`;
    }
  } catch (err) {
    out.innerHTML = `<div class="alert err">${esc(err.message)}</div>`;
  }
}

async function runGc(dryRun) {
  const grace_secs = parseInt(document.getElementById('gcGrace').value, 10) || 86400;
  const out = document.getElementById('gcOut');
  try {
    const r = await api('/api/admin/gc', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ grace_secs, dry_run: dryRun }),
    });
    out.innerHTML = `<div class="alert ${dryRun ? 'info' : 'ok'}">
      <b>${dryRun ? 'GC Dry Run' : 'GC Complete'}:</b>
      ${r.deleted_blobs.length} blob(s) ${dryRun ? 'eligible' : 'deleted'} (${fmtBytes(r.freed_bytes)}),
      ${r.newly_marked} newly unreferenced, ${r.waiting_in_grace} within ${r.grace_secs}s grace period.
    </div>`;
    if (!dryRun) refreshStatus();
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

  const remMeta = removed.map((p, i) => ({ idx: i, ...splitFilePath(p), matched: false, caseOnly: false }));
  const addMeta = added.map((p, i) => ({ idx: i, ...splitFilePath(p), matched: false, caseOnly: false }));
  const replaced = [];

  // Pass 0: pair exact case-only path renames first (matching computeFileListDiff and Rust
  // compute_preview_url_changes) so simultaneous same-stem updates cannot steal them.
  const addByLower = new Map();
  for (const a of addMeta) {
    const kl = a.path.toLowerCase();
    if (!addByLower.has(kl)) addByLower.set(kl, a);
  }
  for (const r of remMeta) {
    const a = addByLower.get(r.path.toLowerCase());
    if (a && !a.matched) {
      r.matched = true;
      r.caseOnly = true;
      a.matched = true;
      a.caseOnly = true;
      replaced.push({ from: r.path, to: a.path });
    }
  }

  // Pass 1: match by same directory, same extension, and normalized stem
  for (const r of remMeta) {
    if (r.matched) continue;
    let best = null;
    let bestScore = -1;
    for (const a of addMeta) {
      if (a.matched) continue;
      if (a.dir.toLowerCase() !== r.dir.toLowerCase() || a.ext !== r.ext) continue;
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

  // Pass 2: pure 1-for-1 non-case-only same-directory/extension swap (matching computeFileListDiff)
  const totalRemByDir = new Map();
  const totalAddByDir = new Map();
  for (const r of remMeta) {
    if (r.caseOnly) continue;
    const key = r.dir.toLowerCase() + '|' + r.ext;
    totalRemByDir.set(key, (totalRemByDir.get(key) || 0) + 1);
  }
  for (const a of addMeta) {
    if (a.caseOnly) continue;
    const key = a.dir.toLowerCase() + '|' + a.ext;
    totalAddByDir.set(key, (totalAddByDir.get(key) || 0) + 1);
  }
  for (const r of remMeta) {
    if (r.matched) continue;
    const key = r.dir.toLowerCase() + '|' + r.ext;
    if (totalRemByDir.get(key) === 1 && totalAddByDir.get(key) === 1) {
      const a = addMeta.find(x => !x.matched && (x.dir.toLowerCase() + '|' + x.ext) === key);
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

function renderVariantPinPills(v, changesOnly = false) {
  if (!v || typeof v !== 'object') return '';
  const pinBits = [];
  const oldK = v.old_min_keys_revision ?? null;
  const newK = v.min_keys_revision ?? null;
  if (oldK !== null || newK !== null) {
    const changed = oldK !== newK;
    if (!changesOnly || changed) {
      const lbl = changed
        ? `Min Keys Rev: ${esc(oldK ?? '(none)')} &rarr; ${esc(newK ?? '(none)')}`
        : `Min Keys Rev: ${esc(newK)}`;
      const downgraded = oldK !== null && (newK === null || newK < oldK);
      pinBits.push(`<span class="pill ${downgraded ? 'err' : (changed ? 'warn' : '')}">${lbl}</span>`);
    }
  }
  const oldC = v.old_min_client_revision ?? null;
  const newC = v.min_client_revision ?? null;
  if (oldC !== null || newC !== null) {
    const changed = oldC !== newC;
    if (!changesOnly || changed) {
      const lbl = changed
        ? `Min Client Rev: ${esc(oldC ?? '(none)')} &rarr; ${esc(newC ?? '(none)')}`
        : `Min Client Rev: ${esc(newC)}`;
      const downgraded = oldC !== null && (newC === null || newC < oldC);
      pinBits.push(`<span class="pill ${downgraded ? 'err' : (changed ? 'warn' : '')}">${lbl}</span>`);
    }
  }
  return pinBits.join(' ');
}

function renderVariantAuditTableBadges(v) {
  if (!v || typeof v !== 'object') return '';
  const bits = [];
  const pinChanges = renderVariantPinPills(v, true);
  if (pinChanges) bits.push(pinChanges);
  if (Array.isArray(v.warnings) && v.warnings.length) {
    const hasDowngrade = v.warnings.some(w => /lowered\/removed|weakened/i.test(String(w)));
    bits.push(`<span class="pill ${hasDowngrade ? 'err' : 'warn'}" title="${esc(v.warnings.join('\n'))}">${v.warnings.length} warning${v.warnings.length === 1 ? '' : 's'}</span>`);
  }
  return bits.length ? ' ' + bits.join(' ') : '';
}

function renderVariantWarningsAlert(v) {
  if (!v || !Array.isArray(v.warnings) || !v.warnings.length) return '';
  const hasDowngrade = v.warnings.some(w => /lowered\/removed|weakened/i.test(String(w)));
  return `<div class="alert ${hasDowngrade ? 'err' : 'warn'}" style="margin:0.45rem 0"><b>Warnings:</b><ul style="margin:0.25rem 0 0 1.1rem">${v.warnings.map(w => `<li>${esc(w)}</li>`).join('')}</ul></div>`;
}

function renderExportWarningsAlert(warnings) {
  if (!Array.isArray(warnings) || !warnings.length) return '';
  const hasSevere = warnings.some(w => /lowered\/removed|weakened|is not client-only|depends on /i.test(String(w)));
  return `<div class="alert ${hasSevere ? 'err' : 'warn'}"><b>Warnings:</b><ul style="margin:0.25rem 0 0 1.1rem">${warnings.map(w => `<li>${esc(w)}</li>`).join('')}</ul></div>`;
}

function formatDisabledStateBadge(tag) {
  if (tag === 'enabled->disabled') return ' <span class="pill warn">enabled &rarr; disabled by default</span>';
  if (tag === 'disabled->enabled') return ' <span class="pill warn">disabled &rarr; enabled by default</span>';
  if (tag === 'disabled') return ' <span class="pill warn">disabled by default</span>';
  if (tag === 'was-disabled') return ' <span class="pill">was disabled by default</span>';
  return '';
}

function formatReplacedLineHtml(pair, disabledStates = null, urlChanges = null) {
  const f = splitFilePath(pair.from);
  const t = splitFilePath(pair.to);
  let stateBadge = '';
  if (disabledStates && typeof disabledStates === 'object') {
    const oldDis = disabledStates[pair.from] === 'was-disabled';
    const newDis = disabledStates[pair.to] === 'disabled';
    if (oldDis !== newDis) {
      stateBadge = formatDisabledStateBadge(newDis ? 'enabled->disabled' : 'disabled->enabled');
    } else if (newDis) {
      stateBadge = formatDisabledStateBadge('disabled');
    }
  }
  const urlBadge = (urlChanges && typeof urlChanges === 'object') ? formatUrlChangeBadge(urlChanges[pair.to]) : '';
  if (f.dir && f.dir === t.dir) {
    return `<div class="diff-rep">&#8644; <span class="muted">${esc(f.dir)}</span><span class="diff-old">${esc(f.name)}</span><span class="diff-arrow">&rarr;</span><span class="diff-new">${esc(t.name)}</span>${stateBadge}${urlBadge}</div>`;
  }
  return `<div class="diff-rep">&#8644; <span class="diff-old">${esc(pair.from)}</span><span class="diff-arrow">&rarr;</span><span class="diff-new">${esc(pair.to)}</span>${stateBadge}${urlBadge}</div>`;
}

function formatUrlChangeBadge(pair) {
  if (!Array.isArray(pair) || pair.length !== 2) return '';
  return ` <span class="pill" title="${esc(String(pair[0]) + ' → ' + String(pair[1]))}">source URL changed</span>`;
}

function renderDiffFileList(diff, emptyMsg = 'No file changes', disabledStates = null, urlChanges = null) {
  const states = (disabledStates && typeof disabledStates === 'object') ? disabledStates : null;
  const urls = (urlChanges && typeof urlChanges === 'object') ? urlChanges : null;
  const items = [];
  for (const r of diff.replaced) items.push(formatReplacedLineHtml(r, states, urls));
  for (const x of diff.added) {
    const badge = states ? formatDisabledStateBadge(states[x]) : '';
    const urlBadge = urls ? formatUrlChangeBadge(urls[x]) : '';
    items.push(`<div class="diff-add">+ ${esc(x)}${badge}${urlBadge}</div>`);
  }
  for (const x of diff.updated) {
    const badge = states ? formatDisabledStateBadge(states[x]) : '';
    const urlBadge = urls ? formatUrlChangeBadge(urls[x]) : '';
    items.push(`<div class="diff-upd">~ ${esc(x)}${badge}${urlBadge}</div>`);
  }
  for (const x of diff.removed) {
    const badge = states ? formatDisabledStateBadge(states[x]) : '';
    items.push(`<div class="diff-rem">- ${esc(x)}${badge}</div>`);
  }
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
        lines.push(`<div class="audit-line"><b>${esc(pname)}/${esc(vname)}</b> <span class="muted">rev ${esc(v.revision)} · ${esc(v.files)} files</span> · ${renderDiffSummaryBadges(diff)}${renderVariantAuditTableBadges(v)}</div>`);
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
      lines.push(`<div class="audit-line"><b>${esc(v.pack)}/${esc(v.variant)}</b> <span class="muted">rev ${esc(v.old_revision)} &rarr; ${esc(v.new_revision)} · ${esc(v.file_count)} files</span> · ${renderDiffSummaryBadges(diff)}${renderVariantAuditTableBadges(v)}</div>`);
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
            const pinsHtml = renderVariantPinPills(v);
            const warnHtml = renderVariantWarningsAlert(v);
            return `
              <div class="card-inset">
                <div class="card-head" style="margin-bottom:0.45rem">
                  <div>
                    <b>${esc(v.pack)} / ${esc(v.variant)}</b>${pinsHtml ? ' ' + pinsHtml : ''}
                    <div class="muted" style="font-size:0.8rem">${metaBits}</div>
                    ${v.signer_key_id ? `<div class="muted" style="font-size:0.78rem;margin-top:0.2rem">Signed by ${signerName ? `<b>${esc(signerName)}</b> ` : ''}<button type="button" class="key-chip" data-copy="${esc(v.signer_key_id)}" data-copy-label="Copied Key ID">${esc(v.signer_key_id.slice(0, 12))}…</button></div>` : ''}
                  </div>
                  <div>${renderDiffSummaryBadges(diff)}</div>
                </div>
                ${warnHtml}
                ${renderDiffFileList(diff, 'No file changes (metadata/revision bump only)', v.disabled_states, v.url_changes)}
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
        const pinsHtml = renderVariantPinPills(v);
        const warnHtml = renderVariantWarningsAlert(v);
        packCards.push(`
          <div class="card-inset">
            <div class="card-head" style="margin-bottom:0.45rem">
              <div>
                <b>${esc(pname)} / ${esc(vname)}</b>${pinsHtml ? ' ' + pinsHtml : ''}
                <span class="muted" style="margin-left:0.45rem;font-size:0.82rem">rev ${esc(v.revision)} · ${esc(v.files)} files</span>
              </div>
              <div>${renderDiffSummaryBadges(diff)}</div>
            </div>
            ${warnHtml}
            ${renderDiffFileList(diff, 'No file changes (metadata/revision bump only)', v.disabled_states, v.url_changes)}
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
      <table class="resp-table">
        <thead><tr><th>Time</th><th>User</th><th>Action</th><th>Key ID(s)</th><th>Details</th></tr></thead>
        <tbody>
          ${entries.map((e, idx) => {
            const rawJson = JSON.stringify(e, null, 2);
            const ekey = auditEntryKey(e);
            const isOpen = openKeys.has(ekey);
            return `
              <tr>
                <td data-label="Time" class="muted nowrap" title="${esc(e.timestamp)}">${esc(fmtTime(e.timestamp))}</td>
                <td data-label="User" class="nowrap"><b>${esc(e.user)}</b></td>
                <td data-label="Action" class="nowrap"><span class="pill accent nowrap">${esc(e.action)}</span></td>
                <td data-label="Key ID(s)" class="nowrap">${(e.key_ids || []).length ? (e.key_ids || []).map(k =>
                  `<button type="button" class="key-chip" title="${esc(k)} (click to copy)" data-copy="${esc(k)}" data-copy-label="Copied full Key ID">${esc(k.slice(0,12))}…</button>`
                ).join(' ') : '<span class="muted">—</span>'}</td>
                <td data-label="Details" class="cell-stack">${renderAuditDetails(e, idx).replace('>View raw<', isOpen ? '>Hide raw<' : '>View raw<')}</td>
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
    if (ch === '*' && norm[i + 1] === '*') {
      const atSegStart = i === 0 || norm[i - 1] === '/';
      if (atSegStart && norm[i + 2] === '/') {
        re += '(?:[^/]+/)*';
        i += 2;
        while (norm[i + 1] === '*' && norm[i + 2] === '*' && norm[i + 3] === '/') {
          i += 3;
        }
      } else {
        re += '.*';
        i += 1;
        while (norm[i + 1] === '*') i += 1;
      }
    } else if (ch === '*') {
      re += '[^/]*';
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
  const p = String(pattern || '');
  if (!p) return false;
  const target = String(relPath || '').toLowerCase();
  if (p.toLowerCase() === target) return true;
  try { return globToRegExp(p).test(target); } catch { return false; }
}

function isModJarPath(p) {
  const l = String(p || '').toLowerCase();
  return l.startsWith('mods/') && l.endsWith('.jar');
}

function resolveDraftVariantFiles(draft, vn) {
  if (!draft || !draft.variants || !draft.variants[vn]) return new Map();
  const disableExcludedMods = Boolean(draft.variants[vn].disable_excluded_mods);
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
    map.set(f.path.toLowerCase(), { ...f, disabled: false });
  }
  const allExcludes = [];
  for (const v of chain) {
    for (const pat of (v.exclude || [])) allExcludes.push(pat);
  }
  if (allExcludes.length) {
    for (const [k, f] of Array.from(map.entries())) {
      if (allExcludes.some(pat => globMatchesPath(pat, f.path))) {
        if (disableExcludedMods && isModJarPath(f.path)) {
          map.set(k, { ...f, disabled: true });
        } else {
          map.delete(k);
        }
      }
    }
  }
  for (const v of chain) {
    for (const ov of (v.overlays || [])) {
      map.set(ov.path.toLowerCase(), { ...ov, disabled: Boolean(ov.disabled) });
    }
  }
  return map;
}

function normalizedDraftFileUrl(f) {
  const u = f && typeof f.url === 'string' ? f.url.trim() : '';
  return u || null;
}

function draftFileUrlSourceOrigin(url) {
  if (!url) return 'local';
  try {
    return new URL(url).origin.toLowerCase();
  } catch {
    return url;
  }
}

function buildReplacedDiffItem(oldF, newF) {
  const shaChanged = (oldF.sha256 || '') !== (newF.sha256 || '');
  const oldUrl = normalizedDraftFileUrl(oldF);
  const newUrl = normalizedDraftFileUrl(newF);
  const urlChanged = !shaChanged
    ? oldUrl !== newUrl
    : draftFileUrlSourceOrigin(oldUrl) !== draftFileUrlSourceOrigin(newUrl);
  return {
    from: oldF.path,
    to: newF.path,
    oldSize: oldF.size || 0,
    newSize: newF.size || 0,
    shaChanged,
    urlChanged,
    oldUrl,
    newUrl,
    oldDisabled: Boolean(oldF.disabled),
    newDisabled: Boolean(newF.disabled),
    file: newF,
  };
}

function computeFileListDiff(oldFiles, newFiles) {
  const oldMap = new Map();
  for (const f of (oldFiles || [])) oldMap.set(f.path.toLowerCase(), f);
  const newMap = new Map();
  for (const f of (newFiles || [])) newMap.set(f.path.toLowerCase(), f);

  const rawAdded = [];
  const rawRemoved = [];
  const updated = [];
  const replaced = [];

  for (const [k, nf] of newMap.entries()) {
    const of = oldMap.get(k);
    if (!of) {
      rawAdded.push(nf);
    } else if (of.path !== nf.path) {
      replaced.push(buildReplacedDiffItem(of, nf));
    } else {
      const shaChanged = (of.sha256 || '') !== (nf.sha256 || '');
      const disChanged = Boolean(of.disabled) !== Boolean(nf.disabled);
      const oldUrl = normalizedDraftFileUrl(of);
      const newUrl = normalizedDraftFileUrl(nf);
      const urlChanged = !shaChanged
        ? oldUrl !== newUrl
        : draftFileUrlSourceOrigin(oldUrl) !== draftFileUrlSourceOrigin(newUrl);
      if (shaChanged || disChanged || urlChanged) {
        updated.push({
          path: nf.path,
          oldSize: of.size || 0,
          newSize: nf.size || 0,
          shaChanged,
          urlChanged,
          oldUrl,
          newUrl,
          oldDisabled: Boolean(of.disabled),
          newDisabled: Boolean(nf.disabled),
          file: nf,
        });
      }
    }
  }
  for (const [k, of] of oldMap.entries()) {
    if (!newMap.has(k)) rawRemoved.push(of);
  }

  // Match replacements by Modrinth project_id first when available
  const matchedRem = new Set();
  const matchedAdd = new Set();
  for (let ri = 0; ri < rawRemoved.length; ri++) {
    const rf = rawRemoved[ri];
    if (!rf.modrinth_project_id) continue;
    const ai = rawAdded.findIndex((af, idx) =>
      !matchedAdd.has(idx) && af.modrinth_project_id && af.modrinth_project_id === rf.modrinth_project_id
    );
    if (ai >= 0) {
      matchedRem.add(ri);
      matchedAdd.add(ai);
      replaced.push(buildReplacedDiffItem(rf, rawAdded[ai]));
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
      if (a.dir.toLowerCase() !== r.dir.toLowerCase() || a.ext !== r.ext || a.stem !== r.stem) continue;
      if (r.f.modrinth_project_id && a.f.modrinth_project_id && r.f.modrinth_project_id !== a.f.modrinth_project_id) continue;
      const score = commonPrefixLen(r.base.toLowerCase(), a.base.toLowerCase());
      if (score > bestScore) { bestScore = score; best = a; }
    }
    if (best) {
      r.matched = true;
      best.matched = true;
      replaced.push(buildReplacedDiffItem(r.f, best.f));
    }
  }

  // Pass 2: pure 1-for-1 same-directory/extension swap only when total raw removed & added in that dir+ext are both 1
  const totalRemByDir = new Map();
  const totalAddByDir = new Map();
  for (const r of remMeta) { const k = r.dir.toLowerCase() + '|' + r.ext; totalRemByDir.set(k, (totalRemByDir.get(k) || 0) + 1); }
  for (const a of addMeta) { const k = a.dir.toLowerCase() + '|' + a.ext; totalAddByDir.set(k, (totalAddByDir.get(k) || 0) + 1); }
  for (const r of remMeta) {
    if (r.matched) continue;
    const k = r.dir.toLowerCase() + '|' + r.ext;
    if (totalRemByDir.get(k) === 1 && totalAddByDir.get(k) === 1) {
      const a = addMeta.find(x => !x.matched && (x.dir.toLowerCase() + '|' + x.ext) === k);
      if (a && !(r.f.modrinth_project_id && a.f.modrinth_project_id && r.f.modrinth_project_id !== a.f.modrinth_project_id)) {
        r.matched = true;
        a.matched = true;
        replaced.push(buildReplacedDiffItem(r.f, a.f));
      }
    }
  }

  replaced.sort((a, b) => a.to.localeCompare(b.to));
  const added = addMeta.filter(a => !a.matched).map(a => ({ path: a.path, size: a.f.size || 0, disabled: Boolean(a.f.disabled), file: a.f }))
    .sort((a, b) => a.path.localeCompare(b.path));
  const removed = remMeta.filter(r => !r.matched).map(r => ({ path: r.path, size: r.f.size || 0, disabled: Boolean(r.f.disabled), file: r.f }))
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
  const base = baseline || { name: '', minecraft: null, loader: null, description: null, clean: [], expires_days: null, min_client_revision: null, files: [], variants: {} };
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
    checkMeta('Min Client Rev', base.min_client_revision != null ? base.min_client_revision : '', current.min_client_revision != null ? current.min_client_revision : '');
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
    const oldDisEx = hadVar ? Boolean(base.variants[vn].disable_excluded_mods) : false;
    const newDisEx = hasVar ? Boolean(current.variants[vn].disable_excluded_mods) : false;
    const changed = !hadVar || !hasVar || oldExt !== newExt || oldDisEx !== newDisEx ||
      vdiff.added.length || vdiff.replaced.length || vdiff.updated.length || vdiff.removed.length;
    if (changed) {
      variantDiffs.push({
        name: vn,
        status: !hadVar ? 'added' : (!hasVar ? 'removed' : 'modified'),
        extendsChanged: hadVar && hasVar && oldExt !== newExt ? { from: oldExt || '(none)', to: newExt || '(none)' } : null,
        disableExcludedChanged: hadVar && hasVar && oldDisEx !== newDisEx ? { from: oldDisEx, to: newDisEx } : null,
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
    const stateBadge = Boolean(r.oldDisabled) !== Boolean(r.newDisabled)
      ? ` <span class="pill warn">${r.newDisabled ? 'enabled &rarr; disabled by default' : 'disabled &rarr; enabled by default'}</span>`
      : (r.newDisabled ? ' <span class="pill warn">disabled by default</span>' : '');
    const urlBadge = r.urlChanged
      ? ` <span class="pill" title="${esc((r.oldUrl || 'local blob') + ' → ' + (r.newUrl || 'local blob'))}">source URL changed</span>`
      : '';
    if (f.dir && f.dir === t.dir) {
      items.push(`<div class="diff-rep">&#8644; <span class="muted">${esc(f.dir)}</span><span class="diff-old">${esc(f.name)}</span><span class="diff-arrow">&rarr;</span><span class="diff-new">${esc(t.name)}</span>${sz}${stateBadge}${urlBadge}</div>`);
    } else {
      items.push(`<div class="diff-rep">&#8644; <span class="diff-old">${esc(r.from)}</span><span class="diff-arrow">&rarr;</span><span class="diff-new">${esc(r.to)}</span>${sz}${stateBadge}${urlBadge}</div>`);
    }
  }
  for (const x of diff.added) {
    const disBadge = (x.disabled || (x.file && x.file.disabled)) ? ' <span class="pill warn">disabled by default</span>' : '';
    items.push(`<div class="diff-add">+ ${esc(x.path)}${x.size ? ` <span class="muted">(${fmtBytes(x.size)})</span>` : ''}${disBadge}</div>`);
  }
  for (const x of diff.updated) {
    const stateNote = x.oldDisabled !== x.newDisabled
      ? ` <span class="pill warn">${x.newDisabled ? 'enabled &rarr; disabled by default' : 'disabled &rarr; enabled by default'}</span>`
      : (x.newDisabled ? ' <span class="pill warn">disabled by default</span>' : '');
    const urlNote = x.urlChanged
      ? ` <span class="pill" title="${esc((x.oldUrl || 'local blob') + ' → ' + (x.newUrl || 'local blob'))}">source URL changed</span>`
      : '';
    const sizeNote = x.shaChanged || x.oldSize !== x.newSize || (!stateNote && !urlNote)
      ? ` <span class="muted">(${fmtBytes(x.oldSize)} &rarr; ${fmtBytes(x.newSize)})</span>`
      : '';
    items.push(`<div class="diff-upd">~ ${esc(x.path)}${sizeNote}${stateNote}${urlNote}</div>`);
  }
  for (const x of diff.removed) {
    const disBadge = (x.disabled || (x.file && x.file.disabled)) ? ' <span class="pill">was disabled by default</span>' : '';
    items.push(`<div class="diff-rem">- ${esc(x.path)}${x.size ? ` <span class="muted">(${fmtBytes(x.size)})</span>` : ''}${disBadge}</div>`);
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
  for (const x of diff.updated) out.set(x.path.toLowerCase(), {
    kind: 'updated',
    label: 'UPDATED',
    cls: 'warn',
    title: x.urlChanged
      ? (!x.shaChanged
        ? `Source URL: ${x.oldUrl || 'local blob'} → ${x.newUrl || 'local blob'}`
        : `${fmtBytes(x.oldSize)} → ${fmtBytes(x.newSize)} (Source URL: ${x.oldUrl || 'local blob'} → ${x.newUrl || 'local blob'})`)
      : `${fmtBytes(x.oldSize)} → ${fmtBytes(x.newSize)}`,
  });
  for (const r of diff.replaced) out.set(r.to.toLowerCase(), {
    kind: 'replaced',
    label: 'REPLACED',
    cls: 'rep',
    title: r.urlChanged
      ? `Replaces ${r.from} (Source URL: ${r.oldUrl || 'local blob'} → ${r.newUrl || 'local blob'})`
      : `Replaces ${r.from}`,
  });
  return out;
}

function renderDraftDiff() {
  const card = document.getElementById('builderDiffCard');
  const dirtyBadge = document.getElementById('builderDirtyBadge');
  if (!card) return;
  if (!DRAFT) {
    card.style.display = 'none';
    if (dirtyBadge) dirtyBadge.style.display = 'none';
    return;
  }
  if (dirtyBadge) {
    const savedDiff = SAVED_DRAFT_SNAPSHOT ? computeDraftDiff(SAVED_DRAFT_SNAPSHOT, DRAFT).totalChanges : 0;
    dirtyBadge.style.display = savedDiff > 0 ? 'inline-flex' : 'none';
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
              <div class="diff-subcard">
                <div class="diff-section-head" style="margin-bottom:0.3rem">
                  <span>
                    <b>${esc(vd.name)}</b>
                    ${vd.status === 'added' ? ' <span class="pill ok">NEW VARIANT</span>' : (vd.status === 'removed' ? ' <span class="pill err">REMOVED VARIANT</span>' : '')}
                    ${vd.extendsChanged ? ` <span class="muted">extends: <span class="diff-old">${esc(vd.extendsChanged.from)}</span> &rarr; <span class="diff-new">${esc(vd.extendsChanged.to)}</span></span>` : ''}
                    ${vd.disableExcludedChanged ? ` <span class="pill warn">keep excluded as .disabled: ${vd.disableExcludedChanged.to ? 'ON' : 'OFF'}</span>` : ''}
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
    min_client_revision: null,
    files: [],
    variants: { full: { extends: null, exclude: [], overlays: [], clean: null, disable_excluded_mods: false } },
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
      DRAFT.variants = { full: { extends: null, exclude: [], overlays: [], clean: null, disable_excluded_mods: false } };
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
      DRAFT.variants = { full: { extends: null, exclude: [], overlays: [], clean: null, disable_excluded_mods: false } };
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
  const expEl = document.getElementById('bExpDays');
  const expParsed = parseOptionalPositiveIntInput(expEl, 3650);
  setNumericInputValidity(expEl, expParsed.ok, 'Expiry Days must be a positive whole number (1–3650)');
  if (expParsed.ok) DRAFT.expires_days = expParsed.value;
  const mcrEl = document.getElementById('bMinClientRev');
  const mcrParsed = parseOptionalPositiveIntInput(mcrEl);
  setNumericInputValidity(mcrEl, mcrParsed.ok, 'Min Client Rev must be a positive whole number (>= 1)');
  if (mcrParsed.ok) DRAFT.min_client_revision = mcrParsed.value;
}

function setNumericInputValidity(el, ok, msg) {
  if (!el) return;
  el.classList.toggle('input-invalid', !ok);
  if (typeof el.setCustomValidity === 'function') {
    el.setCustomValidity(ok ? '' : msg);
  }
}

function parseOptionalPositiveIntInput(el, max = Number.MAX_SAFE_INTEGER) {
  if (!el) return { ok: true, value: null };
  if (el.validity && el.validity.badInput) return { ok: false, value: null };
  const raw = String(el.value || '').trim();
  if (!raw) return { ok: true, value: null };
  if (!/^[1-9]\d*$/.test(raw)) return { ok: false, value: null };
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n < 1 || n > max) return { ok: false, value: null };
  return { ok: true, value: n };
}

async function saveCurrentDraft(silent = false) {
  const expEl = document.getElementById('bExpDays');
  const expCheck = parseOptionalPositiveIntInput(expEl, 3650);
  setNumericInputValidity(expEl, expCheck.ok, 'Expiry Days must be a positive whole number (1–3650)');
  if (!expCheck.ok) {
    toast('Expiry Days must be a positive whole number (1–3650)', 'err');
    return false;
  }
  const mcrEl = document.getElementById('bMinClientRev');
  const mcrCheck = parseOptionalPositiveIntInput(mcrEl);
  setNumericInputValidity(mcrEl, mcrCheck.ok, 'Min Client Rev must be a positive whole number (>= 1)');
  if (!mcrCheck.ok) {
    toast('Min Client Rev must be a positive whole number (>= 1)', 'err');
    return false;
  }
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
    <div class="table-wrap table-scroll">
      <table class="resp-table">
        <thead><tr><th>Path</th><th>Source</th><th>Side</th><th>Size</th><th>SHA-256</th><th></th></tr></thead>
        <tbody>
          ${(() => {
            const diffMap = getCurrentFileDiffStatusMap();
            return indexed.map(({ f, idx }) => {
              const st = diffMap.get(f.path.toLowerCase());
              const badge = st ? ` <span class="pill ${st.cls}"${st.title ? ` title="${esc(st.title)}"` : ''}>${st.label}</span>` : '';
              return `
            <tr>
              <td data-label="Path" class="cell-stack"><code>${esc(f.path)}</code>${badge}${f.title ? ` <span class="muted">(${esc(f.title)})</span>` : ''}</td>
              <td data-label="Source" class="nowrap"><span class="pill ${f.source === 'modrinth' ? 'pq' : 'accent'}">${esc(f.source === 'modrinth' ? 'Modrinth CDN' : 'Local Blob')}</span></td>
              <td data-label="Side" class="nowrap">${f.environment ? `<span class="pill">${esc(f.environment)}</span>` : '<span class="muted">—</span>'}</td>
              <td data-label="Size" class="nowrap muted">${fmtBytes(f.size)}</td>
              <td data-label="SHA-256" class="nowrap"><button type="button" class="key-chip" title="${esc(f.sha256)} (click to copy)" data-copy="${esc(f.sha256)}" data-copy-label="Copied SHA-256">${esc(f.sha256.slice(0,12))}…</button></td>
              <td data-label="Action" class="nowrap"><button class="btn sm danger" data-action="remove-draft-file" data-idx="${idx}">Remove</button></td>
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
  const expEl = document.getElementById('bExpDays');
  expEl.value = DRAFT.expires_days != null ? DRAFT.expires_days : '';
  setNumericInputValidity(expEl, true, '');
  const mcrEl = document.getElementById('bMinClientRev');
  mcrEl.value = DRAFT.min_client_revision != null ? DRAFT.min_client_revision : '';
  setNumericInputValidity(mcrEl, true, '');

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
  const st = getVariantSearchState(vn);

  if (!baseFiles.length) {
    box.innerHTML = '<span class="muted">Add base files first</span>';
    if (meta) meta.textContent = '';
    return;
  }

  const effectiveMap = resolveDraftVariantFiles(DRAFT, vn);
  const effStatus = (pl) => {
    const eff = effectiveMap.get(pl);
    if (!eff) return 'omitted';
    return eff.disabled ? 'disabled' : 'enabled';
  };

  const filtered = baseFiles.filter(f => {
    const pl = f.path.toLowerCase();
    if (st.matchedPaths && !st.matchedPaths.has(pl)) return false;
    if (st.excludedOnly && effStatus(pl) === 'enabled') return false;
    if (st.clientOnly && String(f.environment || '').toLowerCase() !== 'client') return false;
    return true;
  });

  if (meta) {
    let disCount = 0;
    let omCount = 0;
    for (const f of baseFiles) {
      const s = effStatus(f.path.toLowerCase());
      if (s === 'disabled') disCount++;
      else if (s === 'omitted') omCount++;
    }
    const suffix = disCount
      ? `${disCount} disabled by default` + (omCount ? `, ${omCount} excluded` : '')
      : `${omCount} excluded`;
    meta.textContent = (st.q || st.excludedOnly || st.clientOnly)
      ? `Showing ${filtered.length} of ${baseFiles.length} (${suffix})`
      : `${baseFiles.length} files (${suffix})`;
  }

  if (!filtered.length) {
    box.innerHTML = '<span class="muted">No files match the current search/filter.</span>';
    return;
  }

  box.innerHTML = filtered.map(f => {
    const pl = f.path.toLowerCase();
    const ctrl = describeVariantBaseFileControl(DRAFT, vn, f.path);
    const status = effStatus(pl);
    const asDisabled = status === 'disabled';
    const isOmitted = status === 'omitted';
    const cls = asDisabled ? 'disabled-default' : (isOmitted ? 'excluded' : '');
    let title;
    if (ctrl.ownOvIdx >= 0) {
      const ov = (v.overlays || [])[ctrl.ownOvIdx];
      const sameAsBase = ov && ov.sha256 === f.sha256 && ov.path === f.path
        && normalizedDraftFileUrl(ov) === normalizedDraftFileUrl(f);
      title = asDisabled
        ? (sameAsBase && !ctrl.parentOv && !ctrl.ownGlob && !ctrl.parentEx
          ? 'Disabled by default via variant overlay — click to re-enable'
          : 'Disabled by default via variant overlay — edit or remove the overlay below')
        : 'Re-enabled/replaced by a variant overlay — remove the overlay below to revert';
    } else if (ctrl.parentOv) {
      title = asDisabled
        ? `Disabled by default via overlay on parent variant "${ctrl.parentOv.vn}"`
        : `Overridden by an overlay on parent variant "${ctrl.parentOv.vn}"`;
    } else if (asDisabled) {
      title = ctrl.directExIdx >= 0
        ? 'Excluded mod — downloaded as .disabled so players can enable it'
        : (ctrl.ownGlob
          ? `Disabled by default via exclude glob "${ctrl.ownGlob}"`
          : `Disabled by default via parent variant "${ctrl.parentEx ? ctrl.parentEx.vn : ''}"`);
    } else if (isOmitted) {
      title = ctrl.directExIdx >= 0
        ? 'Excluded from this variant'
        : (ctrl.ownGlob
          ? `Excluded via glob "${ctrl.ownGlob}"`
          : `Excluded via parent variant "${ctrl.parentEx ? ctrl.parentEx.vn : ''}"`);
    } else {
      title = 'Included and enabled in this variant';
    }
    const effEntry = effectiveMap.get(pl);
    const displayPath = effEntry ? effEntry.path : f.path;
    return `<button type="button" class="mod-toggle ${cls}" title="${esc(title)}" data-action="toggle-variant-exclude" data-variant="${esc(vn)}" data-path="${esc(f.path)}">${esc(displayPath)}${asDisabled ? '.disabled' : ''}</button>`;
  }).join('');
}

function describeVariantBaseFileControl(draft, vn, filePath) {
  const pl = String(filePath || '').toLowerCase();
  const vars = (draft && draft.variants) || {};
  const v = vars[vn];
  if (!v) return { ownOvIdx: -1, parentOv: null, directExIdx: -1, ownGlob: null, parentEx: null };
  const ownEx = v.exclude || [];
  const directExIdx = ownEx.findIndex(x => x.toLowerCase() === pl);
  const ownGlob = ownEx.find(x => x.toLowerCase() !== pl && globMatchesPath(x, filePath)) || null;
  const ownOvIdx = (v.overlays || []).findIndex(ov => ov.path.toLowerCase() === pl);

  // Walk ancestor chain (closest ancestor wins for parentOv)
  let parentOv = null;
  let parentEx = null;
  const seen = new Set([vn]);
  let cur = v.extends || null;
  while (cur && vars[cur] && !seen.has(cur)) {
    seen.add(cur);
    const pv = vars[cur];
    if (!parentOv) {
      const ov = (pv.overlays || []).find(o => o.path.toLowerCase() === pl);
      if (ov) parentOv = { vn: cur, ov };
    }
    if (!parentEx) {
      const pat = (pv.exclude || []).find(p => globMatchesPath(p, filePath));
      if (pat) parentEx = { vn: cur, pat };
    }
    cur = pv.extends || null;
  }
  return { ownOvIdx, parentOv, directExIdx, ownGlob, parentEx };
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
      <div class="card-inset" style="margin-bottom:0.8rem">
        <div class="card-head">
          <div class="row-inline">
            <b>${esc(vn)}</b>
            <label class="muted">extends:
              <select data-change="set-variant-extends" data-variant="${esc(vn)}" style="margin-left:0.35rem">
                <option value="">(none)</option>
                ${otherVars.map(o => `<option value="${esc(o)}" ${v.extends === o ? 'selected' : ''}>${esc(o)}</option>`).join('')}
              </select>
            </label>
            <label class="variant-opt-check" title="Download excluded mods (mods/**/*.jar) as .jar.disabled instead of omitting them, so players can enable optional mods individually and packsync preserves their choice">
              <input type="checkbox" data-change="toggle-variant-disable-excluded" data-variant="${esc(vn)}" ${v.disable_excluded_mods ? 'checked' : ''}>
              <span>Keep excluded mods as <code>.disabled</code></span>
            </label>
          </div>
          ${vnames.length > 1 ? `<button class="btn sm danger" data-action="remove-draft-variant" data-variant="${esc(vn)}">Remove Variant</button>` : ''}
        </div>
        <div class="row-inline" style="margin-bottom:0.5rem">
          <input id="vsearch-${esc(vn)}" class="input-flex" type="text" value="${esc(st.q)}" data-variant-search="${esc(vn)}" placeholder="Search files to exclude (FTS5): mod name, path, client, modrinth…">
          <button id="vclear-${esc(vn)}" type="button" class="btn sm" style="display:${st.q ? 'inline-flex' : 'none'}" data-action="clear-variant-search" data-variant="${esc(vn)}">Clear</button>
          <button type="button" class="btn sm filter-pill ${st.excludedOnly ? 'active' : ''}" data-action="toggle-variant-filter" data-variant="${esc(vn)}" data-filter="excluded">Excluded only</button>
          <button type="button" class="btn sm filter-pill ${st.clientOnly ? 'active' : ''}" data-action="toggle-variant-filter" data-variant="${esc(vn)}" data-filter="client">Client-only</button>
          <span id="vmeta-${esc(vn)}" class="muted"></span>
        </div>
        <div class="muted" style="font-size:0.8rem">${v.disable_excluded_mods
          ? `Click a file below to toggle it for <b>${esc(vn)}</b> (excluded <code>mods/**/*.jar</code> are downloaded as <code>.disabled</code> and players can re-enable them):`
          : `Click a file below to toggle exclusion from <b>${esc(vn)}</b>:`}</div>
        <div id="vchips-${esc(vn)}" class="chip-wrap variant-chips"></div>
        <div class="row-inline" style="margin-top:0.55rem">
          <input id="glob-${esc(vn)}" class="input-flex" type="text" placeholder="Add exclude glob (e.g. shaderpacks/**)" style="max-width:300px">
          <button class="btn sm" data-action="add-variant-glob" data-variant="${esc(vn)}">+ Exclude Glob</button>
          <span class="muted">${(v.exclude || []).filter(g => !baseFiles.some(f => f.path.toLowerCase() === g.toLowerCase())).map(g =>
            `<span class="pill warn" style="cursor:pointer" title="Click to remove glob" data-action="remove-variant-glob" data-variant="${esc(vn)}" data-glob="${esc(g)}">${esc(g)} &times;</span>`
          ).join(' ')}</span>
        </div>
        <div class="variant-overlay-box">
          <div class="row-inline">
            <span class="muted"><b>Variant Overlays:</b></span>
            <input id="ovpath-${esc(vn)}" class="input-flex" type="text" placeholder="overlay path (e.g. config/sodium-options.json)" style="max-width:320px">
            <label class="variant-opt-check" title="Install uploaded overlay as .disabled by default">
              <input id="ovdis-${esc(vn)}" type="checkbox">
              <span>Disabled by default</span>
            </label>
            <input id="ovfile-${esc(vn)}" type="file" style="display:none" data-change="upload-variant-overlay" data-variant="${esc(vn)}">
            <button class="btn sm" data-action="trigger-click" data-target="ovfile-${esc(vn)}">Upload Overlay File</button>
          </div>
          <div id="ovprog-${esc(vn)}" style="margin-top:0.5rem"></div>
          ${(v.overlays || []).length ? `<div class="chip-wrap" style="margin-top:0.45rem">${v.overlays.map((ov, oi) => {
            const canToggleDis = !String(ov.path || '').toLowerCase().endsWith('.disabled');
            const toggleBtn = canToggleDis
              ? `<button type="button" class="pill-act" data-action="toggle-variant-overlay-disabled" data-variant="${esc(vn)}" data-idx="${oi}" title="${ov.disabled ? 'Switch overlay to enabled by default' : 'Switch overlay to disabled by default (.disabled)'}">${ov.disabled ? 'Enable' : 'Disable'}</button>`
              : '';
            return `<span class="pill ${ov.disabled ? 'warn' : 'accent'}">${esc(ov.path)}${ov.disabled ? '.disabled (disabled by default)' : ''} (${fmtBytes(ov.size)})${toggleBtn} <button type="button" class="pill-x" data-action="remove-variant-overlay" data-variant="${esc(vn)}" data-idx="${oi}">&times;</button></span>`;
          }).join('')}</div>` : ''}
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
  DRAFT.variants[vn] = { extends: null, exclude: [], overlays: [], clean: null, disable_excluded_mods: false };
  inp.value = '';
  renderDraftVariants();
  renderDraftDiff();
}

function removeDraftVariant(vn) {
  delete DRAFT.variants[vn];
  for (const v of Object.values(DRAFT.variants || {})) {
    if (v && v.extends === vn) v.extends = null;
  }
  renderDraftVariants();
  renderDraftDiff();
}

function setVariantExtends(vn, val) {
  DRAFT.variants[vn].extends = val || null;
  renderDraftVariants();
  renderDraftDiff();
}

function setVariantDisableExcluded(vn, checked) {
  DRAFT.variants[vn].disable_excluded_mods = Boolean(checked);
  renderDraftVariants();
  renderDraftDiff();
}

function toggleVariantExclude(vn, path) {
  const v = DRAFT.variants[vn];
  if (!v) return;
  const ex = v.exclude || (v.exclude = []);
  const pl = path.toLowerCase();
  const ctrl = describeVariantBaseFileControl(DRAFT, vn, path);

  if (ctrl.ownOvIdx >= 0) {
    const ownOv = v.overlays[ctrl.ownOvIdx];
    const baseFile = (DRAFT.files || []).find(f => f.path.toLowerCase() === pl);
    if (ownOv && ownOv.disabled && baseFile && ownOv.sha256 === baseFile.sha256
        && ownOv.path === baseFile.path
        && normalizedDraftFileUrl(ownOv) === normalizedDraftFileUrl(baseFile)
        && !ctrl.parentOv && !ctrl.ownGlob && !ctrl.parentEx) {
      v.overlays.splice(ctrl.ownOvIdx, 1);
      if (ctrl.directExIdx >= 0) v.exclude = ex.filter(x => x.toLowerCase() !== pl);
      renderDraftVariants();
      renderDraftDiff();
      return;
    }
    toast(`"${path}" is controlled by a variant overlay on ${vn} — remove or replace the overlay below`, 'info');
    return;
  }
  if (ctrl.parentOv) {
    toast(`"${path}" is controlled by an overlay on parent variant "${ctrl.parentOv.vn}"`, 'info');
    return;
  }
  if (ctrl.directExIdx >= 0) {
    v.exclude = ex.filter(x => x.toLowerCase() !== pl);
    if (ctrl.ownGlob) {
      toast(`Removed direct exclude, but "${path}" is still matched by glob "${ctrl.ownGlob}"`, 'info');
    } else if (ctrl.parentEx) {
      toast(`Removed direct exclude, but "${path}" is still excluded by parent variant "${ctrl.parentEx.vn}"`, 'info');
    }
  } else if (ctrl.ownGlob) {
    toast(`"${path}" is matched by exclude glob "${ctrl.ownGlob}" — remove that glob to include it`, 'info');
    return;
  } else if (ctrl.parentEx) {
    toast(`"${path}" is inherited as excluded from parent variant "${ctrl.parentEx.vn}"`, 'info');
    return;
  } else {
    ex.push(path);
  }
  for (const k of Object.keys(DRAFT.variants || {})) renderVariantChips(k);
  renderDraftDiff();
}

function addVariantGlob(vn) {
  const inp = document.getElementById('glob-' + vn);
  const g = inp.value.trim();
  if (!g) return;
  const ex = DRAFT.variants[vn].exclude || (DRAFT.variants[vn].exclude = []);
  if (!ex.some(x => x.toLowerCase() === g.toLowerCase())) ex.push(g);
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

function toggleVariantOverlayDisabled(vn, idx) {
  const v = DRAFT && DRAFT.variants && DRAFT.variants[vn];
  const ov = v && Array.isArray(v.overlays) ? v.overlays[idx] : null;
  if (!ov) return;
  if (!ov.disabled && String(ov.path || '').toLowerCase().endsWith('.disabled')) {
    toast('Paths already ending with .disabled cannot also be marked disabled by default', 'err');
    return;
  }
  ov.disabled = !ov.disabled;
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
    const ovDisEl = document.getElementById('ovdis-' + vn);
    const wantDisabled = Boolean(ovDisEl && ovDisEl.checked);
    if (wantDisabled && String(df.path || '').toLowerCase().endsWith('.disabled')) {
      toast('Paths already ending with .disabled cannot also be marked disabled by default; uploaded as enabled', 'warn');
    } else if (wantDisabled) {
      df.disabled = true;
    }
    const ovs = DRAFT.variants[vn].overlays || (DRAFT.variants[vn].overlays = []);
    const i = ovs.findIndex(x => x.path.toLowerCase() === df.path.toLowerCase());
    if (i >= 0) ovs[i] = df; else ovs.push(df);
    input.value = '';
    document.getElementById('ovpath-' + vn).value = '';
    if (ovDisEl) ovDisEl.checked = false;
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
      <div class="card-inset" style="margin:0.85rem 0">
        <div class="card-head" style="margin-bottom:0.5rem">
          <b>Select Version</b>
          <span class="muted">${versions.length} compatible build(s) for MC ${esc(DRAFT.minecraft || 'any')}${DRAFT.loader ? ' · ' + esc(DRAFT.loader.split(' ')[0]) : ''}</span>
        </div>
        <div class="row-inline">
          <select id="mrModalVerSel" class="input-flex" data-change="mr-version-preview">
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
      ${renderExportWarningsAlert(res.warnings)}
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
      if (ev.kind === 'resync' && ACTIVE_TAB === 'tokens') {
        scheduleDebounced('tokens', () => loadTokens(true));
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
      <div class="stats" style="margin-bottom:1rem">
        <div class="stat"><div class="label">Root Version</div><div class="val">${r ? 'v' + r.version : '—'}</div><div class="sub">${r ? r.threshold + ' of ' + r.keys.length + ' threshold' : ''}</div></div>
        <div class="stat"><div class="label">Operational Keyset</div><div class="val">${k ? 'rev ' + k.revision : 'Not set'}</div><div class="sub">${k ? expiryBadge(k.days_remaining, k.expired) : ''}</div></div>
        <div class="stat"><div class="label">Client Core Release</div><div class="val">${rel ? esc(rel.version) + ' (r' + rel.revision + ')' : 'Not set'}</div><div class="sub">${rel ? expiryBadge(rel.days_remaining, rel.expired) : ''}</div></div>
      </div>
      ${r ? `
        <h4>Cold Root Keys (v${r.version}, threshold ${r.threshold}-of-${r.keys.length})</h4>
        <div class="table-wrap"><table class="resp-table">
          <thead><tr><th>Label</th><th>Key ID</th><th>Algorithm</th></tr></thead>
          <tbody>${r.keys.map(rk => `<tr>
            <td data-label="Label"><b>${esc(rk.label || '(unlabeled)')}</b></td>
            <td data-label="Key ID"><button type="button" class="key-chip" data-copy="${esc(rk.key_id)}" data-copy-label="Copied Root Key ID">${esc(rk.key_id)}</button></td>
            <td data-label="Algorithm"><span class="pill pq">${esc(rk.alg)}</span></td>
          </tr>`).join('')}</tbody>
        </table></div>
      ` : ''}
      ${k ? `
        <h4>Active Operational Keys (rev ${k.revision} · thresholds: client=${k.thresholds.client}, pack=${k.thresholds.pack}, index=${k.thresholds.index} · expires ${esc(k.expires)})</h4>
        <div class="table-wrap"><table class="resp-table">
          <thead><tr><th>Label</th><th>Key ID</th><th>Roles</th><th>Packs Scope</th><th>Bound Principals</th></tr></thead>
          <tbody>${k.keys.map(ok => `<tr>
            <td data-label="Label"><b>${esc(ok.label || '(unlabeled)')}</b></td>
            <td data-label="Key ID"><button type="button" class="key-chip" data-copy="${esc(ok.key_id)}" data-copy-label="Copied Op Key ID">${esc(ok.key_id)}</button></td>
            <td data-label="Roles">${ok.roles.map(role => `<span class="pill accent">${esc(role)}</span>`).join(' ')}</td>
            <td data-label="Packs Scope">${ok.packs ? esc(ok.packs.join(', ')) : '<span class="muted">*</span>'}</td>
            <td data-label="Bound Principals">${ok.principals && ok.principals.length ? ok.principals.map(p => `<span class="pill ok nowrap">${esc(p)}</span>`).join(' ') : '<span class="muted">—</span>'}</td>
          </tr>`).join('')}</tbody>
        </table></div>
      ` : ''}
      ${rel ? `
        <h4>Current <code>packsync-core.jar</code> Release</h4>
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
  if (!e.target.closest('.account-wrap')) {
    closeAccountMenu();
  }
  if (e.target && e.target.dataset && e.target.dataset.modalBg) {
    e.target.classList.remove('open');
    return;
  }
  const el = e.target.closest('[data-action]');
  if (!el) return;
  const act = el.dataset.action;
  switch (act) {
    case 'toggle-theme': toggleTheme(); break;
    case 'toggle-account-menu': toggleAccountMenu(); break;
    case 'logout': closeAccountMenu(); logout(); break;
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
    case 'toggle-variant-overlay-disabled': toggleVariantOverlayDisabled(el.dataset.variant, parseInt(el.dataset.idx, 10)); break;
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
  const act = el.dataset && el.dataset.change;
  if (act === 'set-variant-extends') setVariantExtends(el.dataset.variant, el.value);
  else if (act === 'toggle-variant-disable-excluded') setVariantDisableExcluded(el.dataset.variant, el.checked);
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
  if (['bName', 'bClean', 'bExpDays', 'bMinClientRev', 'bDesc'].includes(el.id) && DRAFT) {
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
    closeAccountMenu();
    document.querySelectorAll('.modal-bg.open').forEach(m => m.classList.remove('open'));
  }
  if ((e.key === 'Enter' || e.key === ' ') && e.target && e.target.classList && e.target.classList.contains('dropzone')) {
    e.preventDefault();
    e.target.click();
  }
});
