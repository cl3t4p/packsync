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
function toast(msg, kind = 'ok') {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.className = 'toast ' + kind;
  t.style.display = 'block';
  clearTimeout(window._tTimer);
  window._tTimer = setTimeout(() => { t.style.display = 'none'; }, kind === 'err' ? 4500 : 2600);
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

const VALID_TABS = new Set(['packs', 'builder', 'publish', 'tokens', 'keys', 'storage']);

function activateTab(tab, updateHistory = true) {
  if (!VALID_TABS.has(tab)) tab = 'packs';
  document.querySelectorAll('.tab').forEach(b => b.classList.toggle('active', b.dataset.tab === tab));
  document.querySelectorAll('.panel').forEach(p => p.classList.toggle('active', p.id === 'tab-' + tab));
  try { localStorage.setItem('packsync_admin_tab', tab); } catch {}
  if (updateHistory && location.hash !== '#' + tab) {
    history.replaceState(null, '', '#' + tab);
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
  let endUrl = null;
  try {
    const res = await api('/auth/logout', { method: 'POST' });
    if (res && res.end_session_url) endUrl = safeUrl(res.end_session_url);
  } catch {}
  location.href = endUrl || '/';
}

async function loadAll() {
  ME = await api('/api/admin/me');
  document.getElementById('userPill').textContent = ME.user + ' · ' + ME.required_group;
  if (ME.bound_key_id) {
    const bp = document.getElementById('keyBindPill');
    bp.style.display = 'inline-block';
    bp.textContent = 'Bound key: ' + ME.bound_key_id.slice(0, 12) + '…';
  }
  const base = ME.public_base_url || location.origin;
  document.getElementById('cmdBundle').textContent =
    `packsync-srv bundle ./packs-src/my-pack \\\n  --base-url ${base} \\\n  --server ${base} \\\n  --key ~/packsync-signing.key \\\n  --pub ./packsync-keys.json \\\n  --out release.psbundle`;
  document.getElementById('cmdPush').textContent =
    `export PACKSYNC_PUSH_TOKEN="pst_..."\npacksync-srv push ./packs-src/my-pack \\\n  --server ${base} \\\n  --key ~/packsync-signing.key \\\n  --pub ./packsync-keys.json \\\n  --token-env PACKSYNC_PUSH_TOKEN`;

  await refreshStatus();
  activateTab(initialTab(), true);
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

  renderPacksList(STATUS.packs, null);
  renderTrustedKeys();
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
    const signCmd = `packsync-srv sign ${res.filename} --server ${base} --key ~/packsync-signing.key --pub ./packsync-keys.json -o unpublish.psbundle`;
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
  if (!packs || packs.length === 0) {
    const msg = hitMap
      ? 'No published packs match your search query.'
      : 'No packs published yet. Go to <b>Pack Builder</b> or <b>Publish Release</b> to create your first pack.';
    document.getElementById('packsContainer').innerHTML = `<div class="card"><p class="muted">${msg}</p></div>`;
    return;
  }
  document.getElementById('packsContainer').innerHTML = packs.map(p => {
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
}

function renderTrustedKeys() {
  const canManage = Boolean(ME && ME.key_management_enabled);
  const addCard = document.getElementById('addKeyCard');
  if (addCard) addCard.style.display = canManage ? '' : 'none';
  const bindings = STATUS.key_bindings || {};
  const roBanner = canManage ? '' : '<div class="alert info" style="margin-bottom:0.75rem">Trusted keys are read-only in production. Manage <code>packsync-keys.json</code> offline via <code>packsync-srv keys</code> and mount it read-only (<code>:ro</code>).</div>';
  if (!STATUS.trusted_keys.length) {
    document.getElementById('keysTable').innerHTML = roBanner + '<div class="alert info">No trusted keys configured yet.</div>';
    return;
  }
  document.getElementById('keysTable').innerHTML = roBanner + `
    <table>
      <thead><tr><th>Label</th><th>Key ID</th><th>Algorithm</th><th>Bound User(s)</th><th></th></tr></thead>
      <tbody>
        ${STATUS.trusted_keys.map(k => {
          const users = Object.entries(bindings).filter(([, kid]) => kid === k.key_id).map(([u]) => u);
          return `<tr>
            <td><b>${esc(k.label || '(unlabeled)')}</b></td>
            <td class="nowrap"><button type="button" class="key-chip" title="${esc(k.key_id)} (click to copy)" data-copy="${esc(k.key_id)}" data-copy-label="Copied Key ID">${esc(k.key_id)}</button></td>
            <td><span class="pill pq">ed25519+ml-dsa-87</span></td>
            <td>${users.length ? users.map(u => `<span class="pill accent">${esc(u)}</span>`).join(' ') : '<span class="muted">Any group member</span>'}</td>
            <td>${canManage ? (STATUS.trusted_keys.length > 1 ? `<button class="btn sm danger" data-action="remove-public-key" data-key-id="${esc(k.key_id)}">Remove</button>` : '<span class="muted">Last key</span>') : '<span class="muted">Read-only</span>'}</td>
          </tr>`;
        }).join('')}
      </tbody>
    </table>
  `;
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
  box.innerHTML = `<div class="alert info">Verifying Ed25519 + ML-DSA-87 signatures &amp; blob hashes for <b>${esc(file.name)}</b> (${fmtBytes(file.size)})...</div>`;
  try {
    const p = await api('/api/admin/bundle/preview', {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: file,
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
          ${v.added.map(x => `<div class="diff-add">+ ${esc(x)}</div>`).join('')}
          ${v.updated.map(x => `<div class="diff-upd">~ ${esc(x)}</div>`).join('')}
          ${v.removed.map(x => `<div class="diff-rem">- ${esc(x)}</div>`).join('')}
          ${(!v.added.length && !v.updated.length && !v.removed.length) ? '<div class="muted">No file changes (metadata/revision bump only)</div>' : ''}
        </div>
      `).join('')}
      ${p.removed_variants.length ? `<div class="alert err">Will remove variants: ${p.removed_variants.map(x => esc(x[0]+'/'+x[1])).join(', ')}</div>` : ''}
      ${p.removed_packs.length ? `<div class="alert err">Will unpublish packs: ${p.removed_packs.map(esc).join(', ')}</div>` : ''}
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
  btn.textContent = 'Publishing...';
  try {
    const res = await api('/api/admin/bundle/apply', {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: PENDING_FILE,
    });
    PENDING_FILE = null;
    bi.value = '';
    document.getElementById('previewBox').innerHTML =
      `<div class="alert ok"><b>PUBLISHED!</b> Index is now at <b>rev ${res.index_new_revision}</b>.</div>`;
    toast('Release published!');
    await refreshStatus();
  } catch (err) {
    btn.disabled = false;
    btn.textContent = 'Confirm & Publish';
    document.getElementById('previewBox').insertAdjacentHTML('beforeend',
      `<div class="alert err">Publish failed: ${esc(err.message)}</div>`);
  }
}

// CLI Tokens
async function loadTokens() {
  const list = await api('/api/admin/tokens');
  if (!list.length) {
    document.getElementById('tokensTable').innerHTML = '<p class="muted">No active CLI tokens.</p>';
    return;
  }
  document.getElementById('tokensTable').innerHTML = `
    <table>
      <thead><tr><th>ID</th><th>Label</th><th>Created</th><th>Expires</th><th></th></tr></thead>
      <tbody>
        ${list.map(t => `
          <tr>
            <td><code>${esc(t.id)}</code></td>
            <td>${esc(t.label)}</td>
            <td class="muted">${esc(t.created_at)}</td>
            <td class="muted">${esc(t.expires_at)}</td>
            <td><button class="btn sm danger" data-action="revoke-token" data-token-id="${esc(t.id)}">Revoke</button></td>
          </tr>
        `).join('')}
      </tbody>
    </table>
  `;
}

async function mintToken() {
  const label = document.getElementById('tokLabel').value;
  const ttl_mins = parseInt(document.getElementById('tokTtl').value, 10) || 15;
  let res;
  try {
    res = await api('/api/admin/tokens', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ label, ttl_mins }),
    });
  } catch (err) {
    toast('Failed to mint token: ' + err.message, 'err');
    return;
  }
  toast('CLI push token minted', 'ok');
  const base = (ME && ME.public_base_url) || location.origin;
  const cmd = `export PACKSYNC_PUSH_TOKEN="${res.token}"\npacksync-srv push ./packs-src/my-pack --server ${base} --key ~/packsync-signing.key --pub ./packsync-keys.json --token-env PACKSYNC_PUSH_TOKEN`;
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

function renderAuditDetails(e, idx) {
  const d = e.details || {};
  const lines = [];
  const metaPills = [];
  if (d.index_revision != null) metaPills.push(`<span class="pill">index rev ${esc(d.index_revision)}</span>`);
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

  // Local publish format: details.packs = { packName: { variants: { varName: { revision, files, added, updated, removed } }, removed_variants: [] } }
  if (d.packs && typeof d.packs === 'object' && !Array.isArray(d.packs)) {
    for (const [pname, pinfo] of Object.entries(d.packs)) {
      const vars = pinfo.variants || {};
      for (const [vname, v] of Object.entries(vars)) {
        const a = (v.added || []).length, u = (v.updated || []).length, r = (v.removed || []).length;
        const diffBits = [];
        if (a) diffBits.push(`<span class="diff-add">+${a}</span>`);
        if (u) diffBits.push(`<span class="diff-upd">~${u}</span>`);
        if (r) diffBits.push(`<span class="diff-rem">-${r}</span>`);
        const diffHtml = diffBits.length ? diffBits.join(' ') : '<span class="muted">no file changes</span>';
        lines.push(`<div class="audit-line"><b>${esc(pname)}/${esc(vname)}</b> <span class="muted">rev ${esc(v.revision)} · ${esc(v.files)} files</span> · ${diffHtml}</div>`);
      }
      if ((pinfo.removed_variants || []).length) {
        lines.push(`<div class="audit-line diff-rem">Removed variants: ${pinfo.removed_variants.map(v => esc(pname + '/' + v)).join(', ')}</div>`);
      }
    }
  }

  // Remote/push publish format: details.variants = [ { pack, variant, old_revision, new_revision, file_count, added, updated, removed } ]
  if (Array.isArray(d.variants) && d.variants.length) {
    for (const v of d.variants) {
      const a = (v.added || []).length, u = (v.updated || []).length, r = (v.removed || []).length;
      const diffBits = [];
      if (a) diffBits.push(`<span class="diff-add">+${a}</span>`);
      if (u) diffBits.push(`<span class="diff-upd">~${u}</span>`);
      if (r) diffBits.push(`<span class="diff-rem">-${r}</span>`);
      const diffHtml = diffBits.length ? diffBits.join(' ') : '<span class="muted">no file changes</span>';
      lines.push(`<div class="audit-line"><b>${esc(v.pack)}/${esc(v.variant)}</b> <span class="muted">rev ${esc(v.old_revision)} &rarr; ${esc(v.new_revision)} · ${esc(v.file_count)} files</span> · ${diffHtml}</div>`);
    }
  }

  if (Array.isArray(d.removed_variants) && d.removed_variants.length) {
    lines.push(`<div class="audit-line diff-rem">Removed variants: ${d.removed_variants.map(x => esc(x[0] + '/' + x[1])).join(', ')}</div>`);
  }
  if (Array.isArray(d.removed_packs) && d.removed_packs.length) {
    lines.push(`<div class="audit-line diff-rem">Unpublished packs: ${d.removed_packs.map(esc).join(', ')}</div>`);
  }
  if (d.pack && !d.removed_packs) {
    lines.push(`<div class="audit-line diff-rem">Unpublished pack: <b>${esc(d.pack)}</b></div>`);
  }
  if (d.reason) {
    lines.push(`<div class="audit-line diff-rem">${esc(d.reason)}</div>`);
  }

  const rawJson = JSON.stringify(e, null, 2);
  return `
    <div class="audit-summary">
      ${lines.join('') || '<span class="muted">No additional details</span>'}
      <div class="audit-line" style="margin-top:0.2rem">
        <button type="button" class="btn sm" data-action="toggle-audit-raw" data-idx="${idx}">View raw</button>
      </div>
      <pre id="audit-raw-${idx}" class="audit-raw">${esc(rawJson)}</pre>
    </div>
  `;
}

function toggleAuditRaw(idx, btn) {
  const el = document.getElementById('audit-raw-' + idx);
  if (!el) return;
  const open = el.classList.toggle('open');
  btn.textContent = open ? 'Hide raw' : 'View raw';
}


async function loadKeyFileIntoTextarea(input) {
  const f = input.files && input.files[0];
  if (!f) return;
  document.getElementById('newKeyJson').value = await f.text();
  input.value = '';
  toast('Loaded ' + f.name, 'ok');
}

async function addPublicKey() {
  const key_json = document.getElementById('newKeyJson').value.trim();
  const label = document.getElementById('newKeyLabel').value.trim() || null;
  if (!key_json) { toast('Paste or load a public key JSON first', 'err'); return; }
  try {
    const res = await api('/api/admin/keys', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ key_json, label }),
    });
    document.getElementById('newKeyJson').value = '';
    document.getElementById('newKeyLabel').value = '';
    toast('Added public key: ' + (res.added || []).map(k => k.slice(0, 12) + '…').join(', '), 'ok');
    await refreshStatus();
  } catch (err) {
    toast('Failed to add key: ' + err.message, 'err');
  }
}

async function removePublicKey(keyId) {
  if (!confirm('Remove public key ' + keyId + ' from this server? Releases signed only by this key will be rejected.')) return;
  try {
    await api('/api/admin/keys/' + encodeURIComponent(keyId), { method: 'DELETE' });
    toast('Removed key ' + keyId.slice(0, 12) + '…', 'ok');
    await refreshStatus();
  } catch (err) {
    toast('Failed to remove key: ' + err.message, 'err');
  }
}

async function loadAudit() {
  let entries;
  try {
    entries = await api('/api/admin/audit');
  } catch (err) {
    toast('Failed to load audit log: ' + err.message, 'err');
    return;
  }
  if (!entries.length) {
    document.getElementById('auditTable').innerHTML = '<p class="muted">No audit entries yet.</p>';
    return;
  }
  document.getElementById('auditTable').innerHTML = `
    <table>
      <thead><tr><th>Time</th><th>User</th><th>Action</th><th>Key ID(s)</th><th>Details</th></tr></thead>
      <tbody>
        ${entries.map((e, idx) => `
          <tr>
            <td class="muted nowrap" title="${esc(e.timestamp)}">${esc(fmtTime(e.timestamp))}</td>
            <td class="nowrap"><b>${esc(e.user)}</b></td>
            <td class="nowrap"><span class="pill accent">${esc(e.action)}</span></td>
            <td class="nowrap">${(e.key_ids || []).map(k =>
              `<button type="button" class="key-chip" title="${esc(k)} (click to copy)" data-copy="${esc(k)}" data-copy-label="Copied full Key ID">${esc(k.slice(0,12))}…</button>`
            ).join(' ')}</td>
            <td>${renderAuditDetails(e, idx)}</td>
          </tr>
        `).join('')}
      </tbody>
    </table>
  `;
}


// =============================================================================
// Pack Builder (Drafts + Modrinth + Custom File Uploads + Unsigned Export)
// =============================================================================

let DRAFT = null;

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
  document.getElementById('draftSelect').value = '';
  document.getElementById('builderExportBox').innerHTML = '';
  renderDraft();
  toast('Started new pack draft', 'ok');
}

async function loadDraft(name) {
  try {
    DRAFT = await api('/api/admin/drafts/' + encodeURIComponent(name));
    if (!DRAFT.variants || !Object.keys(DRAFT.variants).length) {
      DRAFT.variants = { full: { extends: null, exclude: [], overlays: [], clean: null } };
    }
    document.getElementById('draftSelect').value = DRAFT.name;
    document.getElementById('builderExportBox').innerHTML = '';
    renderDraft();
  } catch (err) {
    toast('Failed to load draft: ' + err.message, 'err');
  }
}

async function importLivePack() {
  const pack = document.getElementById('importLiveSelect').value;
  if (!pack) { toast('Pick a live pack to import first', 'err'); return; }
  try {
    DRAFT = await api('/api/admin/drafts/import/' + encodeURIComponent(pack), { method: 'POST' });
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
    DRAFT = res.draft;
    if (!DRAFT.variants || !Object.keys(DRAFT.variants).length) {
      DRAFT.variants = { full: { extends: null, exclude: [], overlays: [], clean: null } };
    }
    await initBuilder();
    renderDraft();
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
    if (!silent) toast(`Saved draft '${DRAFT.name}'`, 'ok');
    await initBuilder();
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
          ${indexed.map(({ f, idx }) => `
            <tr>
              <td><code>${esc(f.path)}</code>${f.title ? ` <span class="muted">(${esc(f.title)})</span>` : ''}</td>
              <td class="nowrap"><span class="pill ${f.source === 'modrinth' ? 'pq' : 'accent'}">${esc(f.source === 'modrinth' ? 'Modrinth CDN' : 'Local Blob')}</span></td>
              <td class="nowrap">${f.environment ? `<span class="pill">${esc(f.environment)}</span>` : '<span class="muted">—</span>'}</td>
              <td class="nowrap muted">${fmtBytes(f.size)}</td>
              <td class="nowrap"><button type="button" class="key-chip" title="${esc(f.sha256)} (click to copy)" data-copy="${esc(f.sha256)}" data-copy-label="Copied SHA-256">${esc(f.sha256.slice(0,12))}…</button></td>
              <td><button class="btn sm danger" data-action="remove-draft-file" data-idx="${idx}">Remove</button></td>
            </tr>
          `).join('')}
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
}

function removeDraftVariant(vn) {
  delete DRAFT.variants[vn];
  renderDraftVariants();
}

function setVariantExtends(vn, val) {
  DRAFT.variants[vn].extends = val || null;
}

function toggleVariantExclude(vn, path) {
  const ex = DRAFT.variants[vn].exclude || (DRAFT.variants[vn].exclude = []);
  const i = ex.findIndex(x => x.toLowerCase() === path.toLowerCase());
  if (i >= 0) ex.splice(i, 1);
  else ex.push(path);
  renderVariantChips(vn);
}

function addVariantGlob(vn) {
  const inp = document.getElementById('glob-' + vn);
  const g = inp.value.trim();
  if (!g) return;
  const ex = DRAFT.variants[vn].exclude || (DRAFT.variants[vn].exclude = []);
  if (!ex.includes(g)) ex.push(g);
  inp.value = '';
  renderDraftVariants();
}

function removeVariantGlob(vn, g) {
  DRAFT.variants[vn].exclude = (DRAFT.variants[vn].exclude || []).filter(x => x !== g);
  renderDraftVariants();
}

function removeVariantOverlay(vn, idx) {
  DRAFT.variants[vn].overlays.splice(idx, 1);
  renderDraftVariants();
}

async function uploadVariantOverlay(vn, input) {
  const file = input.files && input.files[0];
  if (!file) return;
  let relPath = document.getElementById('ovpath-' + vn).value.trim();
  if (!relPath) {
    relPath = file.name.toLowerCase().endsWith('.jar') ? ('mods/' + file.name) : ('config/' + file.name);
  }
  try {
    const df = await api('/api/admin/drafts/upload?path=' + encodeURIComponent(relPath), {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: file,
    });
    const ovs = DRAFT.variants[vn].overlays || (DRAFT.variants[vn].overlays = []);
    const i = ovs.findIndex(x => x.path.toLowerCase() === df.path.toLowerCase());
    if (i >= 0) ovs[i] = df; else ovs.push(df);
    input.value = '';
    document.getElementById('ovpath-' + vn).value = '';
    renderDraftVariants();
    toast(`Uploaded overlay ${df.path} for ${vn}`, 'ok');
  } catch (err) {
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
  const prefixRaw = document.getElementById('uploadPrefix').value.trim().replace(/^\/+|\/+$/g, '');
  const statusEl = document.getElementById('customUploadStatus');
  let added = 0;
  for (const file of fileList) {
    let relPath;
    if (prefixRaw) {
      relPath = (prefixRaw.includes('.') && fileList.length === 1) ? prefixRaw : (prefixRaw + '/' + file.name);
    } else {
      relPath = file.name.toLowerCase().endsWith('.jar') ? ('mods/' + file.name) : ('config/' + file.name);
    }
    statusEl.textContent = `Uploading ${relPath} (${fmtBytes(file.size)})…`;
    try {
      const df = await api('/api/admin/drafts/upload?path=' + encodeURIComponent(relPath), {
        method: 'POST',
        headers: { 'Content-Type': 'application/octet-stream' },
        body: file,
      });
      const i = DRAFT.files.findIndex(x => x.path.toLowerCase() === df.path.toLowerCase());
      if (i >= 0) DRAFT.files[i] = df; else DRAFT.files.push(df);
      added++;
    } catch (err) {
      toast(`Upload failed (${relPath}): ${err.message}`, 'err');
    }
  }
  statusEl.textContent = '';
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
    const signCmd = `packsync-srv sign ${res.filename} --server ${base} --key ~/packsync-signing.key --pub ./packsync-keys.json -o release.psbundle`;
    const signPushCmd = `packsync-srv sign ${res.filename} --server ${base} --key ~/packsync-signing.key --pub ./packsync-keys.json --push --token-env PACKSYNC_PUSH_TOKEN`;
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
    case 'add-public-key': addPublicKey(); break;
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
    case 'remove-public-key': removePublicKey(el.dataset.keyId); break;
    case 'apply-pending-bundle': applyPendingBundle(); break;
    case 'cancel-pending-bundle':
      PENDING_FILE = null;
      document.getElementById('previewBox').innerHTML = '';
      bi.value = '';
      break;
    case 'revoke-token': revokeToken(el.dataset.tokenId); break;
    case 'toggle-audit-raw': toggleAuditRaw(parseInt(el.dataset.idx, 10), el); break;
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
  }
});

document.addEventListener('change', (e) => {
  const el = e.target;
  if (!el) return;
  if (el.id === 'draftSelect') { if (el.value) loadDraft(el.value); return; }
  if (el.id === 'bMc' || el.id === 'bLoaderKind') { onMcOrLoaderChanged(); return; }
  if (el.id === 'newKeyFile') { loadKeyFileIntoTextarea(el); return; }
  if (el.id === 'mrpackImportInput') { importMrpackFile(el); return; }
  const act = el.dataset && el.dataset.change;
  if (act === 'set-variant-extends') setVariantExtends(el.dataset.variant, el.value);
  else if (act === 'upload-variant-overlay') uploadVariantOverlay(el.dataset.variant, el);
  else if (act === 'mr-version-preview') updateMrModalVersionPreview();
  else if (act === 'mr-dep-toggle') updateMrAddButtonLabel();
});

document.getElementById('packSearchInput').addEventListener('input', onPackSearchInput);
document.getElementById('draftFilesSearchInput').addEventListener('input', onDraftFilesSearchInput);
document.addEventListener('input', (e) => {
  const el = e.target;
  if (el && el.dataset && el.dataset.variantSearch) {
    onVariantSearchInput(el.dataset.variantSearch, el.value);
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
