use crate::crypto::{
    CTX_INDEX, CTX_MANIFEST, HybridKeyPair, HybridPublicKey, SignedEnvelope, sign_envelope,
    verify_envelope,
};
use crate::external::resolve_external_urls;
use crate::mods::check_mods;
use crate::packages::{
    mrpack_dependencies, write_index_html, write_installer_jar, write_mrpack, write_prism_zip,
};
use crate::publish::{
    IndexPackInfo, IndexPayload, IndexVariantInfo, ManifestFileEntry, ManifestPayload, diff_files,
    iso_now_plus_days, read_existing_index, read_existing_manifest,
};
use crate::storage::{
    AuditLogEntry, PublishLock, append_audit_log, atomic_write_bytes, atomic_write_json, fsync_dir,
    sha256_file,
};
use crate::validate::{
    PACK_RE, PackConfig, SHA256_RE, VARIANT_RE, build_variant, check_path, resolve_variants,
    validate_public_base_url,
};
use chrono::{DateTime, SecondsFormat, Utc};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

pub const BUNDLE_FORMAT: &str = "packsync-bundle-v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleMeta {
    pub format: String,
    pub action: String, // "publish" | "unpublish"
    pub base_url: String,
    pub created_at: String,
    #[serde(default)]
    pub removed_variants: Vec<(String, String)>,
    #[serde(default)]
    pub removed_packs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedManifestCommit {
    pub pack: String,
    pub variant: String,
    pub envelope: SignedEnvelope,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublishCommitRequest {
    pub action: String,
    pub index_envelope: SignedEnvelope,
    #[serde(default)]
    pub manifests: Vec<SignedManifestCommit>,
    #[serde(default)]
    pub removed_variants: Vec<(String, String)>,
    #[serde(default)]
    pub removed_packs: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VariantPreview {
    pub pack: String,
    pub variant: String,
    pub old_revision: u64,
    pub new_revision: u64,
    pub signer_key_id: String,
    pub signer_label: Option<String>,
    pub expires: Option<String>,
    pub file_count: usize,
    pub total_bytes: u64,
    pub added: Vec<String>,
    pub updated: Vec<String>,
    pub removed: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReleasePreview {
    pub action: String,
    pub index_old_revision: u64,
    pub index_new_revision: u64,
    pub index_signer_key_id: String,
    pub index_signer_label: Option<String>,
    pub variants: Vec<VariantPreview>,
    pub removed_variants: Vec<(String, String)>,
    pub removed_packs: Vec<String>,
    pub new_blobs: usize,
    pub new_blobs_bytes: u64,
    pub reused_blobs: usize,
    pub has_installer_jar: bool,
    pub launcher_bundles: usize,
}

struct VerifiedBundle {
    meta: BundleMeta,
    index_envelope: SignedEnvelope,
    index_payload: IndexPayload,
    index_key_id: String,
    manifests: Vec<(String, String, SignedEnvelope, ManifestPayload, String)>,
    /// Verified blobs from bundle: sha256 -> raw bytes
    blobs: HashMap<String, Vec<u8>>,
    /// Optional auxiliary files (mrpack, prism.zip, packsync-installer.jar)
    aux_files: Vec<(PathBuf, Vec<u8>)>,
    preview: ReleasePreview,
}

fn key_label(trusted: &[HybridPublicKey], key_id: &str) -> Option<String> {
    trusted
        .iter()
        .find(|k| k.key_id == key_id)
        .and_then(|k| k.label.clone())
}

fn check_not_expired(expires: Option<&str>, what: &str) -> Result<(), String> {
    if let Some(exp_str) = expires {
        let dt = DateTime::parse_from_rfc3339(exp_str)
            .map_err(|e| format!("{what}: invalid expires timestamp '{exp_str}': {e}"))?;
        if Utc::now() > dt.with_timezone(&Utc) {
            return Err(format!("{what}: already expired at {exp_str}"));
        }
    }
    Ok(())
}

fn check_key_binding(required_key_id: Option<&str>, signer_key_id: &str, what: &str) -> Result<(), String> {
    if let Some(req) = required_key_id
        && !req.eq_ignore_ascii_case(signer_key_id)
    {
        return Err(format!(
            "{what}: signed by key '{signer_key_id}', but your account is bound to key '{req}'"
        ));
    }
    Ok(())
}

fn validate_manifest_payload(
    pack: &str,
    variant: &str,
    m: &ManifestPayload,
    old: Option<&ManifestPayload>,
) -> Result<(), String> {
    if m.schema != 2 {
        return Err(format!("{pack}/{variant}: unsupported schema {}", m.schema));
    }
    if m.pack != pack || m.variant != variant {
        return Err(format!(
            "{pack}/{variant}: scope mismatch inside signed manifest (got {}/{})",
            m.pack, m.variant
        ));
    }
    if m.revision < 1 {
        return Err(format!("{pack}/{variant}: revision must be >= 1"));
    }
    if let Some(prev) = old
        && m.revision <= prev.revision
    {
        return Err(format!(
            "{pack}/{variant}: non-monotonic revision {} (server is already at revision {}; re-fetch and re-sign)",
            m.revision, prev.revision
        ));
    }
    check_not_expired(m.expires.as_deref(), &format!("{pack}/{variant}"))?;
    if m.files.is_empty() && !m.clean.is_empty() {
        return Err(format!("{pack}/{variant}: empty files list with non-empty clean"));
    }
    let mut seen = HashSet::new();
    for f in &m.files {
        check_path(&f.path).map_err(|e| format!("{pack}/{variant}: bad path '{}': {e}", f.path))?;
        if !SHA256_RE.is_match(&f.sha256) {
            return Err(format!("{pack}/{variant}: bad sha256 for '{}'", f.path));
        }
        if !seen.insert(f.path.to_ascii_lowercase()) {
            return Err(format!("{pack}/{variant}: duplicate path '{}'", f.path));
        }
    }
    for c in &m.clean {
        check_path(c).map_err(|e| format!("{pack}/{variant}: bad clean folder '{c}': {e}"))?;
    }
    Ok(())
}

fn verify_bundle_internal(
    bundle_bytes: &[u8],
    data_dir: &Path,
    trusted_keys: &[HybridPublicKey],
    required_key_id: Option<&str>,
) -> Result<VerifiedBundle, String> {
    if trusted_keys.is_empty() {
        return Err("server has no trusted public keys configured".into());
    }
    let mut z = ZipArchive::new(Cursor::new(bundle_bytes))
        .map_err(|e| format!("invalid .psbundle archive: {e}"))?;

    let meta_bytes = read_zip_entry_opt(&mut z, "bundle.json")?
        .ok_or_else(|| "bundle missing bundle.json".to_string())?;
    let meta: BundleMeta = serde_json::from_slice(&meta_bytes)
        .map_err(|e| format!("parse bundle.json: {e}"))?;
    if meta.format != BUNDLE_FORMAT {
        return Err(format!("unsupported bundle format '{}'", meta.format));
    }
    if meta.action != "publish" && meta.action != "unpublish" {
        return Err(format!("unsupported bundle action '{}'", meta.action));
    }

    // 1. Verify signed packs/index.json
    let idx_raw = read_zip_entry_opt(&mut z, "packs/index.json")?
        .ok_or_else(|| "bundle missing packs/index.json".to_string())?;
    let index_envelope: SignedEnvelope = serde_json::from_slice(&idx_raw)
        .map_err(|e| format!("parse packs/index.json envelope: {e}"))?;
    let (idx_bytes, index_key_id) = verify_envelope(&index_envelope, CTX_INDEX, trusted_keys)
        .map_err(|e| format!("packs/index.json signature INVALID: {e}"))?;
    check_key_binding(required_key_id, &index_key_id, "packs/index.json")?;
    let index_payload: IndexPayload = serde_json::from_slice(&idx_bytes)
        .map_err(|e| format!("parse packs/index.json payload: {e}"))?;
    if index_payload.schema != 2 {
        return Err(format!("packs/index.json: unsupported schema {}", index_payload.schema));
    }
    check_not_expired(index_payload.expires.as_deref(), "packs/index.json")?;

    let old_index = read_existing_index(&data_dir.join("packs/index.json"));
    let old_idx_rev = old_index.as_ref().map(|i| i.revision).unwrap_or(0);
    if index_payload.revision <= old_idx_rev {
        return Err(format!(
            "packs/index.json: non-monotonic revision {} (server is already at revision {}; re-fetch and re-sign)",
            index_payload.revision, old_idx_rev
        ));
    }

    // 2. Scan all entries in the zip strictly (reject unknown/traversal paths)
    let mut blobs: HashMap<String, Vec<u8>> = HashMap::new();
    let mut manifest_entries: Vec<(String, String, Vec<u8>)> = Vec::new();
    let mut aux_files: Vec<(PathBuf, Vec<u8>)> = Vec::new();
    let mut has_installer_jar = false;
    let mut launcher_bundles = 0usize;

    for i in 0..z.len() {
        let mut entry = z
            .by_index(i)
            .map_err(|e| format!("read zip entry {i}: {e}"))?;
        if entry.is_dir() {
            continue;
        }
        let name = entry.name().to_string();
        if name == "bundle.json" || name == "packs/index.json" {
            continue;
        }
        if name.contains("..") || name.starts_with('/') || name.contains('\\') {
            return Err(format!("unsafe path inside bundle: '{name}'"));
        }
        let mut buf = Vec::new();
        entry
            .read_to_end(&mut buf)
            .map_err(|e| format!("read '{name}' from bundle: {e}"))?;

        let parts: Vec<&str> = name.split('/').collect();
        if parts.len() == 2 && parts[0] == "blobs" {
            let sha = parts[1];
            if !SHA256_RE.is_match(sha) {
                return Err(format!("invalid blob name in bundle: '{name}'"));
            }
            let actual = hex::encode(Sha256::digest(&buf));
            if actual != sha {
                return Err(format!(
                    "CORRUPT BLOB in bundle: blobs/{sha} actually hashes to {actual}"
                ));
            }
            blobs.insert(sha.to_string(), buf);
        } else if parts.len() == 4
            && parts[0] == "packs"
            && PACK_RE.is_match(parts[1])
            && VARIANT_RE.is_match(parts[2])
        {
            match parts[3] {
                "manifest.json" => {
                    manifest_entries.push((parts[1].to_string(), parts[2].to_string(), buf));
                }
                "pack.mrpack" | "prism.zip" => {
                    launcher_bundles += 1;
                    aux_files.push((PathBuf::from(&name), buf));
                }
                _ => return Err(format!("unexpected file in bundle: '{name}'")),
            }
        } else if name == "packsync-installer.jar" {
            has_installer_jar = true;
            aux_files.push((PathBuf::from("packsync-installer.jar"), buf));
        } else {
            return Err(format!("unexpected file in bundle: '{name}'"));
        }
    }

    // 3. Verify every manifest signature, scope, revision, and referenced local blobs
    manifest_entries.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
    let blobs_dir = data_dir.join("blobs");
    let mut manifests = Vec::with_capacity(manifest_entries.len());
    let mut variant_previews = Vec::with_capacity(manifest_entries.len());
    let mut reused_set = HashSet::new();
    let mut new_set = HashSet::new();

    for (pack, variant, raw) in manifest_entries {
        let env: SignedEnvelope = serde_json::from_slice(&raw)
            .map_err(|e| format!("{pack}/{variant}: parse manifest envelope: {e}"))?;
        let (payload_bytes, kid) = verify_envelope(&env, CTX_MANIFEST, trusted_keys)
            .map_err(|e| format!("{pack}/{variant} signature INVALID: {e}"))?;
        check_key_binding(required_key_id, &kid, &format!("{pack}/{variant}"))?;
        let payload: ManifestPayload = serde_json::from_slice(&payload_bytes)
            .map_err(|e| format!("{pack}/{variant}: parse manifest payload: {e}"))?;

        let old = read_existing_manifest(&data_dir.join("packs").join(&pack).join(&variant).join("manifest.json"));
        validate_manifest_payload(&pack, &variant, &payload, old.as_ref())?;

        // Check every local blob referenced by this manifest exists in bundle OR data/blobs/
        for f in &payload.files {
            if f.url.ends_with(&format!("/files/{}", f.sha256)) {
                if blobs_dir.join(&f.sha256).is_file() {
                    reused_set.insert(f.sha256.clone());
                } else if let Some(b) = blobs.get(&f.sha256) {
                    if b.len() as u64 != f.size {
                        return Err(format!(
                            "{pack}/{variant}: blob {} size mismatch (manifest says {}, blob is {})",
                            f.sha256,
                            f.size,
                            b.len()
                        ));
                    }
                    new_set.insert(f.sha256.clone());
                } else {
                    return Err(format!(
                        "{pack}/{variant}: missing blob {} for '{}' (neither on server nor in bundle)",
                        f.sha256, f.path
                    ));
                }
            }
        }

        let (added, updated, removed) = diff_files(old.as_ref(), &payload.files);
        let total_bytes: u64 = payload.files.iter().map(|e| e.size).sum();
        variant_previews.push(VariantPreview {
            pack: pack.clone(),
            variant: variant.clone(),
            old_revision: old.as_ref().map(|m| m.revision).unwrap_or(0),
            new_revision: payload.revision,
            signer_key_id: kid.clone(),
            signer_label: key_label(trusted_keys, &kid),
            expires: payload.expires.clone(),
            file_count: payload.files.len(),
            total_bytes,
            added,
            updated,
            removed,
        });
        manifests.push((pack, variant, env, payload, kid));
    }

    // 4. Verify removed_variants / removed_packs are NOT still listed in the signed index.json
    for (p, v) in &meta.removed_variants {
        if !PACK_RE.is_match(p) || !VARIANT_RE.is_match(v) {
            return Err(format!("invalid removed_variant '{p}/{v}'"));
        }
        if let Some(ip) = index_payload.packs.iter().find(|ip| &ip.name == p)
            && ip.variants.contains_key(v)
        {
            return Err(format!(
                "bundle requests removing variant '{p}/{v}', but it is still present in signed packs/index.json"
            ));
        }
    }
    for p in &meta.removed_packs {
        if !PACK_RE.is_match(p) {
            return Err(format!("invalid removed_pack '{p}'"));
        }
        if index_payload.packs.iter().any(|ip| &ip.name == p) {
            return Err(format!(
                "bundle requests removing pack '{p}', but it is still present in signed packs/index.json"
            ));
        }
    }

    // Only blobs not already on disk count as new
    let mut new_blobs_bytes = 0u64;
    let mut new_blobs_count = 0usize;
    for (sha, bytes) in &blobs {
        if !blobs_dir.join(sha).is_file() {
            new_blobs_count += 1;
            new_blobs_bytes += bytes.len() as u64;
        }
    }

    let preview = ReleasePreview {
        action: meta.action.clone(),
        index_old_revision: old_idx_rev,
        index_new_revision: index_payload.revision,
        index_signer_key_id: index_key_id.clone(),
        index_signer_label: key_label(trusted_keys, &index_key_id),
        variants: variant_previews,
        removed_variants: meta.removed_variants.clone(),
        removed_packs: meta.removed_packs.clone(),
        new_blobs: new_blobs_count,
        new_blobs_bytes,
        reused_blobs: reused_set.len(),
        has_installer_jar,
        launcher_bundles,
    };

    Ok(VerifiedBundle {
        meta,
        index_envelope,
        index_payload,
        index_key_id,
        manifests,
        blobs,
        aux_files,
        preview,
    })
}

pub fn preview_psbundle(
    bundle_bytes: &[u8],
    data_dir: &Path,
    trusted_keys: &[HybridPublicKey],
    required_key_id: Option<&str>,
) -> Result<ReleasePreview, String> {
    let verified = verify_bundle_internal(bundle_bytes, data_dir, trusted_keys, required_key_id)?;
    Ok(verified.preview)
}

pub fn apply_psbundle(
    bundle_bytes: &[u8],
    data_dir: &Path,
    trusted_keys: &[HybridPublicKey],
    required_key_id: Option<&str>,
    actor_user: &str,
    auth_via: &str,
) -> Result<ReleasePreview, String> {
    let _lock = PublishLock::acquire(data_dir)?;
    // Re-verify under exclusive lock so revision monotonicity is race-free
    let verified = verify_bundle_internal(bundle_bytes, data_dir, trusted_keys, required_key_id)?;

    let blobs_dir = data_dir.join("blobs");
    let tmp_dir = data_dir.join("tmp");
    let packs_dir = data_dir.join("packs");
    fs::create_dir_all(&blobs_dir).map_err(|e| format!("create blobs dir: {e}"))?;
    fs::create_dir_all(&tmp_dir).map_err(|e| format!("create tmp dir: {e}"))?;

    // 1. Ingest ALL new blobs atomically BEFORE touching any manifest
    let mut wrote_any_blob = false;
    for (sha, bytes) in &verified.blobs {
        let dest = blobs_dir.join(sha);
        if dest.exists() {
            continue;
        }
        let mut tmp = tempfile::Builder::new()
            .prefix(".blob-")
            .tempfile_in(&tmp_dir)
            .map_err(|e| format!("create temp blob: {e}"))?;
        tmp.write_all(bytes)
            .and_then(|_| tmp.as_file().sync_all())
            .map_err(|e| format!("write/fsync blob {sha}: {e}"))?;
        match tmp.persist_noclobber(&dest) {
            Ok(_) => wrote_any_blob = true,
            Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("rename blob {sha}: {}", e.error)),
        }
    }
    if wrote_any_blob {
        fsync_dir(&blobs_dir)?;
    }

    // 2. Write optional launcher bundles & installer jar
    for (rel, bytes) in &verified.aux_files {
        atomic_write_bytes(&data_dir.join(rel), bytes)?;
    }

    // 3. Write signed manifests atomically
    let mut key_ids: BTreeSet<String> = BTreeSet::new();
    key_ids.insert(verified.index_key_id.clone());
    for (pack, variant, env, _, kid) in &verified.manifests {
        key_ids.insert(kid.clone());
        let dest = packs_dir.join(pack).join(variant).join("manifest.json");
        atomic_write_json(&dest, env)?;
    }

    // 4. Delete removed variants & removed packs
    for (pack, variant) in &verified.meta.removed_variants {
        let vdir = packs_dir.join(pack).join(variant);
        if vdir.is_dir() {
            fs::remove_dir_all(&vdir).map_err(|e| format!("remove {pack}/{variant}: {e}"))?;
            let _ = fsync_dir(&packs_dir.join(pack));
        }
    }
    for pack in &verified.meta.removed_packs {
        let pdir = packs_dir.join(pack);
        if pdir.is_dir() {
            fs::remove_dir_all(&pdir).map_err(|e| format!("remove pack {pack}: {e}"))?;
            let _ = fsync_dir(&packs_dir);
        }
    }

    // 5. Write signed packs/index.json and regenerate static data/index.html
    atomic_write_json(&packs_dir.join("index.json"), &verified.index_envelope)?;
    let key_id_vec: Vec<String> = key_ids.into_iter().collect();
    let idx_val = serde_json::to_value(&verified.index_payload).unwrap();
    write_index_html(&data_dir.join("index.html"), &idx_val, &key_id_vec)?;

    // 6. Audit log
    append_audit_log(
        data_dir,
        &AuditLogEntry {
            timestamp: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            user: actor_user.to_string(),
            action: format!("remote-{}", verified.meta.action),
            key_ids: key_id_vec,
            details: json!({
                "auth_via": auth_via,
                "index_revision": verified.index_payload.revision,
                "variants": verified.preview.variants,
                "removed_variants": verified.meta.removed_variants,
                "removed_packs": verified.meta.removed_packs,
            }),
        },
    )?;

    Ok(verified.preview)
}

/// Verifies and atomically commits a direct `POST /api/admin/publish` request (after blobs were uploaded via PUT).
pub fn apply_commit_request(
    req: PublishCommitRequest,
    data_dir: &Path,
    trusted_keys: &[HybridPublicKey],
    required_key_id: Option<&str>,
    actor_user: &str,
    auth_via: &str,
) -> Result<ReleasePreview, String> {
    if trusted_keys.is_empty() {
        return Err("server has no trusted public keys configured".into());
    }
    if req.action != "publish" && req.action != "unpublish" {
        return Err(format!("unsupported action '{}'", req.action));
    }

    let _lock = PublishLock::acquire(data_dir)?;
    let blobs_dir = data_dir.join("blobs");
    let packs_dir = data_dir.join("packs");

    // 1. Verify signed index.json
    let (idx_bytes, index_key_id) = verify_envelope(&req.index_envelope, CTX_INDEX, trusted_keys)
        .map_err(|e| format!("packs/index.json signature INVALID: {e}"))?;
    check_key_binding(required_key_id, &index_key_id, "packs/index.json")?;
    let index_payload: IndexPayload = serde_json::from_slice(&idx_bytes)
        .map_err(|e| format!("parse index payload: {e}"))?;
    if index_payload.schema != 2 {
        return Err(format!("packs/index.json: unsupported schema {}", index_payload.schema));
    }
    check_not_expired(index_payload.expires.as_deref(), "packs/index.json")?;

    let old_idx_rev = read_existing_index(&packs_dir.join("index.json"))
        .map(|i| i.revision)
        .unwrap_or(0);
    if index_payload.revision <= old_idx_rev {
        return Err(format!(
            "packs/index.json: non-monotonic revision {} (server is already at revision {})",
            index_payload.revision, old_idx_rev
        ));
    }

    // 2. Verify all manifests + confirm all referenced local blobs ALREADY exist on disk
    let mut verified_manifests = Vec::with_capacity(req.manifests.len());
    let mut variant_previews = Vec::with_capacity(req.manifests.len());
    let mut key_ids = BTreeSet::new();
    key_ids.insert(index_key_id.clone());
    let mut reused_blobs = HashSet::new();

    for m in req.manifests {
        if !PACK_RE.is_match(&m.pack) || !VARIANT_RE.is_match(&m.variant) {
            return Err(format!("invalid pack/variant '{}/{}'", m.pack, m.variant));
        }
        let (pbytes, kid) = verify_envelope(&m.envelope, CTX_MANIFEST, trusted_keys)
            .map_err(|e| format!("{}/{} signature INVALID: {e}", m.pack, m.variant))?;
        check_key_binding(required_key_id, &kid, &format!("{}/{}", m.pack, m.variant))?;
        let payload: ManifestPayload = serde_json::from_slice(&pbytes)
            .map_err(|e| format!("{}/{} parse payload: {e}", m.pack, m.variant))?;
        let old = read_existing_manifest(
            &packs_dir.join(&m.pack).join(&m.variant).join("manifest.json"),
        );
        validate_manifest_payload(&m.pack, &m.variant, &payload, old.as_ref())?;

        for f in &payload.files {
            if f.url.ends_with(&format!("/files/{}", f.sha256)) {
                let bpath = blobs_dir.join(&f.sha256);
                let meta = fs::metadata(&bpath).map_err(|_| {
                    format!(
                        "{}/{}: missing blob {} for '{}' — upload blobs before committing",
                        m.pack, m.variant, f.sha256, f.path
                    )
                })?;
                if meta.len() != f.size {
                    return Err(format!(
                        "{}/{}: blob {} size mismatch on disk ({} != {})",
                        m.pack,
                        m.variant,
                        f.sha256,
                        meta.len(),
                        f.size
                    ));
                }
                reused_blobs.insert(f.sha256.clone());
            }
        }

        let (added, updated, removed) = diff_files(old.as_ref(), &payload.files);
        let total_bytes: u64 = payload.files.iter().map(|e| e.size).sum();
        key_ids.insert(kid.clone());
        variant_previews.push(VariantPreview {
            pack: m.pack.clone(),
            variant: m.variant.clone(),
            old_revision: old.as_ref().map(|x| x.revision).unwrap_or(0),
            new_revision: payload.revision,
            signer_key_id: kid.clone(),
            signer_label: key_label(trusted_keys, &kid),
            expires: payload.expires.clone(),
            file_count: payload.files.len(),
            total_bytes,
            added,
            updated,
            removed,
        });
        verified_manifests.push((m.pack, m.variant, m.envelope));
    }

    // 3. Validate removals against signed index.json
    for (p, v) in &req.removed_variants {
        if !PACK_RE.is_match(p) || !VARIANT_RE.is_match(v) {
            return Err(format!("invalid removed_variant '{p}/{v}'"));
        }
        if let Some(ip) = index_payload.packs.iter().find(|ip| &ip.name == p)
            && ip.variants.contains_key(v)
        {
            return Err(format!("removed variant '{p}/{v}' is still listed in index.json"));
        }
    }
    for p in &req.removed_packs {
        if !PACK_RE.is_match(p) {
            return Err(format!("invalid removed_pack '{p}'"));
        }
        if index_payload.packs.iter().any(|ip| &ip.name == p) {
            return Err(format!("removed pack '{p}' is still listed in index.json"));
        }
    }

    // 4. Commit manifests, removals, index.json, index.html
    for (pack, variant, env) in &verified_manifests {
        atomic_write_json(&packs_dir.join(pack).join(variant).join("manifest.json"), env)?;
    }
    for (p, v) in &req.removed_variants {
        let vdir = packs_dir.join(p).join(v);
        if vdir.is_dir() {
            fs::remove_dir_all(&vdir).map_err(|e| format!("remove {p}/{v}: {e}"))?;
            let _ = fsync_dir(&packs_dir.join(p));
        }
    }
    for p in &req.removed_packs {
        let pdir = packs_dir.join(p);
        if pdir.is_dir() {
            fs::remove_dir_all(&pdir).map_err(|e| format!("remove {p}: {e}"))?;
            let _ = fsync_dir(&packs_dir);
        }
    }
    atomic_write_json(&packs_dir.join("index.json"), &req.index_envelope)?;
    let key_id_vec: Vec<String> = key_ids.into_iter().collect();
    let idx_val = serde_json::to_value(&index_payload).unwrap();
    write_index_html(&data_dir.join("index.html"), &idx_val, &key_id_vec)?;

    let preview = ReleasePreview {
        action: req.action.clone(),
        index_old_revision: old_idx_rev,
        index_new_revision: index_payload.revision,
        index_signer_key_id: index_key_id.clone(),
        index_signer_label: key_label(trusted_keys, &index_key_id),
        variants: variant_previews,
        removed_variants: req.removed_variants.clone(),
        removed_packs: req.removed_packs.clone(),
        new_blobs: 0,
        new_blobs_bytes: 0,
        reused_blobs: reused_blobs.len(),
        has_installer_jar: false,
        launcher_bundles: 0,
    };

    append_audit_log(
        data_dir,
        &AuditLogEntry {
            timestamp: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            user: actor_user.to_string(),
            action: format!("push-{}", req.action),
            key_ids: key_id_vec,
            details: json!({
                "auth_via": auth_via,
                "index_revision": index_payload.revision,
                "variants": preview.variants,
                "removed_variants": req.removed_variants,
                "removed_packs": req.removed_packs,
            }),
        },
    )?;

    Ok(preview)
}

fn read_zip_entry_opt<R: Read + std::io::Seek>(
    z: &mut ZipArchive<R>,
    name: &str,
) -> Result<Option<Vec<u8>>, String> {
    match z.by_name(name) {
        Ok(mut f) => {
            let mut buf = Vec::new();
            f.read_to_end(&mut buf)
                .map_err(|e| format!("read '{name}' from zip: {e}"))?;
            Ok(Some(buf))
        }
        Err(zip::result::ZipError::FileNotFound) => Ok(None),
        Err(e) => Err(format!("open '{name}' from zip: {e}")),
    }
}

// =============================================================================
// Client-side offline signing commands: `bundle`, `bundle-unpublish`, `push`, `push-unpublish`
// =============================================================================

fn remote_agent() -> ureq::Agent {
    let cfg = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(120)))
        .http_status_as_error(false)
        .build();
    ureq::Agent::new_with_config(cfg)
}

fn fetch_remote_index(agent: &ureq::Agent, server_url: &str) -> Result<Option<IndexPayload>, String> {
    let url = format!("{}/packs/index.json", server_url.trim_end_matches('/'));
    let mut resp = agent
        .get(&url)
        .header("Cache-Control", "no-cache")
        .call()
        .map_err(|e| format!("fetch {url}: {e}"))?;
    let status = resp.status().as_u16();
    if status == 404 {
        return Ok(None);
    }
    if status != 200 {
        return Err(format!("GET {url} returned HTTP {status}"));
    }
    let env: SignedEnvelope = resp
        .body_mut()
        .read_json()
        .map_err(|e| format!("parse remote index envelope: {e}"))?;
    let raw = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &env.payload_b64)
        .map_err(|e| format!("decode remote index payload: {e}"))?;
    let idx: IndexPayload =
        serde_json::from_slice(&raw).map_err(|e| format!("parse remote index JSON: {e}"))?;
    Ok(Some(idx))
}

fn fetch_remote_manifest(
    agent: &ureq::Agent,
    server_url: &str,
    pack: &str,
    variant: &str,
) -> Result<Option<ManifestPayload>, String> {
    let url = format!(
        "{}/packs/{pack}/{variant}/manifest.json",
        server_url.trim_end_matches('/')
    );
    let mut resp = agent
        .get(&url)
        .header("Cache-Control", "no-cache")
        .call()
        .map_err(|e| format!("fetch {url}: {e}"))?;
    let status = resp.status().as_u16();
    if status == 404 {
        return Ok(None);
    }
    if status != 200 {
        return Err(format!("GET {url} returned HTTP {status}"));
    }
    let env: SignedEnvelope = resp
        .body_mut()
        .read_json()
        .map_err(|e| format!("parse remote manifest {pack}/{variant}: {e}"))?;
    let raw = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &env.payload_b64)
        .map_err(|e| format!("decode remote manifest {pack}/{variant}: {e}"))?;
    let mf: ManifestPayload =
        serde_json::from_slice(&raw).map_err(|e| format!("parse remote manifest JSON: {e}"))?;
    Ok(Some(mf))
}

fn check_remote_missing_blobs(
    agent: &ureq::Agent,
    server_url: &str,
    token: &str,
    hashes: &[String],
) -> Result<HashSet<String>, String> {
    let url = format!("{}/api/admin/blobs/check", server_url.trim_end_matches('/'));
    let mut resp = agent
        .post(&url)
        .header("Authorization", &format!("Bearer {token}"))
        .send_json(&json!({ "hashes": hashes }))
        .map_err(|e| format!("POST {url}: {e}"))?;
    let status = resp.status().as_u16();
    if status != 200 {
        let txt = resp.body_mut().read_to_string().unwrap_or_default();
        return Err(format!("POST {url} returned HTTP {status}: {txt}"));
    }
    let v: Value = resp
        .body_mut()
        .read_json()
        .map_err(|e| format!("parse blob check response: {e}"))?;
    let missing = v
        .get("missing")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    Ok(missing)
}

struct PreparedOfflineRelease {
    public_url: String,
    index_envelope: SignedEnvelope,
    manifests: Vec<(String, String, SignedEnvelope, ManifestPayload)>,
    removed_variants: Vec<(String, String)>,
    local_blobs: HashMap<String, PathBuf>,
    packs_meta: Vec<(PackConfig, Option<BTreeMap<String, String>>)>,
}

fn prepare_offline_release(
    sources: &[PathBuf],
    public_base_url: &str,
    server_url: Option<&str>,
    signers: &[&HybridKeyPair],
    client_jar: Option<&Path>,
    insecure_dev: bool,
    index_expires_days: Option<u64>,
) -> Result<PreparedOfflineRelease, String> {
    let public_url = validate_public_base_url(public_base_url, insecure_dev)?;
    if sources.is_empty() {
        return Err("at least one pack source folder is required".into());
    }
    let agent = remote_agent();
    let remote_index = if let Some(srv) = server_url {
        fetch_remote_index(&agent, srv)?
    } else {
        None
    };

    let mut seen_names = HashSet::new();
    let mut prepared_packs = Vec::new();
    let mut local_files_set = BTreeSet::new();
    let mut ext_files_set = BTreeSet::new();

    for src in sources {
        let pj = src.join("pack.json");
        if !pj.is_file() {
            return Err(format!("{} has no pack.json", src.display()));
        }
        let pack: PackConfig = serde_json::from_str(
            &fs::read_to_string(&pj).map_err(|e| format!("read {}: {e}", pj.display()))?,
        )
        .map_err(|e| format!("parse {}: {e}", pj.display()))?;
        if !PACK_RE.is_match(&pack.name) {
            return Err(format!("{}: bad pack name '{}'", pj.display(), pack.name));
        }
        if !seen_names.insert(pack.name.clone()) {
            return Err(format!("duplicate pack name '{}'", pack.name));
        }

        println!("pack {} ({})", pack.name, src.display());
        let variants = resolve_variants(&pack)?;
        let mut variant_files = BTreeMap::new();
        for (vn, rv) in &variants {
            let (files, warnings) = build_variant(src, vn, rv)?;
            for w in warnings {
                eprintln!("  WARNING: {w}");
            }
            variant_files.insert(vn.clone(), files);
        }
        for w in check_mods(&variant_files) {
            eprintln!("  WARNING: {w}");
        }
        let (external, ext_warnings) = resolve_external_urls(&pack, &variant_files, insecure_dev)?;
        for w in ext_warnings {
            eprintln!("  WARNING: {w}");
        }
        for vf in variant_files.values() {
            for (_, f) in vf.values() {
                if external.contains_key(f) {
                    ext_files_set.insert(f.clone());
                } else {
                    local_files_set.insert(f.clone());
                }
            }
        }
        prepared_packs.push((pack, variants, variant_files, external));
    }

    // Parallel SHA-256 hashing of all files
    let all_files: Vec<PathBuf> = local_files_set
        .iter()
        .chain(ext_files_set.iter())
        .cloned()
        .collect();
    let hashed_vec: Result<Vec<(PathBuf, (String, u64))>, String> = all_files
        .par_iter()
        .map(|f| Ok((f.clone(), sha256_file(f)?)))
        .collect();
    let mut file_hashes: HashMap<PathBuf, (String, u64)> = HashMap::new();
    let mut local_blobs: HashMap<String, PathBuf> = HashMap::new();
    for (p, (sha, sz)) in hashed_vec? {
        if local_files_set.contains(&p) {
            local_blobs.entry(sha.clone()).or_insert_with(|| p.clone());
        }
        file_hashes.insert(p, (sha, sz));
    }

    let mut manifests = Vec::new();
    let mut removed_variants = Vec::new();
    let mut updated_pack_infos = Vec::new();
    let mut packs_meta = Vec::new();

    for (pack, variants, variant_files, external) in prepared_packs {
        let name = &pack.name;
        let (generated, expires) = iso_now_plus_days(pack.expires_days);
        let (deps_opt, deps_warn) = if client_jar.is_some() {
            mrpack_dependencies(&pack)
        } else {
            (None, None)
        };
        if let Some(w) = deps_warn {
            eprintln!("  WARNING: {w}");
        }

        // Detect removed variants compared to remote index
        if let Some(ref ridx) = remote_index
            && let Some(rp) = ridx.packs.iter().find(|p| &p.name == name)
        {
            for old_vn in rp.variants.keys() {
                if !variant_files.contains_key(old_vn) {
                    removed_variants.push((name.clone(), old_vn.clone()));
                }
            }
        }

        let mut var_infos = BTreeMap::new();
        for (vn, vf) in &variant_files {
            let mut entries = Vec::with_capacity(vf.len());
            for (rel_path, disk_path) in vf.values() {
                let (sha, size) = &file_hashes[disk_path];
                let url = external
                    .get(disk_path)
                    .cloned()
                    .unwrap_or_else(|| format!("{public_url}/files/{sha}"));
                entries.push(ManifestFileEntry {
                    path: rel_path.clone(),
                    sha256: sha.clone(),
                    size: *size,
                    url,
                });
            }
            entries.sort_by(|a, b| a.path.cmp(&b.path));

            let old_remote = if let Some(srv) = server_url {
                fetch_remote_manifest(&agent, srv, name, vn)?
            } else {
                None
            };
            let next_rev = old_remote.as_ref().map(|m| m.revision + 1).unwrap_or(1);
            let (added, updated, removed) = diff_files(old_remote.as_ref(), &entries);

            let payload = ManifestPayload {
                schema: 2,
                pack: name.clone(),
                variant: vn.clone(),
                revision: next_rev,
                generated: generated.clone(),
                expires: expires.clone(),
                files: entries,
                clean: variants[vn].clean.clone(),
            };
            let payload_bytes = serde_json::to_vec_pretty(&payload)
                .map_err(|e| format!("serialize manifest {name}/{vn}: {e}"))?;
            let envelope = sign_envelope(&payload_bytes, CTX_MANIFEST, signers)?;
            let total_bytes: u64 = payload.files.iter().map(|e| e.size).sum();

            println!(
                "  {name}/{vn} (rev {next_rev}): {} files, +{} ~{} -{}",
                payload.files.len(),
                added.len(),
                updated.len(),
                removed.len()
            );

            let murl = format!("{public_url}/packs/{name}/{vn}/manifest.json");
            let mut vinfo = IndexVariantInfo {
                url: murl,
                files: payload.files.len(),
                bytes: total_bytes,
                mrpack: None,
                prism: None,
            };
            if client_jar.is_some() && deps_opt.is_some() {
                vinfo.mrpack = Some(format!("{public_url}/packs/{name}/{vn}/pack.mrpack"));
                vinfo.prism = Some(format!("{public_url}/packs/{name}/{vn}/prism.zip"));
            }
            var_infos.insert(vn.clone(), vinfo);
            manifests.push((name.clone(), vn.clone(), envelope, payload));
        }

        updated_pack_infos.push(IndexPackInfo {
            name: name.clone(),
            minecraft: pack.minecraft.clone(),
            loader: pack.loader.clone(),
            description: pack.description.clone(),
            variants: var_infos,
        });
        packs_meta.push((pack, deps_opt));
    }

    // Merge with other packs already on the remote server
    let mut merged_packs = updated_pack_infos;
    if let Some(ref ridx) = remote_index {
        for p in &ridx.packs {
            if !seen_names.contains(&p.name) {
                merged_packs.push(p.clone());
            }
        }
    }
    merged_packs.sort_by(|a, b| a.name.cmp(&b.name));

    let installer_url = if client_jar.is_some() {
        Some(format!("{public_url}/packsync-installer.jar"))
    } else {
        remote_index.as_ref().and_then(|i| i.installer.clone())
    };
    let idx_rev = remote_index.as_ref().map(|i| i.revision + 1).unwrap_or(1);
    let (idx_gen, idx_exp) = iso_now_plus_days(index_expires_days);
    let index_payload = IndexPayload {
        schema: 2,
        revision: idx_rev,
        generated: idx_gen,
        expires: idx_exp,
        installer: installer_url,
        packs: merged_packs,
    };
    let idx_bytes =
        serde_json::to_vec_pretty(&index_payload).map_err(|e| format!("serialize index: {e}"))?;
    let index_envelope = sign_envelope(&idx_bytes, CTX_INDEX, signers)?;

    Ok(PreparedOfflineRelease {
        public_url,
        index_envelope,
        manifests,
        removed_variants,
        local_blobs,
        packs_meta,
    })
}

pub struct BundleOptions<'a> {
    pub sources: Vec<PathBuf>,
    pub out: PathBuf,
    pub public_base_url: String,
    pub server_url: Option<String>,
    pub token: Option<String>,
    pub signers: Vec<&'a HybridKeyPair>,
    pub client_jar: Option<PathBuf>,
    pub insecure_dev: bool,
    pub index_expires_days: Option<u64>,
}

pub fn run_bundle(opts: BundleOptions<'_>) -> Result<(), String> {
    let prep = prepare_offline_release(
        &opts.sources,
        &opts.public_base_url,
        opts.server_url.as_deref(),
        &opts.signers,
        opts.client_jar.as_deref(),
        opts.insecure_dev,
        opts.index_expires_days,
    )?;

    // If both --server and --token are provided, skip blobs the server already has!
    let blobs_to_pack: HashSet<String> = if let (Some(srv), Some(tok)) = (&opts.server_url, &opts.token) {
        let hashes: Vec<String> = prep.local_blobs.keys().cloned().collect();
        let missing = check_remote_missing_blobs(&remote_agent(), srv, tok, &hashes)?;
        println!(
            "  Server already has {} blob(s); bundling {} new blob(s)",
            hashes.len().saturating_sub(missing.len()),
            missing.len()
        );
        missing
    } else {
        prep.local_blobs.keys().cloned().collect()
    };

    let meta = BundleMeta {
        format: BUNDLE_FORMAT.to_string(),
        action: "publish".to_string(),
        base_url: prep.public_url.clone(),
        created_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        removed_variants: prep.removed_variants,
        removed_packs: Vec::new(),
    };

    let tmp_dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e}"))?;
    let mut zw = ZipWriter::new(
        File::create(&opts.out).map_err(|e| format!("create {}: {e}", opts.out.display()))?,
    );
    let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    let deflated = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

    let write_entry = |zw: &mut ZipWriter<File>,
                       name: &str,
                       o: SimpleFileOptions,
                       data: &[u8]|
     -> Result<(), String> {
        zw.start_file(name, o)
            .map_err(|e| format!("start {name}: {e}"))?;
        zw.write_all(data)
            .map_err(|e| format!("write {name}: {e}"))
    };

    write_entry(
        &mut zw,
        "bundle.json",
        deflated,
        &(serde_json::to_string_pretty(&meta).unwrap() + "\n").into_bytes(),
    )?;
    write_entry(
        &mut zw,
        "packs/index.json",
        deflated,
        &(serde_json::to_string_pretty(&prep.index_envelope).unwrap() + "\n").into_bytes(),
    )?;

    for (pack, variant, env, payload) in &prep.manifests {
        write_entry(
            &mut zw,
            &format!("packs/{pack}/{variant}/manifest.json"),
            deflated,
            &(serde_json::to_string_pretty(env).unwrap() + "\n").into_bytes(),
        )?;
        if let Some(ref jar) = opts.client_jar
            && let Some((_, Some(deps))) = prep.packs_meta.iter().find(|(p, _)| &p.name == pack)
        {
            let murl = format!("{}/packs/{pack}/{variant}/manifest.json", prep.public_url);
            let mr = tmp_dir.path().join(format!("{pack}-{variant}.mrpack"));
            write_mrpack(&mr, pack, variant, deps, jar, &murl, &format!("{variant}-r{}", payload.revision))?;
            write_entry(&mut zw, &format!("packs/{pack}/{variant}/pack.mrpack"), stored, &fs::read(&mr).map_err(|e| e.to_string())?)?;
            let pr = tmp_dir.path().join(format!("{pack}-{variant}-prism.zip"));
            write_prism_zip(&pr, pack, variant, deps, jar, &murl)?;
            write_entry(&mut zw, &format!("packs/{pack}/{variant}/prism.zip"), stored, &fs::read(&pr).map_err(|e| e.to_string())?)?;
        }
    }

    if let Some(ref jar) = opts.client_jar {
        let inst = tmp_dir.path().join("packsync-installer.jar");
        write_installer_jar(&inst, jar, &prep.public_url)?;
        write_entry(&mut zw, "packsync-installer.jar", stored, &fs::read(&inst).map_err(|e| e.to_string())?)?;
    }

    let mut sorted_blobs: Vec<(&String, &PathBuf)> = prep
        .local_blobs
        .iter()
        .filter(|(sha, _)| blobs_to_pack.contains(*sha))
        .collect();
    sorted_blobs.sort_by(|a, b| a.0.cmp(b.0));

    for (sha, path) in sorted_blobs {
        let bytes = fs::read(path).map_err(|e| format!("read blob {}: {e}", path.display()))?;
        write_entry(&mut zw, &format!("blobs/{sha}"), stored, &bytes)?;
    }

    zw.finish().map_err(|e| format!("finish bundle: {e}"))?;
    println!(
        "Wrote signed release bundle {} ({} blob(s)) — upload in /admin UI",
        opts.out.display(),
        blobs_to_pack.len()
    );
    Ok(())
}

pub fn run_bundle_unpublish(
    pack_name: &str,
    server_url: &str,
    out: &Path,
    signers: &[&HybridKeyPair],
    insecure_dev: bool,
) -> Result<(), String> {
    if !PACK_RE.is_match(pack_name) {
        return Err(format!("invalid pack name '{pack_name}'"));
    }
    let public_url = validate_public_base_url(server_url, insecure_dev)?;
    let agent = remote_agent();
    let mut idx = fetch_remote_index(&agent, &public_url)?
        .ok_or_else(|| "remote server has no packs/index.json".to_string())?;
    let before = idx.packs.len();
    idx.packs.retain(|p| p.name != pack_name);
    if idx.packs.len() == before {
        return Err(format!("pack '{pack_name}' not found on server"));
    }
    idx.revision += 1;
    idx.generated = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    let idx_bytes = serde_json::to_vec_pretty(&idx).map_err(|e| format!("serialize index: {e}"))?;
    let idx_env = sign_envelope(&idx_bytes, CTX_INDEX, signers)?;

    let meta = BundleMeta {
        format: BUNDLE_FORMAT.to_string(),
        action: "unpublish".to_string(),
        base_url: public_url,
        created_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        removed_variants: Vec::new(),
        removed_packs: vec![pack_name.to_string()],
    };

    let mut zw = ZipWriter::new(
        File::create(out).map_err(|e| format!("create {}: {e}", out.display()))?,
    );
    let deflated = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    zw.start_file("bundle.json", deflated).map_err(|e| e.to_string())?;
    zw.write_all((serde_json::to_string_pretty(&meta).unwrap() + "\n").as_bytes())
        .map_err(|e| e.to_string())?;
    zw.start_file("packs/index.json", deflated).map_err(|e| e.to_string())?;
    zw.write_all((serde_json::to_string_pretty(&idx_env).unwrap() + "\n").as_bytes())
        .map_err(|e| e.to_string())?;
    zw.finish().map_err(|e| e.to_string())?;
    println!("Wrote signed unpublish bundle {} for pack '{pack_name}'", out.display());
    Ok(())
}

pub struct PushOptions<'a> {
    pub sources: Vec<PathBuf>,
    pub server_url: String,
    pub public_base_url: Option<String>,
    pub token: String,
    pub signers: Vec<&'a HybridKeyPair>,
    pub insecure_dev: bool,
    pub index_expires_days: Option<u64>,
}

pub fn run_push(opts: PushOptions<'_>) -> Result<(), String> {
    let base = opts
        .public_base_url
        .as_deref()
        .unwrap_or(&opts.server_url);
    let prep = prepare_offline_release(
        &opts.sources,
        base,
        Some(&opts.server_url),
        &opts.signers,
        None,
        opts.insecure_dev,
        opts.index_expires_days,
    )?;

    let agent = remote_agent();
    let hashes: Vec<String> = prep.local_blobs.keys().cloned().collect();
    let missing = check_remote_missing_blobs(&agent, &opts.server_url, &opts.token, &hashes)?;
    println!(
        "Uploading {} missing blob(s) ({} already on server)...",
        missing.len(),
        hashes.len().saturating_sub(missing.len())
    );

    let missing_vec: Vec<(String, PathBuf)> = missing
        .into_iter()
        .filter_map(|sha| prep.local_blobs.get(&sha).map(|p| (sha, p.clone())))
        .collect();

    // Upload missing blobs in parallel (4 at a time via rayon)
    let upload_results: Result<Vec<()>, String> = missing_vec
        .par_iter()
        .map(|(sha, path)| {
            let url = format!(
                "{}/api/admin/blobs/{sha}",
                opts.server_url.trim_end_matches('/')
            );
            let bytes = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
            let mut resp = remote_agent()
                .put(&url)
                .header("Authorization", &format!("Bearer {}", opts.token))
                .header("Content-Type", "application/octet-stream")
                .send(&bytes[..])
                .map_err(|e| format!("PUT {url}: {e}"))?;
            let status = resp.status().as_u16();
            if status != 200 && status != 201 {
                let body = resp.body_mut().read_to_string().unwrap_or_default();
                return Err(format!("PUT {url} failed (HTTP {status}): {body}"));
            }
            Ok(())
        })
        .collect();
    upload_results?;

    let commit = PublishCommitRequest {
        action: "publish".to_string(),
        index_envelope: prep.index_envelope,
        manifests: prep
            .manifests
            .into_iter()
            .map(|(pack, variant, envelope, _)| SignedManifestCommit {
                pack,
                variant,
                envelope,
            })
            .collect(),
        removed_variants: prep.removed_variants,
        removed_packs: Vec::new(),
    };

    let commit_url = format!("{}/api/admin/publish", opts.server_url.trim_end_matches('/'));
    let mut resp = agent
        .post(&commit_url)
        .header("Authorization", &format!("Bearer {}", opts.token))
        .send_json(&commit)
        .map_err(|e| format!("POST {commit_url}: {e}"))?;
    let status = resp.status().as_u16();
    let body = resp.body_mut().read_to_string().unwrap_or_default();
    if status != 200 {
        return Err(format!("commit failed (HTTP {status}): {body}"));
    }
    println!("PUSH OK: {body}");
    Ok(())
}

pub fn run_push_unpublish(
    pack_name: &str,
    server_url: &str,
    token: &str,
    signers: &[&HybridKeyPair],
    insecure_dev: bool,
) -> Result<(), String> {
    if !PACK_RE.is_match(pack_name) {
        return Err(format!("invalid pack name '{pack_name}'"));
    }
    let srv = validate_public_base_url(server_url, insecure_dev)?;
    let agent = remote_agent();
    let mut idx = fetch_remote_index(&agent, &srv)?
        .ok_or_else(|| "remote server has no packs/index.json".to_string())?;
    let before = idx.packs.len();
    idx.packs.retain(|p| p.name != pack_name);
    if idx.packs.len() == before {
        return Err(format!("pack '{pack_name}' not found on server"));
    }
    idx.revision += 1;
    idx.generated = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    let idx_bytes = serde_json::to_vec_pretty(&idx).map_err(|e| format!("serialize index: {e}"))?;
    let idx_env = sign_envelope(&idx_bytes, CTX_INDEX, signers)?;

    let commit = PublishCommitRequest {
        action: "unpublish".to_string(),
        index_envelope: idx_env,
        manifests: Vec::new(),
        removed_variants: Vec::new(),
        removed_packs: vec![pack_name.to_string()],
    };
    let commit_url = format!("{srv}/api/admin/publish");
    let mut resp = agent
        .post(&commit_url)
        .header("Authorization", &format!("Bearer {token}"))
        .send_json(&commit)
        .map_err(|e| format!("POST {commit_url}: {e}"))?;
    let status = resp.status().as_u16();
    let body = resp.body_mut().read_to_string().unwrap_or_default();
    if status != 200 {
        return Err(format!("unpublish commit failed (HTTP {status}): {body}"));
    }
    println!("UNPUBLISH OK: {body}");
    Ok(())
}
