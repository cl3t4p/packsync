use crate::crypto::{
    CTX_INDEX, CTX_MANIFEST, HybridKeyPair, HybridPublicKey, SignedEnvelope, sign_envelope,
    verify_envelope, verify_envelope_for_key,
};
use crate::external::resolve_external_urls;
use crate::mods::check_mods;
use crate::packages::{
    mrpack_dependencies, write_index_html, write_installer_jar, write_mrpack, write_prism_zip,
};
use crate::publish::{
    IndexPackInfo, IndexPayload, IndexVariantInfo, ManifestFileEntry, ManifestPayload,
    check_local_blob_url, compute_preview_disabled_states, compute_preview_url_changes,
    compute_variant_preview_warnings_with_pack_pins, diff_files, infer_base_url_from_index,
    iso_now_plus_days, pack_live_pins_from_disk, read_existing_index, read_existing_manifest,
};
use crate::storage::{
    AuditLogEntry, DRAFT_BLOBS_DIR, PublishLock, append_audit_log, atomic_write_json,
    check_known_index_revision, check_known_manifest_revision, decode_envelope_payload, fsync_dir,
    known_index_revision, known_manifest_revision, promote_draft_blob, record_known_index_state,
    record_known_manifest_revision, sha256_file,
};
use crate::validate::{
    PackConfig, SHA256_RE, build_variant, check_path, is_valid_pack_name, is_valid_variant_name,
    resolve_variants, validate_https_only_url, validate_public_base_url,
};
use chrono::{DateTime, SecondsFormat, Utc};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Cursor, Read, Seek, Write};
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
    /// Optional default-state annotations keyed by manifest file path:
    /// `"disabled"`, `"enabled->disabled"`, `"disabled->enabled"`, or `"was-disabled"`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub disabled_states: BTreeMap<String, String>,
    /// Source URL changes keyed by manifest file path (`[old_url, new_url]`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub url_changes: BTreeMap<String, [String; 2]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_min_keys_revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_keys_revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_min_client_revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_client_revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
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

const MAX_BUNDLE_ENTRIES: usize = 20_000;
const MAX_META_ENTRY_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB for bundle.json / index.json / manifest.json
const MAX_TOTAL_META_RAM_BYTES: u64 = 32 * 1024 * 1024; // 32 MiB cumulative RAM cap across all JSON metadata entries
const MAX_BLOB_ENTRY_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB per blob or aux file
const MAX_TOTAL_UNCOMPRESSED_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB total decompressed cap

struct VerifiedBundle {
    meta: BundleMeta,
    index_envelope: SignedEnvelope,
    index_payload: IndexPayload,
    index_key_id: String,
    manifests: Vec<(String, String, SignedEnvelope, ManifestPayload, String)>,
    /// Verified blob zip entry names & sizes: (sha256, zip_entry_name)
    blob_entries: Vec<(String, String)>,
    /// Private staged draft blobs on disk (`data/draft-blobs/<sha>`) to promote to public `data/blobs/` on commit
    draft_blobs_to_promote: BTreeSet<String>,
    /// Verified auxiliary files (mrpack, prism.zip, packsync-installer.jar): (rel_dest_path, zip_entry_name, expected_sha256)
    aux_entries: Vec<(PathBuf, String, String)>,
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

fn check_http_url(raw: &str, what: &str, insecure_dev: bool) -> Result<(), String> {
    validate_https_only_url(raw, insecure_dev)
        .map(|_| ())
        .map_err(|e| format!("{what}: {e}"))
}

fn validate_index_payload(idx: &IndexPayload, insecure_dev: bool) -> Result<(), String> {
    if idx.schema != 2 {
        return Err(format!("packs/index.json: unsupported schema {}", idx.schema));
    }
    if idx.revision < 1 {
        return Err("packs/index.json: revision must be >= 1".into());
    }
    check_not_expired(idx.expires.as_deref(), "packs/index.json")?;
    if let Some(ref inst) = idx.installer {
        check_http_url(inst, "packs/index.json installer", insecure_dev)?;
    }
    if let Some(ref sha) = idx.installer_sha256
        && !SHA256_RE.is_match(sha)
    {
        return Err(format!("packs/index.json: invalid installer_sha256 '{sha}'"));
    }
    let mut seen_packs = HashSet::new();
    for p in &idx.packs {
        if !is_valid_pack_name(&p.name) {
            return Err(format!("packs/index.json: invalid pack name '{}'", p.name));
        }
        if !seen_packs.insert(p.name.clone()) {
            return Err(format!("packs/index.json: duplicate pack '{}'", p.name));
        }
        for (vn, vi) in &p.variants {
            if !is_valid_variant_name(vn) {
                return Err(format!(
                    "packs/index.json: invalid variant name '{}/{}'",
                    p.name, vn
                ));
            }
            let parsed_vi = validate_https_only_url(&vi.url, insecure_dev)
                .map_err(|e| format!("packs/index.json {}/{vn} url: {e}", p.name))?;
            let expected_suffix = format!("/packs/{}/{vn}/manifest.json", p.name);
            if parsed_vi.query().is_some()
                || parsed_vi.fragment().is_some()
                || !parsed_vi.path().ends_with(&expected_suffix)
            {
                return Err(format!(
                    "packs/index.json {}/{vn} url '{}' must end with '{expected_suffix}' with no query or fragment",
                    p.name, vi.url
                ));
            }
            if let Some(rev) = vi.revision
                && rev < 1
            {
                return Err(format!(
                    "packs/index.json: invalid revision 0 for '{}/{vn}'",
                    p.name
                ));
            }
            if let Some(ref sha) = vi.manifest_sha256
                && !SHA256_RE.is_match(sha)
            {
                return Err(format!(
                    "packs/index.json: invalid manifest_sha256 for '{}/{vn}'",
                    p.name
                ));
            }
            if let Some(ref mr) = vi.mrpack {
                check_http_url(mr, &format!("packs/index.json {}/{vn} mrpack", p.name), insecure_dev)?;
            }
            if let Some(ref sha) = vi.mrpack_sha256
                && !SHA256_RE.is_match(sha)
            {
                return Err(format!(
                    "packs/index.json: invalid mrpack_sha256 for '{}/{vn}'",
                    p.name
                ));
            }
            if let Some(ref pr) = vi.prism {
                check_http_url(pr, &format!("packs/index.json {}/{vn} prism", p.name), insecure_dev)?;
            }
            if let Some(ref sha) = vi.prism_sha256
                && !SHA256_RE.is_match(sha)
            {
                return Err(format!(
                    "packs/index.json: invalid prism_sha256 for '{}/{vn}'",
                    p.name
                ));
            }
        }
    }
    Ok(())
}

fn validate_manifest_payload(
    pack: &str,
    variant: &str,
    m: &ManifestPayload,
    old: Option<&ManifestPayload>,
    insecure_dev: bool,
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
    crate::publish::validate_min_revisions(m.min_keys_revision, m.min_client_revision)
        .map_err(|e| format!("{pack}/{variant}: {e}"))?;
    if m.files.is_empty() && !m.clean.is_empty() {
        return Err(format!("{pack}/{variant}: empty files list with non-empty clean"));
    }
    for f in &m.files {
        check_path(&f.path).map_err(|e| format!("{pack}/{variant}: bad path '{}': {e}", f.path))?;
        if !SHA256_RE.is_match(&f.sha256) {
            return Err(format!("{pack}/{variant}: bad sha256 for '{}'", f.path));
        }
        check_http_url(&f.url, &format!("{pack}/{variant} file '{}'", f.path), insecure_dev)?;
    }
    crate::validate::check_manifest_entry_paths(m.files.iter().map(|f| (f.path.as_str(), f.disabled)))
        .map_err(|e| format!("{pack}/{variant}: {e}"))?;
    for c in &m.clean {
        check_path(c).map_err(|e| format!("{pack}/{variant}: bad clean folder '{c}': {e}"))?;
    }
    Ok(())
}


fn verify_index_completeness(
    index_payload: &IndexPayload,
    old_index: Option<&IndexPayload>,
    data_dir: &Path,
    included_variants: &HashSet<(String, String)>,
    provided_aux_names: &HashSet<String>,
    has_installer_jar: bool,
) -> Result<(), String> {
    let packs_dir = data_dir.join("packs");

    // Check installer binary if signed index declares installer_sha256
    if let Some(ref expected_sha) = index_payload.installer_sha256
        && !has_installer_jar
    {
        let inst_path = data_dir.join("packsync-installer.jar");
        if !inst_path.is_file() {
            return Err(
                "signed packs/index.json declares installer_sha256, but packsync-installer.jar is neither in this release nor on server"
                    .into(),
            );
        }
        let unchanged = old_index
            .and_then(|oi| oi.installer_sha256.as_deref())
            .map(|prev| prev.eq_ignore_ascii_case(expected_sha))
            .unwrap_or(false);
        if !unchanged {
            let (actual, _) = sha256_file(&inst_path)?;
            if !actual.eq_ignore_ascii_case(expected_sha) {
                return Err(format!(
                    "signed packs/index.json updated installer_sha256 to {expected_sha}, but bundle omitted packsync-installer.jar (server has {actual})"
                ));
            }
        }
    }

    for p in &index_payload.packs {
        let old_pack = old_index.and_then(|oi| oi.packs.iter().find(|op| op.name == p.name));
        for (vn, vi) in &p.variants {
            if !included_variants.contains(&(p.name.clone(), vn.clone())) {
                let mf_path = packs_dir.join(&p.name).join(vn).join("manifest.json");
                let existing = read_existing_manifest(&mf_path).ok_or_else(|| {
                    format!(
                        "signed packs/index.json lists '{}/{vn}', but its manifest is neither in this release nor on server",
                        p.name
                    )
                })?;
                let existing_bytes: u64 = existing.files.iter().map(|e| e.size).sum();
                if existing.files.len() != vi.files || existing_bytes != vi.bytes {
                    return Err(format!(
                        "signed packs/index.json updates '{}/{vn}' ({} files / {} bytes), but updated manifest was omitted from release (server has {} files / {} bytes)",
                        p.name,
                        vi.files,
                        vi.bytes,
                        existing.files.len(),
                        existing_bytes
                    ));
                }
                if let Some(exp_rev) = vi.revision
                    && existing.revision != exp_rev
                {
                    return Err(format!(
                        "signed packs/index.json updates '{}/{vn}' to revision {exp_rev}, but updated manifest was omitted from release (server is at revision {})",
                        p.name, existing.revision
                    ));
                }
                if let Some(ref exp_sha) = vi.manifest_sha256 {
                    let (env, _) = decode_envelope_payload(&mf_path)?;
                    let raw_payload = base64::Engine::decode(
                        &base64::engine::general_purpose::STANDARD,
                        &env.payload_b64,
                    )
                    .map_err(|e| format!("decode existing manifest {}/{vn}: {e}", p.name))?;
                    let actual_sha = hex::encode(Sha256::digest(&raw_payload));
                    if !actual_sha.eq_ignore_ascii_case(exp_sha) {
                        return Err(format!(
                            "signed packs/index.json updates '{}/{vn}' manifest_sha256 to {exp_sha}, but updated manifest was omitted from release (server has {actual_sha})",
                            p.name
                        ));
                    }
                }
            }

            let old_vi = old_pack.and_then(|op| op.variants.get(vn));
            for (fname, expected_opt, old_opt) in [
                (
                    "pack.mrpack",
                    vi.mrpack_sha256.as_deref(),
                    old_vi.and_then(|v| v.mrpack_sha256.as_deref()),
                ),
                (
                    "prism.zip",
                    vi.prism_sha256.as_deref(),
                    old_vi.and_then(|v| v.prism_sha256.as_deref()),
                ),
            ] {
                if let Some(expected_sha) = expected_opt {
                    let rel_name = format!("packs/{}/{vn}/{fname}", p.name);
                    if !provided_aux_names.contains(&rel_name) {
                        let disk_path = packs_dir.join(&p.name).join(vn).join(fname);
                        if !disk_path.is_file() {
                            return Err(format!(
                                "signed packs/index.json declares {fname} for '{}/{vn}', but it is neither in this release nor on server",
                                p.name
                            ));
                        }
                        let unchanged = old_opt
                            .map(|prev| prev.eq_ignore_ascii_case(expected_sha))
                            .unwrap_or(false);
                        if !unchanged {
                            let (actual, _) = sha256_file(&disk_path)?;
                            if !actual.eq_ignore_ascii_case(expected_sha) {
                                return Err(format!(
                                    "signed packs/index.json updated {rel_name} to {expected_sha}, but it was omitted from release (server has {actual})"
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn read_limited_bytes<R: Read>(mut reader: R, max_bytes: u64, what: &str) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    reader
        .by_ref()
        .take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {what}: {e}"))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!(
            "{what} exceeds maximum uncompressed size limit ({max_bytes} bytes)"
        ));
    }
    Ok(buf)
}

fn hash_limited_stream<R: Read>(
    mut reader: R,
    max_bytes: u64,
    total_budget: &mut u64,
    what: &str,
) -> Result<(String, u64), String> {
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("read {what}: {e}"))?;
        if n == 0 {
            break;
        }
        size += n as u64;
        if size > max_bytes {
            return Err(format!(
                "{what} exceeds maximum uncompressed size ({max_bytes} bytes)"
            ));
        }
        *total_budget = total_budget
            .checked_add(n as u64)
            .ok_or_else(|| "bundle uncompressed size overflow".to_string())?;
        if *total_budget > MAX_TOTAL_UNCOMPRESSED_BYTES {
            return Err(format!(
                "bundle total uncompressed size exceeds limit ({MAX_TOTAL_UNCOMPRESSED_BYTES} bytes)"
            ));
        }
        h.update(&buf[..n]);
    }
    Ok((hex::encode(h.finalize()), size))
}

fn read_zip_entry_opt<R: Read + Seek>(
    z: &mut ZipArchive<R>,
    name: &str,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>, String> {
    match z.by_name(name) {
        Ok(f) => Ok(Some(read_limited_bytes(f, max_bytes, &format!("'{name}' from zip"))?)),
        Err(zip::result::ZipError::FileNotFound) => Ok(None),
        Err(e) => Err(format!("open '{name}' from zip: {e}")),
    }
}


#[derive(Clone)]
pub enum OwnedTrustPolicy {
    Dynamic(crate::client_trust::VerifiedKeyset),
}

impl OwnedTrustPolicy {
    pub fn as_policy(&self) -> TrustPolicy<'_> {
        match self {
            OwnedTrustPolicy::Dynamic(ks) => TrustPolicy::Dynamic(ks),
        }
    }

    pub fn verify_index(&self, env: &SignedEnvelope) -> Result<(Vec<u8>, String), String> {
        self.as_policy().verify_index(env, None)
    }

    pub fn verify_manifest(&self, env: &SignedEnvelope, pack_name: &str) -> Result<(Vec<u8>, String), String> {
        self.as_policy().verify_manifest(env, pack_name, None)
    }

    pub fn flat_keys(&self) -> Vec<HybridPublicKey> {
        match self {
            OwnedTrustPolicy::Dynamic(ks) => ks
                .keys
                .iter()
                .filter(|(e, _)| e.has_role("pack") || e.has_role("index"))
                .map(|(_, pk)| pk.clone())
                .collect(),
        }
    }
}

pub enum TrustPolicy<'a> {
    Dynamic(&'a crate::client_trust::VerifiedKeyset),
    Static(&'a [HybridPublicKey]),
}

impl<'a> TrustPolicy<'a> {
    fn is_empty(&self) -> bool {
        match self {
            TrustPolicy::Dynamic(ks) => ks.keys.is_empty(),
            TrustPolicy::Static(keys) => keys.is_empty(),
        }
    }

    fn verify_index(
        &self,
        env: &SignedEnvelope,
        required_key_ids: Option<&[String]>,
    ) -> Result<(Vec<u8>, String), String> {
        let (bytes, primary, _) = self.verify_index_with_signers(env, required_key_ids)?;
        Ok((bytes, primary))
    }

    fn verify_index_with_signers(
        &self,
        env: &SignedEnvelope,
        required_key_ids: Option<&[String]>,
    ) -> Result<(Vec<u8>, String, Vec<String>), String> {
        match self {
            TrustPolicy::Dynamic(ks) => ks.verify_index_envelope_with_signers(env, required_key_ids),
            TrustPolicy::Static(keys) => match required_key_ids {
                None => {
                    let (bytes, kid) = verify_envelope_for_key(env, CTX_INDEX, keys, None)?;
                    Ok((bytes, kid.clone(), vec![kid]))
                }
                Some([single]) => {
                    let (bytes, kid) = verify_envelope_for_key(env, CTX_INDEX, keys, Some(single.as_str()))?;
                    Ok((bytes, kid.clone(), vec![kid]))
                }
                Some(many) => {
                    let (bytes, signers) = crate::crypto::verify_envelope_threshold(env, CTX_INDEX, keys, 1)?;
                    let kid = crate::client_trust::enforce_required_signer(&signers, Some(many))?;
                    Ok((bytes, kid, signers))
                }
            },
        }
    }

    fn verify_index_pack_scope(
        &self,
        verified_signers: &[String],
        old_index: Option<&IndexPayload>,
        new_index: &IndexPayload,
    ) -> Result<(), String> {
        let TrustPolicy::Dynamic(ks) = self else {
            return Ok(());
        };
        let mut affected = BTreeSet::new();
        let old_map: HashMap<&str, &IndexPackInfo> = old_index
            .map(|oi| oi.packs.iter().map(|p| (p.name.as_str(), p)).collect())
            .unwrap_or_default();
        let new_map: HashMap<&str, &IndexPackInfo> = new_index
            .packs
            .iter()
            .map(|p| (p.name.as_str(), p))
            .collect();
        for (name, new_pack) in &new_map {
            match old_map.get(name) {
                None => {
                    affected.insert((*name).to_string());
                }
                Some(old_pack) if *old_pack != *new_pack => {
                    affected.insert((*name).to_string());
                }
                _ => {}
            }
        }
        for name in old_map.keys() {
            if !new_map.contains_key(name) {
                affected.insert((*name).to_string());
            }
        }
        let installer_changed = match old_index {
            None => new_index.installer.is_some() || new_index.installer_sha256.is_some(),
            Some(oi) => oi.installer != new_index.installer || oi.installer_sha256 != new_index.installer_sha256,
        };
        ks.verify_index_pack_scope(verified_signers, &affected, installer_changed)
    }

    fn verify_manifest(
        &self,
        env: &SignedEnvelope,
        pack_name: &str,
        required_key_ids: Option<&[String]>,
    ) -> Result<(Vec<u8>, String), String> {
        match self {
            TrustPolicy::Dynamic(ks) => ks.verify_pack_manifest_envelope(env, pack_name, required_key_ids),
            TrustPolicy::Static(keys) => match required_key_ids {
                None => verify_envelope_for_key(env, CTX_MANIFEST, keys, None),
                Some([single]) => verify_envelope_for_key(env, CTX_MANIFEST, keys, Some(single.as_str())),
                Some(many) => {
                    let (bytes, signers) = crate::crypto::verify_envelope_threshold(env, CTX_MANIFEST, keys, 1)?;
                    let kid = crate::client_trust::enforce_required_signer(&signers, Some(many))?;
                    Ok((bytes, kid))
                }
            },
        }
    }

    fn key_label(&self, key_id: &str) -> Option<String> {
        match self {
            TrustPolicy::Dynamic(ks) => ks
                .keys
                .iter()
                .find(|(e, _)| e.key_id == key_id)
                .and_then(|(e, _)| e.label.clone()),
            TrustPolicy::Static(keys) => key_label(keys, key_id),
        }
    }
}

fn verify_bundle_reader<R: Read + Seek>(
    z: &mut ZipArchive<R>,
    data_dir: &Path,
    policy: &TrustPolicy<'_>,
    required_key_ids: Option<&[String]>,
    insecure_dev: bool,
) -> Result<VerifiedBundle, String> {
    if policy.is_empty() {
        return Err("server has no trusted public keys configured".into());
    }
    if z.len() > MAX_BUNDLE_ENTRIES {
        return Err(format!(
            "bundle contains too many zip entries ({} > {MAX_BUNDLE_ENTRIES})",
            z.len()
        ));
    }

    let meta_bytes = read_zip_entry_opt(z, "bundle.json", MAX_META_ENTRY_BYTES)?
        .ok_or_else(|| "bundle missing bundle.json".to_string())?;
    let meta: BundleMeta = serde_json::from_slice(&meta_bytes)
        .map_err(|e| format!("parse bundle.json: {e}"))?;
    if meta.format != BUNDLE_FORMAT {
        return Err(format!("unsupported bundle format '{}'", meta.format));
    }
    if meta.action != "publish" && meta.action != "unpublish" {
        return Err(format!("unsupported bundle action '{}'", meta.action));
    }

    // 1. Verify signed packs/index.json (with key binding aware dual-signature verification)
    let idx_raw = read_zip_entry_opt(z, "packs/index.json", MAX_META_ENTRY_BYTES)?
        .ok_or_else(|| "bundle missing packs/index.json".to_string())?;
    let index_envelope: SignedEnvelope = serde_json::from_slice(&idx_raw)
        .map_err(|e| format!("parse packs/index.json envelope: {e}"))?;
    let (idx_bytes, index_key_id, index_signers) =
        policy
            .verify_index_with_signers(&index_envelope, required_key_ids)
            .map_err(|e| format!("packs/index.json signature INVALID: {e}"))?;
    let index_payload: IndexPayload = serde_json::from_slice(&idx_bytes)
        .map_err(|e| format!("parse packs/index.json payload: {e}"))?;
    validate_index_payload(&index_payload, insecure_dev)?;

    let old_index = read_existing_index(&data_dir.join("packs/index.json"));
    let old_idx_rev = old_index.as_ref().map(|i| i.revision).unwrap_or(0);
    if index_payload.revision <= old_idx_rev {
        return Err(format!(
            "packs/index.json: non-monotonic revision {} (server is already at revision {}; re-fetch and re-sign)",
            index_payload.revision, old_idx_rev
        ));
    }
    policy.verify_index_pack_scope(&index_signers, old_index.as_ref(), &index_payload)?;

    // 2. Scan all entries in the zip strictly (bounded decompression; stream-hash blobs without buffering in RAM)
    let mut total_uncompressed: u64 = (meta_bytes.len() + idx_raw.len()) as u64;
    let mut meta_ram_bytes: u64 = total_uncompressed;
    let allowed_index_variants: HashSet<(&str, &str)> = index_payload
        .packs
        .iter()
        .flat_map(|p| p.variants.keys().map(move |vn| (p.name.as_str(), vn.as_str())))
        .collect();
    let mut blob_sizes: HashMap<String, u64> = HashMap::new();
    let mut blob_entries: Vec<(String, String)> = Vec::new();
    let mut manifest_entries: Vec<(String, String, Vec<u8>)> = Vec::new();
    // (dest_rel_path, zip_name, actual_sha256, aux_kind)
    let mut aux_candidates: Vec<(PathBuf, String, String, Option<(String, String, String)>)> = Vec::new();
    let mut seen_zip_names = HashSet::new();

    for i in 0..z.len() {
        let entry = z
            .by_index(i)
            .map_err(|e| format!("read zip entry {i}: {e}"))?;
        if entry.is_dir() {
            continue;
        }
        let name = entry.name().to_string();
        if !seen_zip_names.insert(name.clone()) {
            return Err(format!("duplicate entry in bundle: '{name}'"));
        }
        if name == "bundle.json" || name == "packs/index.json" {
            continue;
        }
        if name.contains("..") || name.starts_with('/') || name.contains('\\') {
            return Err(format!("unsafe path inside bundle: '{name}'"));
        }

        let parts: Vec<&str> = name.split('/').collect();
        if parts.len() == 2 && parts[0] == "blobs" {
            let sha = parts[1];
            if !SHA256_RE.is_match(sha) {
                return Err(format!("invalid blob name in bundle: '{name}'"));
            }
            let (actual, sz) = hash_limited_stream(
                entry,
                MAX_BLOB_ENTRY_BYTES,
                &mut total_uncompressed,
                &format!("bundle blob '{name}'"),
            )?;
            if actual != sha {
                return Err(format!(
                    "CORRUPT BLOB in bundle: blobs/{sha} actually hashes to {actual}"
                ));
            }
            blob_sizes.insert(sha.to_string(), sz);
            blob_entries.push((sha.to_string(), name));
        } else if parts.len() == 4
            && parts[0] == "packs"
            && is_valid_pack_name(parts[1])
            && is_valid_variant_name(parts[2])
        {
            match parts[3] {
                "manifest.json" => {
                    if !allowed_index_variants.contains(&(parts[1], parts[2])) {
                        return Err(format!(
                            "{}/{}: manifest is not listed in signed packs/index.json",
                            parts[1], parts[2]
                        ));
                    }
                    let remaining_meta = MAX_TOTAL_META_RAM_BYTES.saturating_sub(meta_ram_bytes);
                    if remaining_meta == 0 {
                        return Err(format!(
                            "bundle metadata exceeds maximum in-memory limit ({MAX_TOTAL_META_RAM_BYTES} bytes)"
                        ));
                    }
                    let cap = MAX_META_ENTRY_BYTES.min(remaining_meta);
                    let buf = read_limited_bytes(entry, cap, &format!("manifest '{name}'"))?;
                    meta_ram_bytes = meta_ram_bytes.saturating_add(buf.len() as u64);
                    total_uncompressed = total_uncompressed
                        .checked_add(buf.len() as u64)
                        .ok_or_else(|| "bundle uncompressed size overflow".to_string())?;
                    if total_uncompressed > MAX_TOTAL_UNCOMPRESSED_BYTES {
                        return Err("bundle total uncompressed size exceeds limit".into());
                    }
                    manifest_entries.push((parts[1].to_string(), parts[2].to_string(), buf));
                }
                "pack.mrpack" | "prism.zip" => {
                    let (actual, _) = hash_limited_stream(
                        entry,
                        MAX_BLOB_ENTRY_BYTES,
                        &mut total_uncompressed,
                        &format!("launcher bundle '{name}'"),
                    )?;
                    aux_candidates.push((
                        PathBuf::from(&name),
                        name.clone(),
                        actual,
                        Some((
                            parts[1].to_string(),
                            parts[2].to_string(),
                            parts[3].to_string(),
                        )),
                    ));
                }
                _ => return Err(format!("unexpected file in bundle: '{name}'")),
            }
        } else if name == "packsync-installer.jar" {
            let (actual, _) = hash_limited_stream(
                entry,
                MAX_BLOB_ENTRY_BYTES,
                &mut total_uncompressed,
                "packsync-installer.jar",
            )?;
            aux_candidates.push((PathBuf::from("packsync-installer.jar"), name, actual, None));
        } else {
            return Err(format!("unexpected file in bundle: '{name}'"));
        }
    }

    // 3. Verify every manifest signature, scope, revision, and referenced local blobs
    manifest_entries.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
    let blobs_dir = data_dir.join("blobs");
    let draft_blobs_dir = data_dir.join(DRAFT_BLOBS_DIR);
    let mut manifests = Vec::with_capacity(manifest_entries.len());
    let mut variant_previews = Vec::with_capacity(manifest_entries.len());
    let mut signed_variants: HashSet<(String, String)> = HashSet::new();
    let mut reused_set = HashSet::new();
    let mut referenced_local_blobs: HashSet<String> = HashSet::new();
    let mut draft_blobs_to_promote: BTreeSet<String> = BTreeSet::new();
    let mut promoted_sizes: HashMap<String, u64> = HashMap::new();
    let mut pack_pins_cache: HashMap<String, (Option<u64>, Option<u64>)> = HashMap::new();

    for (pack, variant, raw) in manifest_entries {
        let env: SignedEnvelope = serde_json::from_slice(&raw)
            .map_err(|e| format!("{pack}/{variant}: parse manifest envelope: {e}"))?;
        let (payload_bytes, kid) =
            policy
                .verify_manifest(&env, &pack, required_key_ids)
                .map_err(|e| format!("{pack}/{variant} signature INVALID: {e}"))?;
        let payload: ManifestPayload = serde_json::from_slice(&payload_bytes)
            .map_err(|e| format!("{pack}/{variant}: parse manifest payload: {e}"))?;

        let old = read_existing_manifest(
            &data_dir
                .join("packs")
                .join(&pack)
                .join(&variant)
                .join("manifest.json"),
        );
        validate_manifest_payload(&pack, &variant, &payload, old.as_ref(), insecure_dev)?;

        // Ensure every manifest is listed in signed packs/index.json with matching file count & total bytes
        let idx_v = index_payload
            .packs
            .iter()
            .find(|p| p.name == pack)
            .and_then(|p| p.variants.get(&variant))
            .ok_or_else(|| {
                format!("{pack}/{variant}: manifest is not listed in signed packs/index.json")
            })?;
        let manifest_total_bytes: u64 = payload.files.iter().map(|e| e.size).sum();
        if idx_v.files != payload.files.len() || idx_v.bytes != manifest_total_bytes {
            return Err(format!(
                "{pack}/{variant}: signed packs/index.json counts ({} files / {} bytes) do not match manifest ({} files / {} bytes)",
                idx_v.files, idx_v.bytes, payload.files.len(), manifest_total_bytes
            ));
        }
        if let Some(exp_rev) = idx_v.revision
            && payload.revision != exp_rev
        {
            return Err(format!(
                "{pack}/{variant}: signed packs/index.json revision ({exp_rev}) does not match manifest revision ({})",
                payload.revision
            ));
        }
        if let Some(ref exp_sha) = idx_v.manifest_sha256 {
            let actual_sha = hex::encode(Sha256::digest(&payload_bytes));
            if !actual_sha.eq_ignore_ascii_case(exp_sha) {
                return Err(format!(
                    "{pack}/{variant}: signed packs/index.json manifest_sha256 ({exp_sha}) does not match manifest ({actual_sha})"
                ));
            }
        }

        // Check every local blob referenced by this manifest exists in bundle OR data/blobs/ with matching size
        let inferred_base = infer_base_url_from_index(&index_payload, &pack, &variant)
            .or_else(|| old_index.as_ref().and_then(|idx| infer_base_url_from_index(idx, &pack, &variant)));
        for f in &payload.files {
            let is_local = check_local_blob_url(&f.url, &f.sha256, inferred_base.as_deref(), None)
                .map_err(|e| format!("{pack}/{variant}: local blob URL for '{}' {e}", f.path))?;
            if is_local {
                referenced_local_blobs.insert(f.sha256.clone());
                let disk_path = blobs_dir.join(&f.sha256);
                if let Ok(meta) = fs::metadata(&disk_path)
                    && meta.is_file()
                {
                    if meta.len() != f.size {
                        return Err(format!(
                            "{pack}/{variant}: existing blob {} size mismatch on disk ({} != manifest {})",
                            f.sha256,
                            meta.len(),
                            f.size
                        ));
                    }
                    reused_set.insert(f.sha256.clone());
                } else if let Some(&bsz) = blob_sizes.get(&f.sha256) {
                    if bsz != f.size {
                        return Err(format!(
                            "{pack}/{variant}: blob {} size mismatch (manifest says {}, blob is {bsz})",
                            f.sha256, f.size
                        ));
                    }
                } else if let Ok(dmeta) = fs::metadata(draft_blobs_dir.join(&f.sha256))
                    && dmeta.is_file()
                {
                    if dmeta.len() != f.size {
                        return Err(format!(
                            "{pack}/{variant}: staged draft blob {} size mismatch on disk ({} != manifest {})",
                            f.sha256,
                            dmeta.len(),
                            f.size
                        ));
                    }
                    draft_blobs_to_promote.insert(f.sha256.clone());
                    promoted_sizes.insert(f.sha256.clone(), dmeta.len());
                } else {
                    return Err(format!(
                        "{pack}/{variant}: missing blob {} for '{}' (neither on server nor in bundle)",
                        f.sha256, f.path
                    ));
                }
            }
        }

        let (added, updated, removed) = diff_files(old.as_ref(), &payload.files);
        let disabled_states =
            compute_preview_disabled_states(old.as_ref(), &payload.files, &added, &updated, &removed);
        let url_changes = compute_preview_url_changes(old.as_ref(), &payload.files, &updated);
        let pack_pins = *pack_pins_cache
            .entry(pack.clone())
            .or_insert_with(|| pack_live_pins_from_disk(data_dir, old_index.as_ref(), &pack));
        let warnings =
            compute_variant_preview_warnings_with_pack_pins(old.as_ref(), pack_pins, &payload);
        let total_bytes: u64 = payload.files.iter().map(|e| e.size).sum();
        variant_previews.push(VariantPreview {
            pack: pack.clone(),
            variant: variant.clone(),
            old_revision: old.as_ref().map(|m| m.revision).unwrap_or(0),
            new_revision: payload.revision,
            signer_key_id: kid.clone(),
            signer_label: policy.key_label(&kid),
            expires: payload.expires.clone(),
            file_count: payload.files.len(),
            total_bytes,
            added,
            updated,
            removed,
            disabled_states,
            url_changes,
            old_min_keys_revision: old.as_ref().and_then(|m| m.min_keys_revision),
            min_keys_revision: payload.min_keys_revision,
            old_min_client_revision: old.as_ref().and_then(|m| m.min_client_revision),
            min_client_revision: payload.min_client_revision,
            warnings,
        });
        signed_variants.insert((pack.clone(), variant.clone()));
        manifests.push((pack, variant, env, payload, kid));
    }

    // 3b. Reject any blob in the bundle that is NOT referenced by a signed manifest in this bundle
    //     (prevents unverified/unsigned arbitrary file hosting via public /files/<sha256>).
    for (sha, zip_name) in &blob_entries {
        if !referenced_local_blobs.contains(sha) {
            return Err(format!(
                "bundle contains unreferenced blob '{zip_name}' not listed in any signed manifest in this bundle"
            ));
        }
    }

    // 4. Cryptographically verify EVERY auxiliary file (packsync-installer.jar, pack.mrpack, prism.zip)
    //    against the SHA-256 digest inside the signed index_payload!
    let mut aux_entries = Vec::with_capacity(aux_candidates.len());
    let mut provided_aux_names: HashSet<String> = HashSet::new();
    let mut has_installer_jar = false;
    let mut launcher_bundles = 0usize;

    for (dest_rel, zip_name, actual_sha, kind) in aux_candidates {
        match kind {
            None => {
                // packsync-installer.jar
                let expected = index_payload.installer_sha256.as_deref().ok_or_else(|| {
                    "bundle contains packsync-installer.jar, but signed packs/index.json has no installer_sha256"
                        .to_string()
                })?;
                if !actual_sha.eq_ignore_ascii_case(expected) {
                    return Err(format!(
                        "packsync-installer.jar SHA-256 mismatch: signed index expects {expected}, bundle has {actual_sha}"
                    ));
                }
                has_installer_jar = true;
                provided_aux_names.insert(zip_name.clone());
                aux_entries.push((dest_rel, zip_name, actual_sha));
            }
            Some((pack, variant, fname)) => {
                if !signed_variants.contains(&(pack.clone(), variant.clone())) {
                    return Err(format!(
                        "bundle contains '{zip_name}', but {pack}/{variant} is not among this bundle's signed manifests"
                    ));
                }
                let vi = index_payload
                    .packs
                    .iter()
                    .find(|p| p.name == pack)
                    .and_then(|p| p.variants.get(&variant))
                    .ok_or_else(|| {
                        format!(
                            "bundle contains '{zip_name}', but {pack}/{variant} is not in signed packs/index.json"
                        )
                    })?;
                let expected = match fname.as_str() {
                    "pack.mrpack" => vi.mrpack_sha256.as_deref(),
                    "prism.zip" => vi.prism_sha256.as_deref(),
                    _ => None,
                }
                .ok_or_else(|| {
                    format!(
                        "bundle contains '{zip_name}', but signed packs/index.json has no matching SHA-256 hash"
                    )
                })?;
                if !actual_sha.eq_ignore_ascii_case(expected) {
                    return Err(format!(
                        "{zip_name} SHA-256 mismatch: signed index expects {expected}, bundle has {actual_sha}"
                    ));
                }
                launcher_bundles += 1;
                provided_aux_names.insert(zip_name.clone());
                aux_entries.push((dest_rel, zip_name, actual_sha));
            }
        }
    }

    // 4b. Verify completeness: no updated manifest or auxiliary binary was stripped from the bundle
    verify_index_completeness(
        &index_payload,
        old_index.as_ref(),
        data_dir,
        &signed_variants,
        &provided_aux_names,
        has_installer_jar,
    )?;

    // 5. Verify removed_variants / removed_packs are NOT still listed in the signed index.json
    for (p, v) in &meta.removed_variants {
        if !is_valid_pack_name(p) || !is_valid_variant_name(v) {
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
        if !is_valid_pack_name(p) {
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
    for (sha, sz) in &blob_sizes {
        if !blobs_dir.join(sha).is_file() {
            new_blobs_count += 1;
            new_blobs_bytes += *sz;
        }
    }
    for (sha, sz) in &promoted_sizes {
        if !blob_sizes.contains_key(sha) && !blobs_dir.join(sha).is_file() {
            new_blobs_count += 1;
            new_blobs_bytes += *sz;
        }
    }

    let preview = ReleasePreview {
        action: meta.action.clone(),
        index_old_revision: old_idx_rev,
        index_new_revision: index_payload.revision,
        index_signer_key_id: index_key_id.clone(),
        index_signer_label: policy.key_label(&index_key_id),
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
        blob_entries,
        draft_blobs_to_promote,
        aux_entries,
        preview,
    })
}

/// Removes any valid pack or variant directory under `data/packs/` that is no longer present in the
/// committed signed `index_payload`, ensuring omitted `removed_packs`/`removed_variants` never leave
/// orphaned manifests served publicly or pinning blobs against GC.
fn prune_orphaned_pack_dirs(packs_dir: &Path, index_payload: &IndexPayload) -> Result<(), String> {
    if !packs_dir.is_dir() {
        return Ok(());
    }
    let active_packs: HashMap<&str, &BTreeMap<String, IndexVariantInfo>> = index_payload
        .packs
        .iter()
        .map(|p| (p.name.as_str(), &p.variants))
        .collect();

    let mut removed_top = false;
    for entry in fs::read_dir(packs_dir).map_err(|e| format!("read {}: {e}", packs_dir.display()))? {
        let entry = entry.map_err(|e| format!("read dir entry: {e}"))?;
        let ppath = entry.path();
        if !ppath.is_dir() {
            continue;
        }
        let pname = entry.file_name().to_string_lossy().into_owned();
        if !is_valid_pack_name(&pname) {
            continue;
        }
        match active_packs.get(pname.as_str()) {
            None => {
                fs::remove_dir_all(&ppath)
                    .map_err(|e| format!("prune orphaned pack '{pname}': {e}"))?;
                removed_top = true;
            }
            Some(variants) => {
                let mut removed_var = false;
                for ventry in fs::read_dir(&ppath).map_err(|e| format!("read {}: {e}", ppath.display()))? {
                    let ventry = ventry.map_err(|e| format!("read dir entry: {e}"))?;
                    let vpath = ventry.path();
                    if !vpath.is_dir() {
                        continue;
                    }
                    let vname = ventry.file_name().to_string_lossy().into_owned();
                    if !is_valid_variant_name(&vname) {
                        continue;
                    }
                    if !variants.contains_key(&vname) {
                        fs::remove_dir_all(&vpath)
                            .map_err(|e| format!("prune orphaned variant '{pname}/{vname}': {e}"))?;
                        removed_var = true;
                    }
                }
                if removed_var {
                    let _ = fsync_dir(&ppath);
                }
            }
        }
    }
    if removed_top {
        let _ = fsync_dir(packs_dir);
    }
    Ok(())
}

/// Removes stale auxiliary archives (`pack.mrpack`, `prism.zip`, `packsync-installer.jar`)
/// on disk when the newly committed signed `index_payload` no longer declares them.
fn prune_stale_aux_files(data_dir: &Path, index_payload: &IndexPayload) -> Result<(), String> {
    if index_payload.installer.is_none() {
        let inst = data_dir.join("packsync-installer.jar");
        if inst.is_file() {
            fs::remove_file(&inst)
                .map_err(|e| format!("prune stale packsync-installer.jar: {e}"))?;
            let _ = fsync_dir(data_dir);
        }
    }
    let packs_dir = data_dir.join("packs");
    for p in &index_payload.packs {
        for (vn, vi) in &p.variants {
            let vdir = packs_dir.join(&p.name).join(vn);
            if !vdir.is_dir() {
                continue;
            }
            let mut changed = false;
            if vi.mrpack.is_none() {
                let mr = vdir.join("pack.mrpack");
                if mr.is_file() {
                    fs::remove_file(&mr)
                        .map_err(|e| format!("prune stale {}/{vn}/pack.mrpack: {e}", p.name))?;
                    changed = true;
                }
            }
            if vi.prism.is_none() {
                let pr = vdir.join("prism.zip");
                if pr.is_file() {
                    fs::remove_file(&pr)
                        .map_err(|e| format!("prune stale {}/{vn}/prism.zip: {e}", p.name))?;
                    changed = true;
                }
            }
            if changed {
                let _ = fsync_dir(&vdir);
            }
        }
    }
    Ok(())
}

fn apply_bundle_reader<R: Read + Seek>(
    z: &mut ZipArchive<R>,
    data_dir: &Path,
    policy: &TrustPolicy<'_>,
    required_key_ids: Option<&[String]>,
    actor_user: &str,
    auth_via: &str,
    insecure_dev: bool,
) -> Result<ReleasePreview, String> {
    let _lock = PublishLock::acquire(data_dir)?;
    // Re-verify under exclusive lock so revision monotonicity is race-free
    let verified = verify_bundle_reader(z, data_dir, policy, required_key_ids, insecure_dev)?;

    let blobs_dir = data_dir.join("blobs");
    let tmp_dir = data_dir.join("tmp");
    let packs_dir = data_dir.join("packs");
    fs::create_dir_all(&blobs_dir).map_err(|e| format!("create blobs dir: {e}"))?;
    fs::create_dir_all(&tmp_dir).map_err(|e| format!("create tmp dir: {e}"))?;

    // 1. Stream ALL new blobs directly from zip to disk atomically BEFORE touching any manifest
    let mut wrote_any_blob = false;
    for (sha, zip_name) in &verified.blob_entries {
        let dest = blobs_dir.join(sha);
        if dest.exists() {
            continue;
        }
        let mut entry = z
            .by_name(zip_name)
            .map_err(|e| format!("re-open '{zip_name}': {e}"))?;
        let mut tmp = tempfile::Builder::new()
            .prefix(".blob-")
            .tempfile_in(&tmp_dir)
            .map_err(|e| format!("create temp blob: {e}"))?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut written = 0u64;
        loop {
            let n = entry
                .read(&mut buf)
                .map_err(|e| format!("read '{zip_name}': {e}"))?;
            if n == 0 {
                break;
            }
            written += n as u64;
            if written > MAX_BLOB_ENTRY_BYTES {
                return Err(format!("blob '{zip_name}' exceeded size limit during extract"));
            }
            hasher.update(&buf[..n]);
            tmp.write_all(&buf[..n])
                .map_err(|e| format!("write blob {sha}: {e}"))?;
        }
        let actual = hex::encode(hasher.finalize());
        if actual != *sha {
            return Err(format!("blob {sha} hash mismatch on extract ({actual})"));
        }
        tmp.as_file()
            .sync_all()
            .map_err(|e| format!("fsync blob {sha}: {e}"))?;
        match tmp.persist_noclobber(&dest) {
            Ok(_) => wrote_any_blob = true,
            Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("rename blob {sha}: {}", e.error)),
        }
    }
    if wrote_any_blob {
        fsync_dir(&blobs_dir)?;
    }

    // 1b. Promote any referenced private draft blobs into public data/blobs/ (with SHA-256 re-verification)
    for sha in &verified.draft_blobs_to_promote {
        promote_draft_blob(data_dir, sha)?;
    }

    // 2. Stream cryptographically verified auxiliary files (launcher bundles & installer jar) without buffering in RAM
    for (rel, zip_name, expected_sha) in &verified.aux_entries {
        let dest = data_dir.join(rel);
        let parent = match dest.parent() {
            Some(p) if p.as_os_str().is_empty() => Path::new("."),
            Some(p) => p,
            None => return Err(format!("aux destination {} has no parent", dest.display())),
        };
        fs::create_dir_all(parent).map_err(|e| format!("create dir {}: {e}", parent.display()))?;
        let mut entry = z
            .by_name(zip_name)
            .map_err(|e| format!("re-open '{zip_name}': {e}"))?;
        let mut tmp = tempfile::Builder::new()
            .prefix(".aux-")
            .tempfile_in(parent)
            .map_err(|e| format!("create temp aux file: {e}"))?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut written = 0u64;
        loop {
            let n = entry
                .read(&mut buf)
                .map_err(|e| format!("read '{zip_name}': {e}"))?;
            if n == 0 {
                break;
            }
            written += n as u64;
            if written > MAX_BLOB_ENTRY_BYTES {
                return Err(format!("aux file '{zip_name}' exceeded size limit during extract"));
            }
            hasher.update(&buf[..n]);
            tmp.write_all(&buf[..n])
                .map_err(|e| format!("write aux '{zip_name}': {e}"))?;
        }
        let actual = hex::encode(hasher.finalize());
        if !actual.eq_ignore_ascii_case(expected_sha) {
            return Err(format!("aux file '{zip_name}' hash mismatch on extract ({actual})"));
        }
        tmp.as_file()
            .sync_all()
            .map_err(|e| format!("fsync aux '{zip_name}': {e}"))?;
        tmp.persist(&dest)
            .map_err(|e| format!("atomic rename aux to {}: {}", dest.display(), e.error))?;
        fsync_dir(parent)?;
    }

    // 3. Write signed manifests atomically
    let mut key_ids: BTreeSet<String> = BTreeSet::new();
    key_ids.insert(verified.index_key_id.clone());
    for (pack, variant, env, _, kid) in &verified.manifests {
        key_ids.insert(kid.clone());
        let dest = packs_dir.join(pack).join(variant).join("manifest.json");
        atomic_write_json(&dest, env)?;
    }

    // 4. Write signed packs/index.json atomically BEFORE pruning removed/stale artifacts
    atomic_write_json(&packs_dir.join("index.json"), &verified.index_envelope)?;

    // 5. Delete removed variants, removed packs, orphaned dirs, and stale auxiliary archives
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

    prune_orphaned_pack_dirs(&packs_dir, &verified.index_payload)?;
    prune_stale_aux_files(data_dir, &verified.index_payload)?;

    // Regenerate static data/index.html
    let key_id_vec: Vec<String> = key_ids.into_iter().collect();
    let idx_val = serde_json::to_value(&verified.index_payload).unwrap();
    write_index_html(&data_dir.join("index.html"), &idx_val, &key_id_vec)?;

    // 6. Audit log
    let aux_audit: Vec<Value> = verified
        .aux_entries
        .iter()
        .map(|(_, zip_name, sha)| json!({ "path": zip_name, "sha256": sha }))
        .collect();
    let mut details_map = serde_json::Map::new();
    details_map.insert("auth_via".into(), json!(auth_via));
    details_map.insert("index_revision".into(), json!(verified.index_payload.revision));
    details_map.insert("variants".into(), json!(verified.preview.variants));
    details_map.insert("removed_variants".into(), json!(verified.meta.removed_variants));
    details_map.insert("removed_packs".into(), json!(verified.meta.removed_packs));
    if verified.preview.has_installer_jar {
        details_map.insert("has_installer_jar".into(), json!(true));
        if let Some(ref isha) = verified.index_payload.installer_sha256 {
            details_map.insert("installer_sha256".into(), json!(isha));
        }
    }
    if verified.preview.launcher_bundles > 0 {
        details_map.insert("launcher_bundles".into(), json!(verified.preview.launcher_bundles));
    }
    if !aux_audit.is_empty() {
        details_map.insert("aux_files".into(), Value::Array(aux_audit));
    }

    append_audit_log(
        data_dir,
        &AuditLogEntry {
            timestamp: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            user: actor_user.to_string(),
            action: format!("remote-{}", verified.meta.action),
            key_ids: key_id_vec,
            details: Value::Object(details_map),
        },
    )?;

    Ok(verified.preview)
}

#[allow(dead_code)]
pub fn preview_psbundle(
    bundle_bytes: &[u8],
    data_dir: &Path,
    trusted_keys: &[HybridPublicKey],
    required_key_id: Option<&str>,
) -> Result<ReleasePreview, String> {
    let mut z = ZipArchive::new(Cursor::new(bundle_bytes))
        .map_err(|e| format!("invalid .psbundle archive: {e}"))?;
    let req_vec = required_key_id.map(|k| vec![k.to_string()]);
    let verified = verify_bundle_reader(&mut z, data_dir, &TrustPolicy::Static(trusted_keys), req_vec.as_deref(), false)?;
    Ok(verified.preview)
}

pub fn preview_psbundle_file_with_policy(
    bundle_path: &Path,
    data_dir: &Path,
    policy: &TrustPolicy<'_>,
    required_key_ids: Option<&[String]>,
    insecure_dev: bool,
) -> Result<ReleasePreview, String> {
    let f = File::open(bundle_path).map_err(|e| format!("open bundle: {e}"))?;
    let mut z = ZipArchive::new(f).map_err(|e| format!("invalid .psbundle archive: {e}"))?;
    let verified = verify_bundle_reader(&mut z, data_dir, policy, required_key_ids, insecure_dev)?;
    Ok(verified.preview)
}

#[allow(dead_code)]
pub fn preview_psbundle_file(
    bundle_path: &Path,
    data_dir: &Path,
    trusted_keys: &[HybridPublicKey],
    required_key_id: Option<&str>,
    insecure_dev: bool,
) -> Result<ReleasePreview, String> {
    let req_vec = required_key_id.map(|k| vec![k.to_string()]);
    preview_psbundle_file_with_policy(
        bundle_path,
        data_dir,
        &TrustPolicy::Static(trusted_keys),
        req_vec.as_deref(),
        insecure_dev,
    )
}

#[allow(dead_code)]
pub fn apply_psbundle(
    bundle_bytes: &[u8],
    data_dir: &Path,
    trusted_keys: &[HybridPublicKey],
    required_key_id: Option<&str>,
    actor_user: &str,
    auth_via: &str,
) -> Result<ReleasePreview, String> {
    let mut z = ZipArchive::new(Cursor::new(bundle_bytes))
        .map_err(|e| format!("invalid .psbundle archive: {e}"))?;
    let req_vec = required_key_id.map(|k| vec![k.to_string()]);
    apply_bundle_reader(
        &mut z,
        data_dir,
        &TrustPolicy::Static(trusted_keys),
        req_vec.as_deref(),
        actor_user,
        auth_via,
        false,
    )
}

pub fn apply_psbundle_file_with_policy(
    bundle_path: &Path,
    data_dir: &Path,
    policy: &TrustPolicy<'_>,
    required_key_ids: Option<&[String]>,
    actor_user: &str,
    auth_via: &str,
    insecure_dev: bool,
) -> Result<ReleasePreview, String> {
    let f = File::open(bundle_path).map_err(|e| format!("open bundle: {e}"))?;
    let mut z = ZipArchive::new(f).map_err(|e| format!("invalid .psbundle archive: {e}"))?;
    apply_bundle_reader(&mut z, data_dir, policy, required_key_ids, actor_user, auth_via, insecure_dev)
}

#[allow(dead_code)]
pub fn apply_psbundle_file(
    bundle_path: &Path,
    data_dir: &Path,
    trusted_keys: &[HybridPublicKey],
    required_key_id: Option<&str>,
    actor_user: &str,
    auth_via: &str,
    insecure_dev: bool,
) -> Result<ReleasePreview, String> {
    let req_vec = required_key_id.map(|k| vec![k.to_string()]);
    apply_psbundle_file_with_policy(
        bundle_path,
        data_dir,
        &TrustPolicy::Static(trusted_keys),
        req_vec.as_deref(),
        actor_user,
        auth_via,
        insecure_dev,
    )
}

#[allow(dead_code)]
pub fn apply_commit_request(
    req: PublishCommitRequest,
    data_dir: &Path,
    trusted_keys: &[HybridPublicKey],
    required_key_id: Option<&str>,
    actor_user: &str,
    auth_via: &str,
    insecure_dev: bool,
) -> Result<ReleasePreview, String> {
    let req_vec = required_key_id.map(|k| vec![k.to_string()]);
    apply_commit_request_with_policy(
        req,
        data_dir,
        &TrustPolicy::Static(trusted_keys),
        req_vec.as_deref(),
        actor_user,
        auth_via,
        insecure_dev,
    )
}

/// Verifies and atomically commits a direct `POST /api/admin/publish` request (after blobs were uploaded via PUT).
pub fn apply_commit_request_with_policy(
    req: PublishCommitRequest,
    data_dir: &Path,
    policy: &TrustPolicy<'_>,
    required_key_ids: Option<&[String]>,
    actor_user: &str,
    auth_via: &str,
    insecure_dev: bool,
) -> Result<ReleasePreview, String> {
    if policy.is_empty() {
        return Err("server has no trusted public keys configured".into());
    }
    if req.action != "publish" && req.action != "unpublish" {
        return Err(format!("unsupported action '{}'", req.action));
    }

    let _lock = PublishLock::acquire(data_dir)?;
    let blobs_dir = data_dir.join("blobs");
    let draft_blobs_dir = data_dir.join(DRAFT_BLOBS_DIR);
    let packs_dir = data_dir.join("packs");

    // 1. Verify signed index.json
    let (idx_bytes, index_key_id, index_signers) =
        policy
            .verify_index_with_signers(&req.index_envelope, required_key_ids)
            .map_err(|e| format!("packs/index.json signature INVALID: {e}"))?;
    let index_payload: IndexPayload = serde_json::from_slice(&idx_bytes)
        .map_err(|e| format!("parse index payload: {e}"))?;
    validate_index_payload(&index_payload, insecure_dev)?;

    let old_index = read_existing_index(&packs_dir.join("index.json"));
    let old_idx_rev = old_index.as_ref().map(|i| i.revision).unwrap_or(0);
    if index_payload.revision <= old_idx_rev {
        return Err(format!(
            "packs/index.json: non-monotonic revision {} (server is already at revision {})",
            index_payload.revision, old_idx_rev
        ));
    }
    policy.verify_index_pack_scope(&index_signers, old_index.as_ref(), &index_payload)?;

    // 2. Verify all manifests + confirm all referenced local blobs ALREADY exist on disk
    let mut verified_manifests = Vec::with_capacity(req.manifests.len());
    let mut variant_previews = Vec::with_capacity(req.manifests.len());
    let mut key_ids = BTreeSet::new();
    key_ids.insert(index_key_id.clone());
    let mut reused_blobs = HashSet::new();
    let mut draft_blobs_to_promote: BTreeSet<String> = BTreeSet::new();
    let mut promoted_bytes: u64 = 0;
    let mut seen_variants: HashSet<(String, String)> = HashSet::new();
    let mut pack_pins_cache: HashMap<String, (Option<u64>, Option<u64>)> = HashMap::new();

    for m in req.manifests {
        if !is_valid_pack_name(&m.pack) || !is_valid_variant_name(&m.variant) {
            return Err(format!("invalid pack/variant '{}/{}'", m.pack, m.variant));
        }
        if !seen_variants.insert((m.pack.clone(), m.variant.clone())) {
            return Err(format!("duplicate manifest entry for '{}/{}'", m.pack, m.variant));
        }
        let (pbytes, kid) =
            policy
                .verify_manifest(&m.envelope, &m.pack, required_key_ids)
                .map_err(|e| format!("{}/{} signature INVALID: {e}", m.pack, m.variant))?;
        let payload: ManifestPayload = serde_json::from_slice(&pbytes)
            .map_err(|e| format!("{}/{} parse payload: {e}", m.pack, m.variant))?;
        let old = read_existing_manifest(
            &packs_dir.join(&m.pack).join(&m.variant).join("manifest.json"),
        );
        validate_manifest_payload(&m.pack, &m.variant, &payload, old.as_ref(), insecure_dev)?;
        let idx_v = index_payload
            .packs
            .iter()
            .find(|p| p.name == m.pack)
            .and_then(|p| p.variants.get(&m.variant))
            .ok_or_else(|| {
                format!("{}/{}: manifest is not listed in signed packs/index.json", m.pack, m.variant)
            })?;
        let manifest_total_bytes: u64 = payload.files.iter().map(|e| e.size).sum();
        if idx_v.files != payload.files.len() || idx_v.bytes != manifest_total_bytes {
            return Err(format!(
                "{}/{}: signed packs/index.json counts ({} files / {} bytes) do not match manifest ({} files / {} bytes)",
                m.pack, m.variant, idx_v.files, idx_v.bytes, payload.files.len(), manifest_total_bytes
            ));
        }
        if let Some(exp_rev) = idx_v.revision
            && payload.revision != exp_rev
        {
            return Err(format!(
                "{}/{}: signed packs/index.json revision ({exp_rev}) does not match manifest revision ({})",
                m.pack, m.variant, payload.revision
            ));
        }
        if let Some(ref exp_sha) = idx_v.manifest_sha256 {
            let actual_sha = hex::encode(Sha256::digest(&pbytes));
            if !actual_sha.eq_ignore_ascii_case(exp_sha) {
                return Err(format!(
                    "{}/{}: signed packs/index.json manifest_sha256 ({exp_sha}) does not match manifest ({actual_sha})",
                    m.pack, m.variant
                ));
            }
        }

        let inferred_base = infer_base_url_from_index(&index_payload, &m.pack, &m.variant)
            .or_else(|| old_index.as_ref().and_then(|idx| infer_base_url_from_index(idx, &m.pack, &m.variant)));
        for f in &payload.files {
            let is_local = check_local_blob_url(&f.url, &f.sha256, inferred_base.as_deref(), None)
                .map_err(|e| format!("{}/{}: local blob URL for '{}' {e}", m.pack, m.variant, f.path))?;
            if is_local {
                let bpath = blobs_dir.join(&f.sha256);
                let dpath = draft_blobs_dir.join(&f.sha256);
                if let Ok(meta) = fs::metadata(&bpath)
                    && meta.is_file()
                {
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
                } else if let Ok(meta) = fs::metadata(&dpath)
                    && meta.is_file()
                {
                    if meta.len() != f.size {
                        return Err(format!(
                            "{}/{}: staged blob {} size mismatch on disk ({} != {})",
                            m.pack,
                            m.variant,
                            f.sha256,
                            meta.len(),
                            f.size
                        ));
                    }
                    if draft_blobs_to_promote.insert(f.sha256.clone()) {
                        promoted_bytes = promoted_bytes.saturating_add(meta.len());
                    }
                } else {
                    return Err(format!(
                        "{}/{}: missing blob {} for '{}' — upload blobs before committing",
                        m.pack, m.variant, f.sha256, f.path
                    ));
                }
            }
        }

        let (added, updated, removed) = diff_files(old.as_ref(), &payload.files);
        let disabled_states =
            compute_preview_disabled_states(old.as_ref(), &payload.files, &added, &updated, &removed);
        let url_changes = compute_preview_url_changes(old.as_ref(), &payload.files, &updated);
        let pack_pins = *pack_pins_cache
            .entry(m.pack.clone())
            .or_insert_with(|| pack_live_pins_from_disk(data_dir, old_index.as_ref(), &m.pack));
        let warnings =
            compute_variant_preview_warnings_with_pack_pins(old.as_ref(), pack_pins, &payload);
        let total_bytes: u64 = payload.files.iter().map(|e| e.size).sum();
        key_ids.insert(kid.clone());
        variant_previews.push(VariantPreview {
            pack: m.pack.clone(),
            variant: m.variant.clone(),
            old_revision: old.as_ref().map(|x| x.revision).unwrap_or(0),
            new_revision: payload.revision,
            signer_key_id: kid.clone(),
            signer_label: policy.key_label(&kid),
            expires: payload.expires.clone(),
            file_count: payload.files.len(),
            total_bytes,
            added,
            updated,
            removed,
            disabled_states,
            url_changes,
            old_min_keys_revision: old.as_ref().and_then(|x| x.min_keys_revision),
            min_keys_revision: payload.min_keys_revision,
            old_min_client_revision: old.as_ref().and_then(|x| x.min_client_revision),
            min_client_revision: payload.min_client_revision,
            warnings,
        });
        verified_manifests.push((m.pack, m.variant, m.envelope));
    }

    // 2b. Verify every pack/variant and auxiliary digest in signed index.json is satisfied by this commit or disk
    verify_index_completeness(
        &index_payload,
        old_index.as_ref(),
        data_dir,
        &seen_variants,
        &HashSet::new(),
        false,
    )?;

    // 3. Validate removals against signed index.json
    for (p, v) in &req.removed_variants {
        if !is_valid_pack_name(p) || !is_valid_variant_name(v) {
            return Err(format!("invalid removed_variant '{p}/{v}'"));
        }
        if let Some(ip) = index_payload.packs.iter().find(|ip| &ip.name == p)
            && ip.variants.contains_key(v)
        {
            return Err(format!("removed variant '{p}/{v}' is still listed in index.json"));
        }
    }
    for p in &req.removed_packs {
        if !is_valid_pack_name(p) {
            return Err(format!("invalid removed_pack '{p}'"));
        }
        if index_payload.packs.iter().any(|ip| &ip.name == p) {
            return Err(format!("removed pack '{p}' is still listed in index.json"));
        }
    }

    // 4. Promote staged/draft blobs, commit manifests & index.json atomically BEFORE pruning removals/stale aux
    for sha in &draft_blobs_to_promote {
        promote_draft_blob(data_dir, sha)?;
    }
    for (pack, variant, env) in &verified_manifests {
        atomic_write_json(&packs_dir.join(pack).join(variant).join("manifest.json"), env)?;
    }
    atomic_write_json(&packs_dir.join("index.json"), &req.index_envelope)?;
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
    prune_orphaned_pack_dirs(&packs_dir, &index_payload)?;
    prune_stale_aux_files(data_dir, &index_payload)?;
    let key_id_vec: Vec<String> = key_ids.into_iter().collect();
    let idx_val = serde_json::to_value(&index_payload).unwrap();
    write_index_html(&data_dir.join("index.html"), &idx_val, &key_id_vec)?;

    let preview = ReleasePreview {
        action: req.action.clone(),
        index_old_revision: old_idx_rev,
        index_new_revision: index_payload.revision,
        index_signer_key_id: index_key_id.clone(),
        index_signer_label: policy.key_label(&index_key_id),
        variants: variant_previews,
        removed_variants: req.removed_variants.clone(),
        removed_packs: req.removed_packs.clone(),
        new_blobs: draft_blobs_to_promote.len(),
        new_blobs_bytes: promoted_bytes,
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

// =============================================================================
// Client-side offline signing commands: `bundle`, `bundle-unpublish`, `push`, `push-unpublish`
// =============================================================================

fn remote_agent() -> ureq::Agent {
    let cfg = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(120)))
        .http_status_as_error(false)
        .max_redirects(0)
        .build();
    ureq::Agent::new_with_config(cfg)
}

fn verify_remote_envelope(
    env: &SignedEnvelope,
    ctx: &str,
    pack_name: Option<&str>,
    trusted_policy: Option<&TrustPolicy<'_>>,
    fallback_keys: &[HybridPublicKey],
    what: &str,
) -> Result<Vec<u8>, String> {
    if let Some(policy) = trusted_policy {
        let res = match (ctx, pack_name) {
            (CTX_INDEX, _) => policy.verify_index(env, None),
            (CTX_MANIFEST, Some(pack)) => policy.verify_manifest(env, pack, None),
            _ => match policy {
                TrustPolicy::Static(keys) => verify_envelope(env, ctx, keys),
                TrustPolicy::Dynamic(ks) => {
                    let keys: Vec<HybridPublicKey> = ks.keys.iter().map(|(_, pk)| pk.clone()).collect();
                    verify_envelope(env, ctx, &keys)
                }
            },
        };
        let (bytes, _kid) = res
            .map_err(|e| format!("remote {what} signature INVALID against trusted keys/policy: {e}"))?;
        return Ok(bytes);
    }
    if !fallback_keys.is_empty() {
        return verify_envelope(env, ctx, fallback_keys)
            .map(|(bytes, _kid)| bytes)
            .map_err(|e| {
                format!(
                    "remote {what} signature could not be verified with your local signing key ({e});                      run `packsync-srv trust init --server <url> --root-keys packsync-root.json` (or pass --root-keys) to verify multi-maintainer releases                      (refusing to merge/sign unverified remote state)"
                )
            });
    }
    Err(format!(
        "cannot verify remote {what}: no trusted public keys available (run `packsync-srv trust init --server <url> --root-keys packsync-root.json`)"
    ))
}

fn fetch_remote_index(
    agent: &ureq::Agent,
    server_url: &str,
    trusted_policy: Option<&TrustPolicy<'_>>,
    fallback_keys: &[HybridPublicKey],
    insecure_dev: bool,
) -> Result<Option<IndexPayload>, String> {
    let url = format!("{}/packs/index.json", server_url.trim_end_matches('/'));
    let mut resp = agent
        .get(&url)
        .header("Cache-Control", "no-cache")
        .call()
        .map_err(|e| format!("fetch {url}: {e}"))?;
    let status = resp.status().as_u16();
    if status == 404 {
        let prev = known_index_revision(server_url);
        if prev > 0 {
            return Err(format!(
                "ROLLBACK DETECTED for {server_url} packs/index.json: server returned HTTP 404, but this workstation previously verified revision {prev}"
            ));
        }
        return Ok(None);
    }
    if status != 200 {
        return Err(format!("GET {url} returned HTTP {status}"));
    }
    let env: SignedEnvelope = resp
        .body_mut()
        .read_json()
        .map_err(|e| format!("parse remote index envelope: {e}"))?;
    let raw = verify_remote_envelope(&env, CTX_INDEX, None, trusted_policy, fallback_keys, "packs/index.json")?;
    let idx: IndexPayload =
        serde_json::from_slice(&raw).map_err(|e| format!("parse remote index JSON: {e}"))?;
    validate_index_payload(&idx, insecure_dev || server_url.starts_with("http://127.0.0.1") || server_url.starts_with("http://localhost") || server_url.starts_with("http://[::1]"))?;
    check_known_index_revision(server_url, idx.revision)?;
    let active_scopes: HashSet<String> = idx
        .packs
        .iter()
        .flat_map(|p| p.variants.keys().map(move |vn| format!("{}/{vn}", p.name)))
        .collect();
    record_known_index_state(server_url, idx.revision, &active_scopes);
    Ok(Some(idx))
}

fn fetch_remote_manifest(
    agent: &ureq::Agent,
    server_url: &str,
    pack: &str,
    variant: &str,
    trusted_policy: Option<&TrustPolicy<'_>>,
    fallback_keys: &[HybridPublicKey],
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
        let prev = known_manifest_revision(server_url, pack, variant);
        if prev > 0 {
            return Err(format!(
                "ROLLBACK DETECTED for {server_url} {pack}/{variant}: server returned HTTP 404, but this workstation previously verified revision {prev}"
            ));
        }
        return Ok(None);
    }
    if status != 200 {
        return Err(format!("GET {url} returned HTTP {status}"));
    }
    let env: SignedEnvelope = resp
        .body_mut()
        .read_json()
        .map_err(|e| format!("parse remote manifest {pack}/{variant}: {e}"))?;
    let raw = verify_remote_envelope(
        &env,
        CTX_MANIFEST,
        Some(pack),
        trusted_policy,
        fallback_keys,
        &format!("{pack}/{variant} manifest.json"),
    )?;
    let mf: ManifestPayload =
        serde_json::from_slice(&raw).map_err(|e| format!("parse remote manifest JSON: {e}"))?;
    if mf.pack != pack || mf.variant != variant {
        return Err(format!(
            "remote manifest scope mismatch for {pack}/{variant} (got {}/{})",
            mf.pack, mf.variant
        ));
    }
    check_known_manifest_revision(server_url, pack, variant, mf.revision)?;
    record_known_manifest_revision(server_url, pack, variant, mf.revision);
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
    /// Pre-generated aux files whose SHA-256 hashes are already signed in `index_envelope`
    aux_files: Vec<(String, PathBuf)>,
    _aux_tmp: Option<tempfile::TempDir>,
}

fn signer_public_keys(signers: &[&HybridKeyPair]) -> Vec<HybridPublicKey> {
    signers.iter().filter_map(|s| s.to_public().ok()).collect()
}

#[allow(clippy::too_many_arguments)]
fn prepare_offline_release(
    sources: &[PathBuf],
    public_base_url: &str,
    server_url: Option<&str>,
    signers: &[&HybridKeyPair],
    trusted_policy: Option<&TrustPolicy<'_>>,
    client_jar: Option<&Path>,
    insecure_dev: bool,
    index_expires_days: Option<u64>,
) -> Result<PreparedOfflineRelease, String> {
    let public_url = validate_public_base_url(public_base_url, insecure_dev)?;
    let validated_server = match server_url {
        Some(srv) => Some(validate_public_base_url(srv, insecure_dev)?),
        None => None,
    };
    if sources.is_empty() {
        return Err("at least one pack source folder is required".into());
    }
    crate::publish::validate_expires_days(index_expires_days)?;
    let agent = remote_agent();
    let fallback_pks = signer_public_keys(signers);
    let remote_index = if let Some(ref srv) = validated_server {
        fetch_remote_index(&agent, srv, trusted_policy, &fallback_pks, insecure_dev)?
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
        if !is_valid_pack_name(&pack.name) {
            return Err(format!("{}: bad pack name '{}'", pj.display(), pack.name));
        }
        crate::publish::validate_expires_days(pack.expires_days)
            .map_err(|e| format!("{}: invalid expires_days: {e}", pj.display()))?;
        crate::publish::validate_min_revisions(pack.min_keys_revision, pack.min_client_revision)
            .map_err(|e| format!("{}: {e}", pj.display()))?;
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
            for bf in vf.values() {
                if external.contains_key(&bf.disk_path) {
                    ext_files_set.insert(bf.disk_path.clone());
                } else {
                    local_files_set.insert(bf.disk_path.clone());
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

    let aux_tmp = if client_jar.is_some() {
        Some(tempfile::tempdir().map_err(|e| format!("tempdir: {e}"))?)
    } else {
        None
    };
    let mut aux_files: Vec<(String, PathBuf)> = Vec::new();
    let mut manifests = Vec::new();
    let mut removed_variants = Vec::new();
    let mut updated_pack_infos = Vec::new();

    for (pack, variants, variant_files, external) in prepared_packs {
        let name = &pack.name;
        let (generated, expires) = iso_now_plus_days(pack.expires_days)?;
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

        let mut remote_mf_cache: HashMap<String, Option<ManifestPayload>> = HashMap::new();
        let mut pack_live_pins_opt: Option<(Option<u64>, Option<u64>)> = None;
        let mut var_infos = BTreeMap::new();
        for (vn, vf) in &variant_files {
            let mut entries = Vec::with_capacity(vf.len());
            for bf in vf.values() {
                let (sha, size) = &file_hashes[&bf.disk_path];
                let url = external
                    .get(&bf.disk_path)
                    .cloned()
                    .unwrap_or_else(|| format!("{public_url}/files/{sha}"));
                entries.push(ManifestFileEntry {
                    path: bf.path.clone(),
                    sha256: sha.clone(),
                    size: *size,
                    url,
                    disabled: bf.disabled,
                });
            }
            entries.sort_by(|a, b| a.path.cmp(&b.path));

            let old_remote = if let Some(ref srv) = validated_server {
                if let Some(cached) = remote_mf_cache.get(vn) {
                    cached.clone()
                } else {
                    let fetched = fetch_remote_manifest(&agent, srv, name, vn, trusted_policy, &fallback_pks)?;
                    remote_mf_cache.insert(vn.clone(), fetched.clone());
                    fetched
                }
            } else {
                None
            };
            let pack_live_pins = if old_remote.is_none() {
                if let Some(pins) = pack_live_pins_opt {
                    pins
                } else {
                    let mut pins: (Option<u64>, Option<u64>) = (None, None);
                    if let (Some(srv), Some(ridx)) = (validated_server.as_ref(), remote_index.as_ref())
                        && let Some(rp) = ridx.packs.iter().find(|p| &p.name == name)
                    {
                        for existing_vn in rp.variants.keys() {
                            let mf_opt = if let Some(cached) = remote_mf_cache.get(existing_vn) {
                                cached.clone()
                            } else {
                                let fetched = fetch_remote_manifest(
                                    &agent,
                                    srv,
                                    name,
                                    existing_vn,
                                    trusted_policy,
                                    &fallback_pks,
                                )?;
                                remote_mf_cache.insert(existing_vn.clone(), fetched.clone());
                                fetched
                            };
                            if let Some(m) = mf_opt {
                                if let Some(rk) = m.min_keys_revision.filter(|&v| v >= 1) {
                                    pins.0 = Some(pins.0.map_or(rk, |cur| cur.max(rk)));
                                }
                                if let Some(rc) = m.min_client_revision.filter(|&v| v >= 1) {
                                    pins.1 = Some(pins.1.map_or(rc, |cur| cur.max(rc)));
                                }
                            }
                        }
                    }
                    pack_live_pins_opt = Some(pins);
                    pins
                }
            } else {
                (None, None)
            };
            let next_rev = old_remote.as_ref().map(|m| m.revision + 1).unwrap_or(1);
            let (added, updated, removed) = diff_files(old_remote.as_ref(), &entries);
            let disabled_states = compute_preview_disabled_states(
                old_remote.as_ref(),
                &entries,
                &added,
                &updated,
                &removed,
            );
            let url_changes = compute_preview_url_changes(old_remote.as_ref(), &entries, &updated);

            let payload = ManifestPayload {
                schema: 2,
                pack: name.clone(),
                variant: vn.clone(),
                revision: next_rev,
                generated: generated.clone(),
                expires: expires.clone(),
                files: entries,
                clean: variants[vn].clean.clone(),
                min_keys_revision: pack.min_keys_revision,
                min_client_revision: pack.min_client_revision,
            };
            for w in compute_variant_preview_warnings_with_pack_pins(old_remote.as_ref(), pack_live_pins, &payload) {
                eprintln!("  WARNING: [{name}/{vn}] {w}");
            }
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
            for p in &added {
                let tag = match disabled_states.get(p.as_str()).map(String::as_str) {
                    Some("disabled") => "  [disabled by default]",
                    _ => "",
                };
                let url_tag = match url_changes.get(p.as_str()) {
                    Some([ou, nu]) => format!("  [URL CHANGED: {ou} -> {nu}]"),
                    None => String::new(),
                };
                println!("      + {p}{tag}{url_tag}");
            }
            for p in &updated {
                let tag = match disabled_states.get(p.as_str()).map(String::as_str) {
                    Some("enabled->disabled") => "  [DEFAULT STATE CHANGED: enabled -> disabled]",
                    Some("disabled->enabled") => "  [DEFAULT STATE CHANGED: disabled -> enabled]",
                    Some("disabled") => "  [disabled by default]",
                    _ => "",
                };
                let url_tag = match url_changes.get(p.as_str()) {
                    Some([ou, nu]) => format!("  [URL CHANGED: {ou} -> {nu}]"),
                    None => String::new(),
                };
                println!("      ~ {p}{tag}{url_tag}");
            }
            for p in &removed {
                let tag = match disabled_states.get(p.as_str()).map(String::as_str) {
                    Some("was-disabled") => "  [was disabled by default]",
                    _ => "",
                };
                println!("      - {p}{tag}");
            }

            let manifest_sha256 = hex::encode(Sha256::digest(&payload_bytes));
            let murl = format!("{public_url}/packs/{name}/{vn}/manifest.json");
            let mut vinfo = IndexVariantInfo {
                url: murl.clone(),
                files: payload.files.len(),
                bytes: total_bytes,
                revision: Some(next_rev),
                manifest_sha256: Some(manifest_sha256),
                mrpack: None,
                mrpack_sha256: None,
                prism: None,
                prism_sha256: None,
            };
            if let (Some(jar), Some(deps), Some(tdir)) = (client_jar, &deps_opt, &aux_tmp) {
                let mr = tdir.path().join(format!("{name}-{vn}.mrpack"));
                write_mrpack(&mr, name, vn, deps, jar, &murl, &format!("{vn}-r{next_rev}"))?;
                let (mr_sha, _) = sha256_file(&mr)?;
                vinfo.mrpack = Some(format!("{public_url}/packs/{name}/{vn}/pack.mrpack"));
                vinfo.mrpack_sha256 = Some(mr_sha);
                aux_files.push((format!("packs/{name}/{vn}/pack.mrpack"), mr));

                let pr = tdir.path().join(format!("{name}-{vn}-prism.zip"));
                write_prism_zip(&pr, name, vn, deps, jar, &murl)?;
                let (pr_sha, _) = sha256_file(&pr)?;
                vinfo.prism = Some(format!("{public_url}/packs/{name}/{vn}/prism.zip"));
                vinfo.prism_sha256 = Some(pr_sha);
                aux_files.push((format!("packs/{name}/{vn}/prism.zip"), pr));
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

    let (installer_url, installer_sha256) = if let (Some(jar), Some(tdir)) = (client_jar, &aux_tmp) {
        let inst = tdir.path().join("packsync-installer.jar");
        write_installer_jar(&inst, jar, &public_url)?;
        let (inst_sha, _) = sha256_file(&inst)?;
        aux_files.push(("packsync-installer.jar".to_string(), inst));
        (
            Some(format!("{public_url}/packsync-installer.jar")),
            Some(inst_sha),
        )
    } else {
        (
            remote_index.as_ref().and_then(|i| i.installer.clone()),
            remote_index.as_ref().and_then(|i| i.installer_sha256.clone()),
        )
    };
    let idx_rev = remote_index.as_ref().map(|i| i.revision + 1).unwrap_or(1);
    let (idx_gen, idx_exp) = iso_now_plus_days(index_expires_days)?;
    let index_payload = IndexPayload {
        schema: 2,
        revision: idx_rev,
        generated: idx_gen,
        expires: idx_exp,
        installer: installer_url,
        installer_sha256,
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
        aux_files,
        _aux_tmp: aux_tmp,
    })
}

pub struct BundleOptions<'a> {
    pub sources: Vec<PathBuf>,
    pub out: PathBuf,
    pub public_base_url: String,
    pub server_url: Option<String>,
    pub token: Option<String>,
    pub signers: Vec<&'a HybridKeyPair>,
    pub trusted_policy: Option<OwnedTrustPolicy>,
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
        opts.trusted_policy.as_ref().map(OwnedTrustPolicy::as_policy).as_ref(),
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

    for (pack, variant, env, _) in &prep.manifests {
        write_entry(
            &mut zw,
            &format!("packs/{pack}/{variant}/manifest.json"),
            deflated,
            &(serde_json::to_string_pretty(env).unwrap() + "\n").into_bytes(),
        )?;
    }

    for (zip_name, path) in &prep.aux_files {
        let bytes = fs::read(path).map_err(|e| format!("read aux {}: {e}", path.display()))?;
        write_entry(&mut zw, zip_name, stored, &bytes)?;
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
    trusted_policy: Option<&TrustPolicy<'_>>,
    insecure_dev: bool,
) -> Result<(), String> {
    if !is_valid_pack_name(pack_name) {
        return Err(format!("invalid pack name '{pack_name}'"));
    }
    let public_url = validate_public_base_url(server_url, insecure_dev)?;
    let agent = remote_agent();
    let fallback_pks = signer_public_keys(signers);
    let mut idx = fetch_remote_index(&agent, &public_url, trusted_policy, &fallback_pks, insecure_dev)?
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
    pub trusted_policy: Option<OwnedTrustPolicy>,
    pub insecure_dev: bool,
    pub index_expires_days: Option<u64>,
}

pub fn run_push(opts: PushOptions<'_>) -> Result<(), String> {
    let server_url = validate_public_base_url(&opts.server_url, opts.insecure_dev)?;
    let base = opts
        .public_base_url
        .as_deref()
        .unwrap_or(&server_url);
    let prep = prepare_offline_release(
        &opts.sources,
        base,
        Some(&server_url),
        &opts.signers,
        opts.trusted_policy.as_ref().map(OwnedTrustPolicy::as_policy).as_ref(),
        None,
        opts.insecure_dev,
        opts.index_expires_days,
    )?;

    let agent = remote_agent();
    let hashes: Vec<String> = prep.local_blobs.keys().cloned().collect();
    let missing = check_remote_missing_blobs(&agent, &server_url, &opts.token, &hashes)?;
    println!(
        "Uploading {} missing blob(s) ({} already on server)...",
        missing.len(),
        hashes.len().saturating_sub(missing.len())
    );

    let missing_vec: Vec<(String, PathBuf)> = missing
        .into_iter()
        .filter_map(|sha| prep.local_blobs.get(&sha).map(|p| (sha, p.clone())))
        .collect();

    // Upload missing blobs in parallel, strictly bounded to 4 threads to match server MAX_CONCURRENT_UPLOADS
    let upload_pool = rayon::ThreadPoolBuilder::new()
        .num_threads(4)
        .build()
        .map_err(|e| format!("create upload thread pool: {e}"))?;
    let upload_results: Result<Vec<()>, String> = upload_pool.install(|| {
        missing_vec
            .par_iter()
            .map(|(sha, path)| {
                let url = format!(
                    "{}/api/admin/blobs/{sha}",
                    server_url.trim_end_matches('/')
                );
                let bytes = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
                let mut backoff_ms = 500u64;
                for attempt in 1..=4 {
                    let mut resp = remote_agent()
                        .put(&url)
                        .header("Authorization", &format!("Bearer {}", opts.token))
                        .header("Content-Type", "application/octet-stream")
                        .send(&bytes[..])
                        .map_err(|e| format!("PUT {url}: {e}"))?;
                    let status = resp.status().as_u16();
                    if status == 200 || status == 201 {
                        return Ok(());
                    }
                    let body = resp.body_mut().read_to_string().unwrap_or_default();
                    if status == 429 && attempt < 4 {
                        std::thread::sleep(Duration::from_millis(backoff_ms));
                        backoff_ms *= 2;
                        continue;
                    }
                    return Err(format!("PUT {url} failed (HTTP {status}): {body}"));
                }
                Err(format!("PUT {url} failed after retries"))
            })
            .collect()
    });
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

    let commit_url = format!("{}/api/admin/publish", server_url.trim_end_matches('/'));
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
    trusted_policy: Option<&TrustPolicy<'_>>,
    insecure_dev: bool,
) -> Result<(), String> {
    if !is_valid_pack_name(pack_name) {
        return Err(format!("invalid pack name '{pack_name}'"));
    }
    let srv = validate_public_base_url(server_url, insecure_dev)?;
    let agent = remote_agent();
    let fallback_pks = signer_public_keys(signers);
    let mut idx = fetch_remote_index(&agent, &srv, trusted_policy, &fallback_pks, insecure_dev)?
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

#[cfg(test)]
mod tests {
    use super::*;

    fn make_signed_bundle(
        kp: &HybridKeyPair,
        action: &str,
        extra_blobs: &[(&str, &[u8])],
        include_manifest: bool,
        installer_sha: Option<String>,
    ) -> Vec<u8> {
        let mod_bytes = b"fake-mod-bytes";
        let mod_sha = hex::encode(Sha256::digest(mod_bytes));
        let now = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);

        let mut variants = BTreeMap::new();
        let mut manifests_to_write = Vec::new();
        let mut packs = Vec::new();
        let mut removed_packs = Vec::new();

        if action == "publish" {
            let mf = ManifestPayload {
                schema: 2,
                pack: "demo".into(),
                variant: "full".into(),
                revision: 1,
                generated: now.clone(),
                expires: None,
                files: vec![ManifestFileEntry {
                    path: "mods/a.jar".into(),
                    sha256: mod_sha.clone(),
                    size: mod_bytes.len() as u64,
                    url: format!("https://packs.example.com/files/{mod_sha}"),
                    disabled: false,
                }],
                clean: vec!["mods".into()],
                min_keys_revision: None,
                min_client_revision: None,
            };
            let mf_bytes = serde_json::to_vec_pretty(&mf).unwrap();
            let mf_env = sign_envelope(&mf_bytes, CTX_MANIFEST, &[kp]).unwrap();
            if include_manifest {
                manifests_to_write.push(("packs/demo/full/manifest.json".to_string(), mf_env));
            }
            variants.insert(
                "full".into(),
                IndexVariantInfo {
                    url: "https://packs.example.com/packs/demo/full/manifest.json".into(),
                    files: 1,
                    bytes: mod_bytes.len() as u64,
                    revision: Some(1),
                    manifest_sha256: Some(hex::encode(Sha256::digest(&mf_bytes))),
                    mrpack: None,
                    mrpack_sha256: None,
                    prism: None,
                    prism_sha256: None,
                },
            );
            packs.push(IndexPackInfo {
                name: "demo".into(),
                minecraft: Some("1.21.1".into()),
                loader: Some("fabric 0.16.10".into()),
                description: None,
                variants,
            });
        } else {
            removed_packs.push("demo".into());
        }

        let idx = IndexPayload {
            schema: 2,
            revision: 1,
            generated: now.clone(),
            expires: None,
            installer: installer_sha.as_ref().map(|_| "https://packs.example.com/packsync-installer.jar".into()),
            installer_sha256: installer_sha,
            packs,
        };
        let idx_bytes = serde_json::to_vec_pretty(&idx).unwrap();
        let idx_env = sign_envelope(&idx_bytes, CTX_INDEX, &[kp]).unwrap();

        let meta = BundleMeta {
            format: BUNDLE_FORMAT.into(),
            action: action.into(),
            base_url: "https://packs.example.com".into(),
            created_at: now,
            removed_variants: vec![],
            removed_packs,
        };

        let mut cur = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut cur);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            zw.start_file("bundle.json", opts).unwrap();
            zw.write_all(&serde_json::to_vec_pretty(&meta).unwrap()).unwrap();
            zw.start_file("packs/index.json", opts).unwrap();
            zw.write_all(&serde_json::to_vec_pretty(&idx_env).unwrap()).unwrap();
            for (path, env) in manifests_to_write {
                zw.start_file(path, opts).unwrap();
                zw.write_all(&serde_json::to_vec_pretty(&env).unwrap()).unwrap();
            }
            if action == "publish" && include_manifest {
                zw.start_file(format!("blobs/{mod_sha}"), opts).unwrap();
                zw.write_all(mod_bytes).unwrap();
            }
            for (name, bytes) in extra_blobs {
                zw.start_file(*name, opts).unwrap();
                zw.write_all(bytes).unwrap();
            }
            zw.finish().unwrap();
        }
        cur.into_inner()
    }

    #[test]
    fn bundle_rejects_unreferenced_blobs_in_publish_and_unpublish() {
        let dir = tempfile::tempdir().unwrap();
        let kp = HybridKeyPair::generate(Some("test".into())).unwrap();
        let pk = kp.to_public().unwrap();

        let rogue = b"arbitrary-unsigned-payload";
        let rogue_sha = hex::encode(Sha256::digest(rogue));
        let rogue_entry = format!("blobs/{rogue_sha}");

        let pub_bundle = make_signed_bundle(&kp, "publish", &[(&rogue_entry, rogue)], true, None);
        let err = preview_psbundle(&pub_bundle, dir.path(), &[pk.clone()], None).unwrap_err();
        assert!(err.contains("unreferenced blob"), "got: {err}");

        let unpub_bundle = make_signed_bundle(&kp, "unpublish", &[(&rogue_entry, rogue)], false, None);
        let err2 = preview_psbundle(&unpub_bundle, dir.path(), &[pk], None).unwrap_err();
        assert!(err2.contains("unreferenced blob"), "got: {err2}");
    }

    #[test]
    fn bundle_rejects_stripped_manifest_or_installer() {
        let dir = tempfile::tempdir().unwrap();
        let kp = HybridKeyPair::generate(Some("test".into())).unwrap();
        let pk = kp.to_public().unwrap();

        // Missing manifest listed in signed index.json
        let stripped_mf = make_signed_bundle(&kp, "publish", &[], false, None);
        let err = preview_psbundle(&stripped_mf, dir.path(), &[pk.clone()], None).unwrap_err();
        assert!(err.contains("neither in this release nor on server"), "got: {err}");

        // Missing installer jar declared in signed index.json
        let fake_inst_sha = "a".repeat(64);
        let stripped_inst = make_signed_bundle(&kp, "publish", &[], true, Some(fake_inst_sha));
        let err2 = preview_psbundle(&stripped_inst, dir.path(), &[pk.clone()], None).unwrap_err();
        assert!(err2.contains("packsync-installer.jar"), "got: {err2}");

        // Unlisted manifest entry in zip must be rejected immediately before buffering
        let rogue_mf = make_signed_bundle(
            &kp,
            "publish",
            &[("packs/unlisted/full/manifest.json", b"not-even-parsed")],
            true,
            None,
        );
        let err3 = preview_psbundle(&rogue_mf, dir.path(), &[pk], None).unwrap_err();
        assert!(err3.contains("not listed in signed packs/index.json"), "got: {err3}");
    }

    #[test]
    fn bundle_detects_same_size_stripped_manifest_via_manifest_sha256() {
        let dir = tempfile::tempdir().unwrap();
        let kp = HybridKeyPair::generate(Some("test".into())).unwrap();
        let pk = kp.to_public().unwrap();

        // Apply rev 1
        let b1 = make_signed_bundle(&kp, "publish", &[], true, None);
        apply_psbundle(&b1, dir.path(), &[pk.clone()], None, "alice", "test").unwrap();

        // Build rev 2 index claiming updated revision/manifest_sha256 with SAME file count & byte size,
        // but omit the updated manifest.json from the bundle
        let mod_bytes = b"fake-mod-bytes";
        let now = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
        let mut variants = BTreeMap::new();
        variants.insert(
            "full".into(),
            IndexVariantInfo {
                url: "https://packs.example.com/packs/demo/full/manifest.json".into(),
                files: 1,
                bytes: mod_bytes.len() as u64,
                revision: Some(2),
                manifest_sha256: Some("b".repeat(64)),
                mrpack: None,
                mrpack_sha256: None,
                prism: None,
                prism_sha256: None,
            },
        );
        let idx = IndexPayload {
            schema: 2,
            revision: 2,
            generated: now.clone(),
            expires: None,
            installer: None,
            installer_sha256: None,
            packs: vec![IndexPackInfo {
                name: "demo".into(),
                minecraft: Some("1.21.1".into()),
                loader: Some("fabric 0.16.10".into()),
                description: None,
                variants,
            }],
        };
        let idx_env = sign_envelope(&serde_json::to_vec_pretty(&idx).unwrap(), CTX_INDEX, &[&kp]).unwrap();
        let meta = BundleMeta {
            format: BUNDLE_FORMAT.into(),
            action: "publish".into(),
            base_url: "https://packs.example.com".into(),
            created_at: now,
            removed_variants: vec![],
            removed_packs: vec![],
        };
        let mut cur = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut cur);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            zw.start_file("bundle.json", opts).unwrap();
            zw.write_all(&serde_json::to_vec_pretty(&meta).unwrap()).unwrap();
            zw.start_file("packs/index.json", opts).unwrap();
            zw.write_all(&serde_json::to_vec_pretty(&idx_env).unwrap()).unwrap();
            zw.finish().unwrap();
        }
        let err = preview_psbundle(&cur.into_inner(), dir.path(), &[pk], None).unwrap_err();
        assert!(err.contains("updated manifest was omitted"), "got: {err}");
    }

    #[test]
    fn apply_prunes_orphaned_pack_omitted_from_removed_packs() {
        let dir = tempfile::tempdir().unwrap();
        let kp = HybridKeyPair::generate(Some("test".into())).unwrap();
        let pk = kp.to_public().unwrap();
        let b1 = make_signed_bundle(&kp, "publish", &[], true, None);
        apply_psbundle(&b1, dir.path(), &[pk.clone()], None, "alice", "test").unwrap();
        assert!(dir.path().join("packs/demo/full/manifest.json").is_file());

        // Publish rev 2 index dropping "demo" WITHOUT listing it in removed_packs
        let now = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
        let idx = IndexPayload {
            schema: 2,
            revision: 2,
            generated: now.clone(),
            expires: None,
            installer: None,
            installer_sha256: None,
            packs: vec![],
        };
        let idx_env = sign_envelope(&serde_json::to_vec_pretty(&idx).unwrap(), CTX_INDEX, &[&kp]).unwrap();
        let req = PublishCommitRequest {
            action: "unpublish".into(),
            index_envelope: idx_env,
            manifests: vec![],
            removed_variants: vec![],
            removed_packs: vec![],
        };
        apply_commit_request(req, dir.path(), &[pk], None, "alice", "test", false).unwrap();
        assert!(
            !dir.path().join("packs/demo").exists(),
            "orphaned pack directory should be pruned when absent from signed index.json"
        );
    }

    #[test]
    fn commit_prunes_stale_aux_archives_when_omitted_from_index() {
        let dir = tempfile::tempdir().unwrap();
        let kp = HybridKeyPair::generate(Some("test".into())).unwrap();
        let pk = kp.to_public().unwrap();
        let b1 = make_signed_bundle(&kp, "publish", &[], true, None);
        apply_psbundle(&b1, dir.path(), &[pk.clone()], None, "alice", "test").unwrap();

        // Simulate stale pack.mrpack, prism.zip, and packsync-installer.jar left on disk
        let mr = dir.path().join("packs/demo/full/pack.mrpack");
        let pr = dir.path().join("packs/demo/full/prism.zip");
        let inst = dir.path().join("packsync-installer.jar");
        fs::write(&mr, b"old-mrpack").unwrap();
        fs::write(&pr, b"old-prism").unwrap();
        fs::write(&inst, b"old-installer").unwrap();

        let mod_bytes = b"fake-mod-bytes";
        let mod_sha = hex::encode(Sha256::digest(mod_bytes));
        let now = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
        let mf = ManifestPayload {
            schema: 2,
            pack: "demo".into(),
            variant: "full".into(),
            revision: 2,
            generated: now.clone(),
            expires: None,
            files: vec![ManifestFileEntry {
                path: "mods/a.jar".into(),
                sha256: mod_sha.clone(),
                size: mod_bytes.len() as u64,
                url: format!("https://packs.example.com/files/{mod_sha}"),
                disabled: false,
            }],
            clean: vec!["mods".into()],
            min_keys_revision: None,
            min_client_revision: None,
        };
        let mf_bytes = serde_json::to_vec_pretty(&mf).unwrap();
        let mf_env = sign_envelope(&mf_bytes, CTX_MANIFEST, &[&kp]).unwrap();
        let mut variants = BTreeMap::new();
        variants.insert(
            "full".into(),
            IndexVariantInfo {
                url: "https://packs.example.com/packs/demo/full/manifest.json".into(),
                files: 1,
                bytes: mod_bytes.len() as u64,
                revision: Some(2),
                manifest_sha256: Some(hex::encode(Sha256::digest(&mf_bytes))),
                mrpack: None,
                mrpack_sha256: None,
                prism: None,
                prism_sha256: None,
            },
        );
        let idx = IndexPayload {
            schema: 2,
            revision: 2,
            generated: now,
            expires: None,
            installer: None,
            installer_sha256: None,
            packs: vec![IndexPackInfo {
                name: "demo".into(),
                minecraft: Some("1.21.1".into()),
                loader: Some("fabric 0.16.10".into()),
                description: None,
                variants,
            }],
        };
        let idx_env = sign_envelope(&serde_json::to_vec_pretty(&idx).unwrap(), CTX_INDEX, &[&kp]).unwrap();
        let req = PublishCommitRequest {
            action: "publish".into(),
            index_envelope: idx_env,
            manifests: vec![SignedManifestCommit {
                pack: "demo".into(),
                variant: "full".into(),
                envelope: mf_env,
            }],
            removed_variants: vec![],
            removed_packs: vec![],
        };
        apply_commit_request(req, dir.path(), &[pk], None, "alice", "test", false).unwrap();
        assert!(!mr.exists(), "stale pack.mrpack should be pruned");
        assert!(!pr.exists(), "stale prism.zip should be pruned");
        assert!(!inst.exists(), "stale packsync-installer.jar should be pruned");
    }

    #[test]
    fn prod_mode_rejects_loopback_http_urls_in_index() {
        let now = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
        let mut variants = BTreeMap::new();
        variants.insert(
            "full".into(),
            IndexVariantInfo {
                url: "http://127.0.0.1:8080/packs/demo/full/manifest.json".into(),
                files: 0,
                bytes: 0,
                revision: Some(1),
                manifest_sha256: None,
                mrpack: None,
                mrpack_sha256: None,
                prism: None,
                prism_sha256: None,
            },
        );
        let idx = IndexPayload {
            schema: 2,
            revision: 1,
            generated: now,
            expires: None,
            installer: None,
            installer_sha256: None,
            packs: vec![IndexPackInfo {
                name: "demo".into(),
                minecraft: None,
                loader: None,
                description: None,
                variants,
            }],
        };
        assert!(validate_index_payload(&idx, false).is_err());
        assert!(validate_index_payload(&idx, true).is_ok());
    }

    #[test]
    fn manifest_rejects_zero_freeze_pins_and_owned_policy_enforces_roles() {
        let mf = ManifestPayload {
            schema: 2,
            pack: "demo".into(),
            variant: "full".into(),
            revision: 1,
            generated: "2026-12-28T00:00:00Z".into(),
            expires: None,
            files: vec![],
            clean: vec![],
            min_keys_revision: Some(0),
            min_client_revision: None,
        };
        let err = validate_manifest_payload("demo", "full", &mf, None, false).unwrap_err();
        assert!(err.contains("min_keys_revision"), "got: {err}");

        let mf2 = ManifestPayload {
            min_keys_revision: None,
            min_client_revision: Some(0),
            ..mf
        };
        let err2 = validate_manifest_payload("demo", "full", &mf2, None, false).unwrap_err();
        assert!(err2.contains("min_client_revision"), "got: {err2}");

        let mf_collision = ManifestPayload {
            min_keys_revision: None,
            min_client_revision: None,
            files: vec![
                ManifestFileEntry {
                    path: "config/foo".into(),
                    sha256: "a".repeat(64),
                    size: 10,
                    url: format!("https://packs.example.com/files/{}", "a".repeat(64)),
                    disabled: false,
                },
                ManifestFileEntry {
                    path: "CONFIG/FOO/bar.json".into(),
                    sha256: "b".repeat(64),
                    size: 12,
                    url: format!("https://packs.example.com/files/{}", "b".repeat(64)),
                    disabled: false,
                },
            ],
            ..mf2
        };
        let err_col = validate_manifest_payload("demo", "full", &mf_collision, None, false).unwrap_err();
        assert!(err_col.contains("both a file and a parent folder"), "got: {err_col}");

        // Verify OwnedTrustPolicy::Dynamic rejects a pack-only key signing index.json or wrong pack
        let op_pack_only = HybridKeyPair::generate(Some("side-only".into())).unwrap();
        let op_admin = HybridKeyPair::generate(Some("admin".into())).unwrap();
        let ks = crate::client_trust::VerifiedKeyset {
            payload: crate::client_trust::OperationalKeysetPayload {
                schema: 1,
                revision: 1,
                origin: "https://packs.example.com".into(),
                generated: "2026-12-28T00:00:00Z".into(),
                expires: (Utc::now() + chrono::Duration::days(30)).to_rfc3339_opts(SecondsFormat::Secs, true),
                thresholds: crate::client_trust::RoleThresholds { client: 1, pack: 1, index: 1 },
                keys: vec![
                    crate::client_trust::OperationalKeyEntry {
                        key_id: op_pack_only.key_id.clone(),
                        alg: "ed25519+ml-dsa-87".into(),
                        label: op_pack_only.label.clone(),
                        roles: vec!["pack".into()],
                        packs: Some(vec!["side-pack".into()]),
                        principals: None,
                        ed25519: op_pack_only.public_entry().ed25519,
                        ml_dsa_87: op_pack_only.public_entry().ml_dsa_87,
                    },
                    crate::client_trust::OperationalKeyEntry {
                        key_id: op_admin.key_id.clone(),
                        alg: "ed25519+ml-dsa-87".into(),
                        label: op_admin.label.clone(),
                        roles: vec!["client".into(), "pack".into(), "index".into()],
                        packs: None,
                        principals: None,
                        ed25519: op_admin.public_entry().ed25519,
                        ml_dsa_87: op_admin.public_entry().ml_dsa_87,
                    },
                ],
            },
            keys: vec![
                (
                    crate::client_trust::OperationalKeyEntry {
                        key_id: op_pack_only.key_id.clone(),
                        alg: "ed25519+ml-dsa-87".into(),
                        label: op_pack_only.label.clone(),
                        roles: vec!["pack".into()],
                        packs: Some(vec!["side-pack".into()]),
                        principals: None,
                        ed25519: op_pack_only.public_entry().ed25519,
                        ml_dsa_87: op_pack_only.public_entry().ml_dsa_87,
                    },
                    op_pack_only.to_public().unwrap(),
                ),
                (
                    crate::client_trust::OperationalKeyEntry {
                        key_id: op_admin.key_id.clone(),
                        alg: "ed25519+ml-dsa-87".into(),
                        label: op_admin.label.clone(),
                        roles: vec!["client".into(), "pack".into(), "index".into()],
                        packs: None,
                        principals: None,
                        ed25519: op_admin.public_entry().ed25519,
                        ml_dsa_87: op_admin.public_entry().ml_dsa_87,
                    },
                    op_admin.to_public().unwrap(),
                ),
            ],
            signers: vec![],
        };
        let owned = OwnedTrustPolicy::Dynamic(ks);
        let forged_idx = sign_envelope(b"{}", CTX_INDEX, &[&op_pack_only]).unwrap();
        assert!(owned.verify_index(&forged_idx).is_err(), "pack-only key must not verify index.json");
        let forged_other_pack = sign_envelope(b"{}", CTX_MANIFEST, &[&op_pack_only]).unwrap();
        assert!(owned.verify_manifest(&forged_other_pack, "main-pack").is_err(), "side-pack key must not verify main-pack");
        assert!(owned.verify_manifest(&forged_other_pack, "side-pack").is_ok());
    }

    #[test]
    fn bundle_apply_records_installer_jar_and_aux_in_audit_log() {
        let dir = tempfile::tempdir().unwrap();
        let kp = HybridKeyPair::generate(Some("test".into())).unwrap();
        let pk = kp.to_public().unwrap();
        let fake_jar = b"PK\x03\x04fake-packsync-installer-jar";
        let jar_sha = hex::encode(Sha256::digest(fake_jar));
        let bundle = make_signed_bundle(
            &kp,
            "publish",
            &[("packsync-installer.jar", fake_jar)],
            true,
            Some(jar_sha.clone()),
        );
        apply_psbundle(&bundle, dir.path(), &[pk], None, "alice", "oidc-ui").unwrap();
        let log_raw = fs::read_to_string(dir.path().join("publish.log")).unwrap();
        let entry: Value = serde_json::from_str(log_raw.lines().last().unwrap()).unwrap();
        assert_eq!(entry["details"]["has_installer_jar"], Value::Bool(true));
        assert_eq!(entry["details"]["installer_sha256"].as_str(), Some(jar_sha.as_str()));
        let aux = entry["details"]["aux_files"].as_array().unwrap();
        assert_eq!(aux.len(), 1);
        assert_eq!(aux[0]["path"].as_str(), Some("packsync-installer.jar"));
        assert_eq!(aux[0]["sha256"].as_str(), Some(jar_sha.as_str()));
    }

    #[test]
    fn preview_disabled_states_tracks_add_toggle_update_and_remove() {
        let sha_a = "a".repeat(64);
        let sha_b = "b".repeat(64);
        let mk = |path: &str, sha: &str, disabled: bool| ManifestFileEntry {
            path: path.into(),
            sha256: sha.into(),
            size: 10,
            url: format!("https://packs.example.com/files/{sha}"),
            disabled,
        };
        let old = ManifestPayload {
            schema: 2,
            pack: "demo".into(),
            variant: "lite".into(),
            revision: 1,
            generated: "2026-01-01T00:00:00Z".into(),
            expires: None,
            files: vec![
                mk("mods/demote.jar", &sha_a, false),
                mk("mods/promote.jar", &sha_a, true),
                mk("mods/stay-dis.jar", &sha_a, true),
                mk("mods/old-dis.jar", &sha_a, true),
            ],
            clean: vec!["mods".into()],
            min_keys_revision: None,
            min_client_revision: None,
        };
        let new_files = vec![
            mk("mods/demote.jar", &sha_a, true),
            mk("mods/promote.jar", &sha_a, false),
            mk("mods/stay-dis.jar", &sha_b, true),
            mk("mods/new-dis.jar", &sha_a, true),
        ];
        let (added, updated, removed) = diff_files(Some(&old), &new_files);
        let states = compute_preview_disabled_states(Some(&old), &new_files, &added, &updated, &removed);
        assert_eq!(states.get("mods/demote.jar").map(String::as_str), Some("enabled->disabled"));
        assert_eq!(states.get("mods/promote.jar").map(String::as_str), Some("disabled->enabled"));
        assert_eq!(states.get("mods/stay-dis.jar").map(String::as_str), Some("disabled"));
        assert_eq!(states.get("mods/new-dis.jar").map(String::as_str), Some("disabled"));
        assert_eq!(states.get("mods/old-dis.jar").map(String::as_str), Some("was-disabled"));
    }

    #[test]
    fn preview_warnings_detect_pin_downgrade_and_disabled_without_min_client_rev() {
        let sha_a = "a".repeat(64);
        let old = ManifestPayload {
            schema: 2,
            pack: "demo".into(),
            variant: "lite".into(),
            revision: 1,
            generated: "2026-01-01T00:00:00Z".into(),
            expires: None,
            files: vec![ManifestFileEntry {
                path: "mods/iris.jar".into(),
                sha256: sha_a.clone(),
                size: 10,
                url: format!("https://packs.example.com/files/{sha_a}"),
                disabled: false,
            }],
            clean: vec!["mods".into()],
            min_keys_revision: Some(3),
            min_client_revision: Some(2),
        };
        let new_mf = ManifestPayload {
            revision: 2,
            files: vec![ManifestFileEntry {
                path: "mods/iris.jar".into(),
                sha256: sha_a.clone(),
                size: 10,
                url: format!("https://packs.example.com/files/{sha_a}"),
                disabled: true,
            }],
            min_keys_revision: Some(1),
            min_client_revision: None,
            ..old.clone()
        };
        let warns = crate::publish::compute_variant_preview_warnings(Some(&old), &new_mf);
        assert!(
            warns.iter().any(|w| w.contains("min_keys_revision") && w.contains("3 -> 1")),
            "expected min_keys_revision downgrade warning, got: {warns:?}"
        );
        assert!(
            warns.iter().any(|w| w.contains("min_client_revision") && w.contains("2 -> (none)")),
            "expected min_client_revision removal warning, got: {warns:?}"
        );
        assert!(
            warns.iter().any(|w| w.contains("disabled-by-default mods")),
            "expected disabled-without-min_client_revision warning, got: {warns:?}"
        );
    }

    #[test]
    fn preview_url_changes_surfaces_url_only_updates() {
        let sha_a = "a".repeat(64);
        let old_url = format!("https://packs.example.com/files/{sha_a}");
        let new_url = "https://cdn.modrinth.com/data/abc/versions/1/iris.jar".to_string();
        let old = ManifestPayload {
            schema: 2,
            pack: "demo".into(),
            variant: "lite".into(),
            revision: 1,
            generated: "2026-01-01T00:00:00Z".into(),
            expires: None,
            files: vec![ManifestFileEntry {
                path: "mods/iris.jar".into(),
                sha256: sha_a.clone(),
                size: 10,
                url: old_url.clone(),
                disabled: true,
            }],
            clean: vec!["mods".into()],
            min_keys_revision: None,
            min_client_revision: Some(2),
        };
        let new_files = vec![ManifestFileEntry {
            path: "mods/iris.jar".into(),
            sha256: sha_a,
            size: 10,
            url: new_url.clone(),
            disabled: true,
        }];
        let (added, updated, removed) = diff_files(Some(&old), &new_files);
        assert!(added.is_empty());
        assert!(removed.is_empty());
        assert_eq!(updated, vec!["mods/iris.jar".to_string()]);
        let url_changes = compute_preview_url_changes(Some(&old), &new_files, &updated);
        assert_eq!(
            url_changes.get("mods/iris.jar"),
            Some(&[old_url, new_url])
        );
    }

    #[test]
    fn bundle_and_commit_allow_external_files_sha_url_and_warn_on_renamed_variant_pin_drop() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path();
        let kp = HybridKeyPair::generate(Some("test".into())).unwrap();
        let pub_keys = vec![kp.to_public().unwrap()];
        let policy = TrustPolicy::Static(&pub_keys);
        let base_url = "https://packs.example.com";

        let local_bytes = b"core-jar";
        let local_sha = hex::encode(Sha256::digest(local_bytes));
        let ext_sha = "e".repeat(64);
        fs::create_dir_all(data_dir.join("blobs")).unwrap();
        fs::write(data_dir.join("blobs").join(&local_sha), local_bytes).unwrap();

        // Seed live pack `demo` with variant `lite` having pins min_keys=4, min_client=3
        let live_mf = ManifestPayload {
            schema: 2,
            pack: "demo".into(),
            variant: "lite".into(),
            revision: 1,
            generated: "2026-01-01T00:00:00Z".into(),
            expires: None,
            files: vec![ManifestFileEntry {
                path: "mods/core.jar".into(),
                sha256: local_sha.clone(),
                size: local_bytes.len() as u64,
                url: format!("{base_url}/files/{local_sha}"),
                disabled: false,
            }],
            clean: vec!["mods".into()],
            min_keys_revision: Some(4),
            min_client_revision: Some(3),
        };
        let live_mf_bytes = serde_json::to_vec_pretty(&live_mf).unwrap();
        let live_mf_sha = hex::encode(Sha256::digest(&live_mf_bytes));
        let live_mf_env = sign_envelope(&live_mf_bytes, CTX_MANIFEST, &[&kp]).unwrap();
        atomic_write_json(&data_dir.join("packs/demo/lite/manifest.json"), &live_mf_env).unwrap();

        let mut live_vars = BTreeMap::new();
        live_vars.insert(
            "lite".into(),
            IndexVariantInfo {
                url: format!("{base_url}/packs/demo/lite/manifest.json"),
                files: 1,
                bytes: local_bytes.len() as u64,
                revision: Some(1),
                manifest_sha256: Some(live_mf_sha),
                mrpack: None,
                mrpack_sha256: None,
                prism: None,
                prism_sha256: None,
            },
        );
        let live_idx = IndexPayload {
            schema: 2,
            revision: 1,
            generated: "2026-01-01T00:00:00Z".into(),
            expires: None,
            packs: vec![IndexPackInfo {
                name: "demo".into(),
                minecraft: Some("1.21.1".into()),
                loader: Some("fabric 0.16.10".into()),
                description: None,
                variants: live_vars,
            }],
            installer: None,
            installer_sha256: None,
        };
        let live_idx_env = sign_envelope(&serde_json::to_vec_pretty(&live_idx).unwrap(), CTX_INDEX, &[&kp]).unwrap();
        atomic_write_json(&data_dir.join("packs/index.json"), &live_idx_env).unwrap();

        // New release renames `lite` -> `lite2`, drops both pins, and references an external `/files/<sha>` mirror URL
        let new_mf = ManifestPayload {
            schema: 2,
            pack: "demo".into(),
            variant: "lite2".into(),
            revision: 1,
            generated: "2026-01-02T00:00:00Z".into(),
            expires: None,
            files: vec![
                ManifestFileEntry {
                    path: "mods/core.jar".into(),
                    sha256: local_sha.clone(),
                    size: local_bytes.len() as u64,
                    url: format!("{base_url}/files/{local_sha}"),
                    disabled: false,
                },
                ManifestFileEntry {
                    path: "mods/opt.jar".into(),
                    sha256: ext_sha.clone(),
                    size: 123,
                    url: format!("https://mirror.example.com/files/{ext_sha}"),
                    disabled: true,
                },
            ],
            clean: vec!["mods".into()],
            min_keys_revision: None,
            min_client_revision: None,
        };
        let new_mf_bytes = serde_json::to_vec_pretty(&new_mf).unwrap();
        let new_mf_sha = hex::encode(Sha256::digest(&new_mf_bytes));
        let new_mf_env = sign_envelope(&new_mf_bytes, CTX_MANIFEST, &[&kp]).unwrap();

        let mut new_vars = BTreeMap::new();
        new_vars.insert(
            "lite2".into(),
            IndexVariantInfo {
                url: format!("{base_url}/packs/demo/lite2/manifest.json"),
                files: 2,
                bytes: local_bytes.len() as u64 + 123,
                revision: Some(1),
                manifest_sha256: Some(new_mf_sha),
                mrpack: None,
                mrpack_sha256: None,
                prism: None,
                prism_sha256: None,
            },
        );
        let new_idx = IndexPayload {
            schema: 2,
            revision: 2,
            generated: "2026-01-02T00:00:00Z".into(),
            expires: None,
            packs: vec![IndexPackInfo {
                name: "demo".into(),
                minecraft: Some("1.21.1".into()),
                loader: Some("fabric 0.16.10".into()),
                description: None,
                variants: new_vars,
            }],
            installer: None,
            installer_sha256: None,
        };
        let new_idx_env = sign_envelope(&serde_json::to_vec_pretty(&new_idx).unwrap(), CTX_INDEX, &[&kp]).unwrap();

        // 1. Test `.psbundle` preview
        let bundle_path = dir.path().join("release.psbundle");
        {
            let f = File::create(&bundle_path).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            let meta = BundleMeta {
                format: BUNDLE_FORMAT.into(),
                action: "publish".into(),
                base_url: base_url.into(),
                created_at: "2026-01-02T00:00:00Z".into(),
                removed_variants: vec![("demo".into(), "lite".into())],
                removed_packs: vec![],
            };
            zw.start_file("bundle.json", opts).unwrap();
            zw.write_all(&serde_json::to_vec_pretty(&meta).unwrap()).unwrap();
            zw.start_file("packs/index.json", opts).unwrap();
            zw.write_all(&serde_json::to_vec_pretty(&new_idx_env).unwrap()).unwrap();
            zw.start_file("packs/demo/lite2/manifest.json", opts).unwrap();
            zw.write_all(&serde_json::to_vec_pretty(&new_mf_env).unwrap()).unwrap();
            zw.finish().unwrap();
        }
        let preview = preview_psbundle_file_with_policy(
            &bundle_path,
            data_dir,
            &policy,
            None,
            false,
        )
        .expect("bundle with external /files/<sha> mirror URL must be accepted");
        assert_eq!(preview.variants.len(), 1);
        let vp = &preview.variants[0];
        assert!(
            vp.warnings.iter().any(|w| w.contains("min_keys_revision") && w.contains("4 -> (none)")),
            "expected bundle preview min_keys_revision downgrade warning on renamed variant, got: {:?}",
            vp.warnings
        );
        assert!(
            vp.warnings.iter().any(|w| w.contains("min_client_revision") && w.contains("3 -> (none)")),
            "expected bundle preview min_client_revision downgrade warning on renamed variant, got: {:?}",
            vp.warnings
        );

        // 2. Test direct commit apply
        let commit_req = PublishCommitRequest {
            action: "publish".into(),
            index_envelope: new_idx_env,
            manifests: vec![SignedManifestCommit {
                pack: "demo".into(),
                variant: "lite2".into(),
                envelope: new_mf_env,
            }],
            removed_variants: vec![("demo".into(), "lite".into())],
            removed_packs: vec![],
        };
        let commit_prev = apply_commit_request_with_policy(
            commit_req,
            data_dir,
            &policy,
            None,
            "cli-token",
            "alice",
            false,
        )
        .expect("commit with external /files/<sha> mirror URL must be accepted");
        let cvp = &commit_prev.variants[0];
        assert!(
            cvp.warnings.iter().any(|w| w.contains("min_keys_revision") && w.contains("4 -> (none)")),
            "expected commit min_keys_revision downgrade warning on renamed variant, got: {:?}",
            cvp.warnings
        );
        assert!(
            cvp.warnings.iter().any(|w| w.contains("min_client_revision") && w.contains("3 -> (none)")),
            "expected commit min_client_revision downgrade warning on renamed variant, got: {:?}",
            cvp.warnings
        );
    }

    #[test]
    fn bundle_and_commit_reject_mismatched_local_blob_url_sha() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path();
        let kp = HybridKeyPair::generate(Some("test".into())).unwrap();
        let pub_keys = vec![kp.to_public().unwrap()];
        let policy = TrustPolicy::Static(&pub_keys);
        let base_url = "https://packs.example.com";

        let bytes_a = b"mod-a";
        let bytes_b = b"mod-b";
        let sha_a = hex::encode(Sha256::digest(bytes_a));
        let sha_b = hex::encode(Sha256::digest(bytes_b));
        fs::create_dir_all(data_dir.join("blobs")).unwrap();
        fs::write(data_dir.join("blobs").join(&sha_a), bytes_a).unwrap();
        fs::write(data_dir.join("blobs").join(&sha_b), bytes_b).unwrap();

        let mf = ManifestPayload {
            schema: 2,
            pack: "demo".into(),
            variant: "lite".into(),
            revision: 1,
            generated: "2026-01-01T00:00:00Z".into(),
            expires: None,
            files: vec![ManifestFileEntry {
                path: "mods/mismatched.jar".into(),
                sha256: sha_a.clone(),
                size: bytes_a.len() as u64,
                url: format!("{base_url}/files/{sha_b}"),
                disabled: true,
            }],
            clean: vec!["mods".into()],
            min_keys_revision: None,
            min_client_revision: None,
        };
        let mf_bytes = serde_json::to_vec_pretty(&mf).unwrap();
        let mf_sha = hex::encode(Sha256::digest(&mf_bytes));
        let mf_env = sign_envelope(&mf_bytes, CTX_MANIFEST, &[&kp]).unwrap();

        let mut vars = BTreeMap::new();
        vars.insert(
            "lite".into(),
            IndexVariantInfo {
                url: format!("{base_url}/packs/demo/lite/manifest.json"),
                files: 1,
                bytes: bytes_a.len() as u64,
                revision: Some(1),
                manifest_sha256: Some(mf_sha),
                mrpack: None,
                mrpack_sha256: None,
                prism: None,
                prism_sha256: None,
            },
        );
        let idx = IndexPayload {
            schema: 2,
            revision: 1,
            generated: "2026-01-01T00:00:00Z".into(),
            expires: None,
            packs: vec![IndexPackInfo {
                name: "demo".into(),
                minecraft: Some("1.21.1".into()),
                loader: Some("fabric 0.16.10".into()),
                description: None,
                variants: vars,
            }],
            installer: None,
            installer_sha256: None,
        };
        let idx_env = sign_envelope(&serde_json::to_vec_pretty(&idx).unwrap(), CTX_INDEX, &[&kp]).unwrap();

        // 1. Bundle preview must reject mismatched local /files/<sha_b> URL
        let bundle_path = dir.path().join("bad-local-sha.psbundle");
        {
            let f = File::create(&bundle_path).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            let meta = BundleMeta {
                format: BUNDLE_FORMAT.into(),
                action: "publish".into(),
                base_url: base_url.into(),
                created_at: "2026-01-01T00:00:00Z".into(),
                removed_variants: vec![],
                removed_packs: vec![],
            };
            zw.start_file("bundle.json", opts).unwrap();
            zw.write_all(&serde_json::to_vec_pretty(&meta).unwrap()).unwrap();
            zw.start_file("packs/index.json", opts).unwrap();
            zw.write_all(&serde_json::to_vec_pretty(&idx_env).unwrap()).unwrap();
            zw.start_file("packs/demo/lite/manifest.json", opts).unwrap();
            zw.write_all(&serde_json::to_vec_pretty(&mf_env).unwrap()).unwrap();
            zw.finish().unwrap();
        }
        let err_bundle = preview_psbundle_file_with_policy(&bundle_path, data_dir, &policy, None, false).unwrap_err();
        assert!(
            err_bundle.contains("references sha256") && err_bundle.contains(&sha_b) && err_bundle.contains(&sha_a),
            "expected bundle preview to reject mismatched local /files/<sha>, got: {err_bundle}"
        );

        // 2. Direct commit must also reject mismatched local /files/<sha_b> URL
        let commit_req = PublishCommitRequest {
            action: "publish".into(),
            index_envelope: idx_env,
            manifests: vec![SignedManifestCommit {
                pack: "demo".into(),
                variant: "lite".into(),
                envelope: mf_env,
            }],
            removed_variants: vec![],
            removed_packs: vec![],
        };
        let err_commit = apply_commit_request_with_policy(
            commit_req,
            data_dir,
            &policy,
            None,
            "cli-token",
            "alice",
            false,
        )
        .unwrap_err();
        assert!(
            err_commit.contains("references sha256") && err_commit.contains(&sha_b) && err_commit.contains(&sha_a),
            "expected commit to reject mismatched local /files/<sha>, got: {err_commit}"
        );
    }

    #[test]
    fn bundle_and_commit_reject_local_blob_url_with_query_or_fragment() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path();
        let kp = HybridKeyPair::generate(Some("op".into())).unwrap();
        let pk = kp.to_public().unwrap();
        let policy = TrustPolicy::Static(&[pk]);
        let base_url = "https://packs.example.com";

        let bytes_a = b"mod-a";
        let sha_a = hex::encode(Sha256::digest(bytes_a));
        // Deliberately do NOT write blob_a to disk: a query/fragment on /files/<sha> must be
        // rejected instead of sneaking through as an external URL without blob verification.

        for (label, bad_url) in [
            ("query", format!("{base_url}/files/{sha_a}?v=1")),
            ("fragment", format!("{base_url}/files/{sha_a}#frag")),
        ] {
            let mf = ManifestPayload {
                schema: 2,
                pack: "demo".into(),
                variant: "lite".into(),
                revision: 1,
                generated: "2026-01-01T00:00:00Z".into(),
                expires: None,
                files: vec![ManifestFileEntry {
                    path: "mods/a.jar".into(),
                    sha256: sha_a.clone(),
                    size: bytes_a.len() as u64,
                    url: bad_url,
                    disabled: true,
                }],
                clean: vec!["mods".into()],
                min_keys_revision: None,
                min_client_revision: None,
            };
            let mf_bytes = serde_json::to_vec_pretty(&mf).unwrap();
            let mf_sha = hex::encode(Sha256::digest(&mf_bytes));
            let mf_env = sign_envelope(&mf_bytes, CTX_MANIFEST, &[&kp]).unwrap();

            let mut vars = BTreeMap::new();
            vars.insert(
                "lite".into(),
                IndexVariantInfo {
                    url: format!("{base_url}/packs/demo/lite/manifest.json"),
                    files: 1,
                    bytes: bytes_a.len() as u64,
                    revision: Some(1),
                    manifest_sha256: Some(mf_sha),
                    mrpack: None,
                    mrpack_sha256: None,
                    prism: None,
                    prism_sha256: None,
                },
            );
            let idx = IndexPayload {
                schema: 2,
                revision: 1,
                generated: "2026-01-01T00:00:00Z".into(),
                expires: None,
                packs: vec![IndexPackInfo {
                    name: "demo".into(),
                    minecraft: Some("1.21.1".into()),
                    loader: Some("fabric 0.16.10".into()),
                    description: None,
                    variants: vars,
                }],
                installer: None,
                installer_sha256: None,
            };
            let idx_env = sign_envelope(&serde_json::to_vec_pretty(&idx).unwrap(), CTX_INDEX, &[&kp]).unwrap();

            let bundle_path = dir.path().join(format!("bad-local-{label}.psbundle"));
            {
                let f = File::create(&bundle_path).unwrap();
                let mut zw = zip::ZipWriter::new(f);
                let opts = zip::write::SimpleFileOptions::default();
                let meta = BundleMeta {
                    format: BUNDLE_FORMAT.into(),
                    action: "publish".into(),
                    base_url: base_url.into(),
                    created_at: "2026-01-01T00:00:00Z".into(),
                    removed_variants: vec![],
                    removed_packs: vec![],
                };
                zw.start_file("bundle.json", opts).unwrap();
                zw.write_all(&serde_json::to_vec_pretty(&meta).unwrap()).unwrap();
                zw.start_file("packs/index.json", opts).unwrap();
                zw.write_all(&serde_json::to_vec_pretty(&idx_env).unwrap()).unwrap();
                zw.start_file("packs/demo/lite/manifest.json", opts).unwrap();
                zw.write_all(&serde_json::to_vec_pretty(&mf_env).unwrap()).unwrap();
                zw.finish().unwrap();
            }
            let err_bundle =
                preview_psbundle_file_with_policy(&bundle_path, data_dir, &policy, None, false).unwrap_err();
            assert!(
                err_bundle.contains("query parameters or fragments"),
                "case {label}: expected bundle preview rejection, got: {err_bundle}"
            );

            let commit_req = PublishCommitRequest {
                action: "publish".into(),
                index_envelope: idx_env,
                manifests: vec![SignedManifestCommit {
                    pack: "demo".into(),
                    variant: "lite".into(),
                    envelope: mf_env,
                }],
                removed_variants: vec![],
                removed_packs: vec![],
            };
            let err_commit = apply_commit_request_with_policy(
                commit_req,
                data_dir,
                &policy,
                None,
                "cli-token",
                "alice",
                false,
            )
            .unwrap_err();
            assert!(
                err_commit.contains("query parameters or fragments"),
                "case {label}: expected commit rejection, got: {err_commit}"
            );
        }
    }

    #[test]
    fn bundle_and_commit_reject_non_canonical_variant_url_and_local_blob_path_tricks() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path();
        let kp = HybridKeyPair::generate(Some("op".into())).unwrap();
        let pk = kp.to_public().unwrap();
        let policy = TrustPolicy::Static(std::slice::from_ref(&pk));
        let base_url = "https://packs.example.com";

        let bytes = b"mod-payload";
        let sha = hex::encode(Sha256::digest(bytes));
        fs::create_dir_all(data_dir.join("blobs")).unwrap();
        fs::write(data_dir.join("blobs").join(&sha), bytes).unwrap();

        // 1) Non-canonical index variant URL with query param must be rejected
        let good_mf = ManifestPayload {
            schema: 2,
            pack: "demo".into(),
            variant: "lite".into(),
            revision: 1,
            generated: Utc::now().to_rfc3339(),
            expires: None,
            files: vec![ManifestFileEntry {
                path: "mods/opt.jar".into(),
                sha256: sha.clone(),
                size: bytes.len() as u64,
                url: format!("{base_url}/files/{sha}"),
                disabled: true,
            }],
            clean: vec!["mods".into()],
            min_keys_revision: None,
            min_client_revision: None,
        };
        let good_mf_bytes = serde_json::to_vec_pretty(&good_mf).unwrap();
        let good_mf_sha = hex::encode(Sha256::digest(&good_mf_bytes));
        let good_mf_env = sign_envelope(&good_mf_bytes, CTX_MANIFEST, &[&kp]).unwrap();
        let mut bad_idx_vars = BTreeMap::new();
        bad_idx_vars.insert(
            "lite".into(),
            IndexVariantInfo {
                url: format!("{base_url}/packs/demo/lite/manifest.json?v=1"),
                files: 1,
                bytes: bytes.len() as u64,
                revision: Some(1),
                manifest_sha256: Some(good_mf_sha),
                mrpack: None,
                mrpack_sha256: None,
                prism: None,
                prism_sha256: None,
            },
        );
        let bad_idx = IndexPayload {
            schema: 2,
            revision: 1,
            generated: Utc::now().to_rfc3339(),
            expires: None,
            installer: None,
            installer_sha256: None,
            packs: vec![IndexPackInfo {
                name: "demo".into(),
                minecraft: Some("1.21.1".into()),
                loader: Some("fabric 0.16.10".into()),
                description: None,
                variants: bad_idx_vars,
            }],
        };
        let bad_idx_env = sign_envelope(&serde_json::to_vec_pretty(&bad_idx).unwrap(), CTX_INDEX, &[&kp]).unwrap();
        let err_idx = apply_commit_request_with_policy(
            PublishCommitRequest {
                action: "publish".into(),
                index_envelope: bad_idx_env,
                manifests: vec![SignedManifestCommit {
                    pack: "demo".into(),
                    variant: "lite".into(),
                    envelope: good_mf_env,
                }],
                removed_variants: vec![],
                removed_packs: vec![],
            },
            data_dir,
            &policy,
            None,
            "alice",
            "test",
            false,
        )
        .unwrap_err();
        assert!(
            err_idx.contains("must end with '/packs/demo/lite/manifest.json'"),
            "expected canonical variant URL error, got: {err_idx}"
        );

        // 2) Non-canonical same-origin /files/ paths (double slash, percent-encoded, trailing slash, userinfo)
        for bad_blob_url in [
            format!("{base_url}//files/{sha}"),
            format!("{base_url}/%66iles/{sha}"),
            format!("{base_url}/files/{sha}/"),
            format!("https://user@packs.example.com/files/{sha}"),
        ] {
            let mf = ManifestPayload {
                files: vec![ManifestFileEntry {
                    path: "mods/opt.jar".into(),
                    sha256: sha.clone(),
                    size: bytes.len() as u64,
                    url: bad_blob_url.clone(),
                    disabled: true,
                }],
                ..good_mf.clone()
            };
            let mf_bytes = serde_json::to_vec_pretty(&mf).unwrap();
            let mf_sha = hex::encode(Sha256::digest(&mf_bytes));
            let mf_env = sign_envelope(&mf_bytes, CTX_MANIFEST, &[&kp]).unwrap();
            let mut vars = BTreeMap::new();
            vars.insert(
                "lite".into(),
                IndexVariantInfo {
                    url: format!("{base_url}/packs/demo/lite/manifest.json"),
                    files: 1,
                    bytes: bytes.len() as u64,
                    revision: Some(1),
                    manifest_sha256: Some(mf_sha),
                    mrpack: None,
                    mrpack_sha256: None,
                    prism: None,
                    prism_sha256: None,
                },
            );
            let idx = IndexPayload {
                packs: vec![IndexPackInfo {
                    name: "demo".into(),
                    minecraft: Some("1.21.1".into()),
                    loader: Some("fabric 0.16.10".into()),
                    description: None,
                    variants: vars,
                }],
                ..bad_idx.clone()
            };
            let idx_env = sign_envelope(&serde_json::to_vec_pretty(&idx).unwrap(), CTX_INDEX, &[&kp]).unwrap();
            let err = apply_commit_request_with_policy(
                PublishCommitRequest {
                    action: "publish".into(),
                    index_envelope: idx_env,
                    manifests: vec![SignedManifestCommit {
                        pack: "demo".into(),
                        variant: "lite".into(),
                        envelope: mf_env,
                    }],
                    removed_variants: vec![],
                    removed_packs: vec![],
                },
                data_dir,
                &policy,
                None,
                "alice",
                "test",
                false,
            )
            .expect_err(&format!("expected rejection for {bad_blob_url}"));
            assert!(
                err.contains("non-canonical") || err.contains("userinfo"),
                "unexpected error for {bad_blob_url}: {err}"
            );
        }
    }
}
