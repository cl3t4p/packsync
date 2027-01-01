use crate::crypto::{CTX_INDEX, CTX_MANIFEST, HybridKeyPair, HybridPublicKey, sign_envelope, verify_envelope};
use crate::external::resolve_external_urls;
use crate::mods::check_mods;
use crate::packages::{mrpack_dependencies, write_index_html, write_installer_jar, write_mrpack, write_prism_zip};
use crate::storage::{
    AuditLogEntry, PublishLock, append_audit_log, atomic_write_json, current_user,
    decode_envelope_payload, fsync_dir, ingest_blob, list_manifests, sha256_file,
};
use crate::validate::{
    PackConfig, ResolvedVariant, build_variant, is_valid_pack_name, resolve_variants, validate_public_base_url,
};
use chrono::{Duration, SecondsFormat, Utc};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestFileEntry {
    pub path: String,
    pub sha256: String,
    pub size: u64,
    pub url: String,
    #[serde(default, skip_serializing_if = "crate::validate::is_false")]
    pub disabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestPayload {
    pub schema: u32,
    pub pack: String,
    pub variant: String,
    pub revision: u64,
    pub generated: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires: Option<String>,
    pub files: Vec<ManifestFileEntry>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub clean: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub min_keys_revision: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub min_client_revision: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexVariantInfo {
    pub url: String,
    pub files: usize,
    pub bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub revision: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub manifest_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub mrpack: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub mrpack_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub prism: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub prism_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexPackInfo {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub minecraft: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub loader: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub variants: BTreeMap<String, IndexVariantInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexPayload {
    pub schema: u32,
    pub revision: u64,
    pub generated: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub expires: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub installer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub installer_sha256: Option<String>,
    pub packs: Vec<IndexPackInfo>,
}

pub struct PublishOptions<'a> {
    pub sources: Vec<PathBuf>,
    pub data_dir: PathBuf,
    pub public_base_url: String,
    pub signers: Vec<&'a HybridKeyPair>,
    pub trusted_keys: Option<&'a [HybridPublicKey]>,
    pub client_jar: Option<PathBuf>,
    pub insecure_dev: bool,
    pub dry_run: bool,
    pub index_expires_days: Option<u64>,
}

pub(crate) fn read_existing_manifest(path: &Path) -> Option<ManifestPayload> {
    if !path.is_file() {
        return None;
    }
    let (_, val) = decode_envelope_payload(path).ok()?;
    serde_json::from_value(val).ok()
}

pub(crate) fn read_existing_index(path: &Path) -> Option<IndexPayload> {
    if !path.is_file() {
        return None;
    }
    let (_, val) = decode_envelope_payload(path).ok()?;
    serde_json::from_value(val).ok()
}

fn build_verify_keys(
    signers: &[&HybridKeyPair],
    trusted_keys: Option<&[HybridPublicKey]>,
) -> Vec<HybridPublicKey> {
    let mut keys: Vec<HybridPublicKey> = match trusted_keys {
        Some(k) if !k.is_empty() => k.to_vec(),
        _ => Vec::new(),
    };
    for s in signers {
        if let Ok(pk) = s.to_public()
            && !keys.iter().any(|k| k.key_id == pk.key_id)
        {
            keys.push(pk);
        }
    }
    keys
}

fn read_verified_existing_manifest(
    path: &Path,
    pack: &str,
    variant: &str,
    verify_keys: &[HybridPublicKey],
) -> Result<Option<ManifestPayload>, String> {
    if !path.is_file() {
        return Ok(None);
    }
    let (env, _) = decode_envelope_payload(path)?;
    let (verified_bytes, _) = verify_envelope(&env, CTX_MANIFEST, verify_keys).map_err(|e| {
        format!(
            "refusing to trust unverified existing manifest {pack}/{variant} ({e}); pass --root-keys packsync-root.json (with verified data/client/keys.json) if signed by another trusted key"
        )
    })?;
    let mf: ManifestPayload = serde_json::from_slice(&verified_bytes)
        .map_err(|e| format!("parse verified manifest {pack}/{variant}: {e}"))?;
    if mf.pack != pack || mf.variant != variant {
        return Err(format!(
            "existing manifest {pack}/{variant} has scope mismatch ({}/{})",
            mf.pack, mf.variant
        ));
    }
    Ok(Some(mf))
}

fn read_verified_existing_index(
    path: &Path,
    verify_keys: &[HybridPublicKey],
) -> Result<Option<IndexPayload>, String> {
    if !path.is_file() {
        return Ok(None);
    }
    let (env, _) = decode_envelope_payload(path)?;
    let (verified_bytes, _) = verify_envelope(&env, CTX_INDEX, verify_keys).map_err(|e| {
        format!(
            "refusing to merge/re-sign unverified existing packs/index.json ({e}); pass --root-keys packsync-root.json (with verified data/client/keys.json) if signed by another trusted key"
        )
    })?;
    let idx: IndexPayload = serde_json::from_slice(&verified_bytes)
        .map_err(|e| format!("parse verified packs/index.json: {e}"))?;
    Ok(Some(idx))
}

pub(crate) fn diff_files(
    old: Option<&ManifestPayload>,
    new_files: &[ManifestFileEntry],
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let old_map: HashMap<&str, (&str, bool, &str)> = old
        .map(|m| {
            m.files
                .iter()
                .map(|e| (e.path.as_str(), (e.sha256.as_str(), e.disabled, e.url.as_str())))
                .collect()
        })
        .unwrap_or_default();
    let new_map: HashMap<&str, (&str, bool, &str)> = new_files
        .iter()
        .map(|e| (e.path.as_str(), (e.sha256.as_str(), e.disabled, e.url.as_str())))
        .collect();

    let mut added: Vec<String> = new_map
        .keys()
        .filter(|k| !old_map.contains_key(*k))
        .map(|s| (*s).to_string())
        .collect();
    let mut removed: Vec<String> = old_map
        .keys()
        .filter(|k| !new_map.contains_key(*k))
        .map(|s| (*s).to_string())
        .collect();
    let mut updated: Vec<String> = new_map
        .iter()
        .filter(|(k, v)| old_map.get(*k).map(|ov| ov != *v).unwrap_or(false))
        .map(|(k, _)| (*k).to_string())
        .collect();

    added.sort();
    removed.sort();
    updated.sort();
    (added, updated, removed)
}

/// Computes default-state annotations keyed by manifest file path:
/// `"disabled"`, `"enabled->disabled"`, `"disabled->enabled"`, or `"was-disabled"`.
pub(crate) fn compute_preview_disabled_states(
    old: Option<&ManifestPayload>,
    new_files: &[ManifestFileEntry],
    added: &[String],
    updated: &[String],
    removed: &[String],
) -> BTreeMap<String, String> {
    let old_dis: HashMap<&str, bool> = old
        .map(|m| m.files.iter().map(|e| (e.path.as_str(), e.disabled)).collect())
        .unwrap_or_default();
    let new_dis: HashMap<&str, bool> = new_files
        .iter()
        .map(|e| (e.path.as_str(), e.disabled))
        .collect();
    let mut out = BTreeMap::new();
    for p in added {
        if new_dis.get(p.as_str()).copied().unwrap_or(false) {
            out.insert(p.clone(), "disabled".to_string());
        }
    }
    for p in updated {
        let was = old_dis.get(p.as_str()).copied().unwrap_or(false);
        let now = new_dis.get(p.as_str()).copied().unwrap_or(false);
        if !was && now {
            out.insert(p.clone(), "enabled->disabled".to_string());
        } else if was && !now {
            out.insert(p.clone(), "disabled->enabled".to_string());
        } else if now {
            out.insert(p.clone(), "disabled".to_string());
        }
    }
    for p in removed {
        if old_dis.get(p.as_str()).copied().unwrap_or(false) {
            out.insert(p.clone(), "was-disabled".to_string());
        }
    }
    out
}

/// Infers this server's public base URL from `packs/index.json` (preferring the matching
/// `(pack, variant)` entry, then any pack variant URL, then `installer`).
pub(crate) fn infer_base_url_from_index(
    idx: &IndexPayload,
    pack: &str,
    variant: &str,
) -> Option<String> {
    if let Some(pinfo) = idx.packs.iter().find(|p| p.name == pack)
        && let Some(vi) = pinfo.variants.get(variant)
        && let Some(base) = vi
            .url
            .strip_suffix(&format!("/packs/{pack}/{variant}/manifest.json"))
            .map(|b| b.trim_end_matches('/').to_string())
            .filter(|b| !b.is_empty())
    {
        return Some(base);
    }
    for pinfo in &idx.packs {
        for (vn, vi) in &pinfo.variants {
            if let Some(base) = vi
                .url
                .strip_suffix(&format!("/packs/{}/{vn}/manifest.json", pinfo.name))
                .map(|b| b.trim_end_matches('/').to_string())
                .filter(|b| !b.is_empty())
            {
                return Some(base);
            }
        }
    }
    idx.installer.as_deref().and_then(|u| {
        u.strip_suffix("/packsync-installer.jar")
            .map(|b| b.trim_end_matches('/').to_string())
            .filter(|b| !b.is_empty())
    })
}

/// If `url` points to a `/files/<hash>` path on this server (`base_url`, or `expected_origin`
/// when `base_url` is unknown), returns `<hash>` (even if query parameters or fragments are
/// present) so callers can detect mismatched or non-canonical local blob URLs rather than
/// treating them as external URLs.
#[cfg(test)]
pub(crate) fn extract_local_blob_url_sha(
    url: &str,
    base_url: Option<&str>,
    expected_origin: Option<&str>,
) -> Option<String> {
    let u = url::Url::parse(url).ok()?;
    let u_orig = crate::storage::canonical_origin_key(url)?;
    if let Some(base) = base_url.map(|b| b.trim().trim_end_matches('/')).filter(|b| !b.is_empty()) {
        let b = url::Url::parse(base).ok()?;
        let b_orig = crate::storage::canonical_origin_key(base)?;
        if u_orig != b_orig || u.username() != b.username() || u.password() != b.password() {
            return None;
        }
        let b_path = b.path().trim_end_matches('/');
        let prefix = format!("{b_path}/files/");
        let rest = u.path().strip_prefix(&prefix)?;
        if !rest.is_empty() && !rest.contains('/') {
            return Some(rest.to_string());
        }
        return None;
    }
    if let Some(exp_orig) = expected_origin.and_then(crate::storage::canonical_origin_key) {
        if u_orig != exp_orig || !u.username().is_empty() || u.password().is_some() {
            return None;
        }
        let (_, rest) = u.path().rsplit_once("/files/")?;
        if !rest.is_empty() && !rest.contains('/') {
            return Some(rest.to_string());
        }
    }
    None
}

fn normalize_url_path_for_blob_check(raw_path: &str) -> String {
    let bytes = raw_path.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let h1 = (bytes[i + 1] as char).to_digit(16);
            let h2 = (bytes[i + 2] as char).to_digit(16);
            if let (Some(a), Some(b)) = (h1, h2) {
                decoded.push(((a << 4) | b) as u8);
                i += 3;
                continue;
            }
        }
        decoded.push(bytes[i]);
        i += 1;
    }
    let text = String::from_utf8_lossy(&decoded);
    let mut collapsed = String::with_capacity(text.len());
    let mut prev_slash = false;
    for ch in text.chars() {
        if ch == '/' {
            if !prev_slash {
                collapsed.push('/');
                prev_slash = true;
            }
        } else {
            collapsed.push(ch);
            prev_slash = false;
        }
    }
    collapsed
}

/// Validates whether `url` targets a local `/files/<sha256>` blob on this server.
///
/// Returns:
/// - `Ok(true)` if `url` is a canonical local blob URL matching `expected_sha` (or ends with
///   `/files/<expected_sha>` when neither `base_url` nor `expected_origin` is known).
/// - `Ok(false)` if `url` is an external URL.
/// - `Err(reason)` if `url` targets this server's `/files/` endpoint with a mismatched SHA-256,
///   userinfo, query parameters/fragments, or non-canonical path forms (`//files/`, `/%66iles/`,
///   trailing slash, extra segments, or empty hash).
pub(crate) fn check_local_blob_url(
    url: &str,
    expected_sha: &str,
    base_url: Option<&str>,
    expected_origin: Option<&str>,
) -> Result<bool, String> {
    let trimmed_base = base_url
        .map(|b| b.trim().trim_end_matches('/'))
        .filter(|b| !b.is_empty());

    if let (Ok(u), Some(u_orig)) = (url::Url::parse(url), crate::storage::canonical_origin_key(url)) {
        let u_norm = normalize_url_path_for_blob_check(u.path());

        if let Some(base) = trimmed_base
            && let (Ok(b), Some(b_orig)) =
                (url::Url::parse(base), crate::storage::canonical_origin_key(base))
        {
            if u_orig == b_orig {
                let b_norm_path = normalize_url_path_for_blob_check(b.path());
                let b_norm_prefix = b_norm_path.trim_end_matches('/');
                let files_base = format!("{b_norm_prefix}/files");
                let files_slash = format!("{files_base}/");
                if u_norm == files_base || u_norm.starts_with(&files_slash) {
                    if u.username() != b.username() || u.password() != b.password() {
                        return Err("must not contain userinfo".to_string());
                    }
                    let raw_prefix = format!("{}/files/", b.path().trim_end_matches('/'));
                    if let Some(raw_rest) = u.path().strip_prefix(&raw_prefix)
                        && !raw_rest.is_empty()
                        && !raw_rest.contains('/')
                        && u_norm == u.path()
                    {
                        if raw_rest != expected_sha {
                            return Err(format!(
                                "references sha256 '{raw_rest}' instead of '{expected_sha}'"
                            ));
                        }
                        if u.query().is_some() || u.fragment().is_some() {
                            return Err("must not contain query parameters or fragments".to_string());
                        }
                        return Ok(true);
                    }
                    return Err(format!(
                        "has non-canonical local blob path '{}' (expected '{raw_prefix}{expected_sha}')",
                        u.path()
                    ));
                }
            }
            return Ok(false);
        }

        if let Some(exp_orig) = expected_origin.and_then(crate::storage::canonical_origin_key) {
            if u_orig == exp_orig
                && (u_norm == "/files"
                    || u_norm.ends_with("/files")
                    || u_norm.contains("/files/"))
            {
                if !u.username().is_empty() || u.password().is_some() {
                    return Err("must not contain userinfo".to_string());
                }
                if let Some((raw_prefix, raw_rest)) = u.path().rsplit_once("/files/")
                    && !raw_rest.is_empty()
                    && !raw_rest.contains('/')
                    && !raw_prefix.ends_with('/')
                    && u_norm == u.path()
                {
                    if raw_rest != expected_sha {
                        return Err(format!(
                            "references sha256 '{raw_rest}' instead of '{expected_sha}'"
                        ));
                    }
                    if u.query().is_some() || u.fragment().is_some() {
                        return Err("must not contain query parameters or fragments".to_string());
                    }
                    return Ok(true);
                }
                return Err(format!(
                    "has non-canonical local blob path '{}'",
                    u.path()
                ));
            }
            return Ok(false);
        }
    }

    let has_base = trimmed_base.is_some();
    let has_origin = expected_origin
        .and_then(crate::storage::canonical_origin_key)
        .is_some();
    if !has_base && !has_origin && is_local_blob_url(url, expected_sha, None) {
        return Ok(true);
    }
    Ok(false)
}

/// Returns true if `url` points to a local blob served by this server (`/files/<sha256>`).
/// When `base_url` is known, normalizes and compares against `<base_url>/files/<sha256>` so
/// external mirror URLs that happen to end with `/files/<sha256>` are not misclassified as local
/// blobs, while host casing or explicit default ports (`:443` / `:80`) still match.
pub(crate) fn is_local_blob_url(url: &str, sha256: &str, base_url: Option<&str>) -> bool {
    let suffix = format!("/files/{sha256}");
    if let Some(base) = base_url.map(|b| b.trim().trim_end_matches('/')).filter(|b| !b.is_empty()) {
        let expected = format!("{base}{suffix}");
        match (url::Url::parse(url), url::Url::parse(&expected)) {
            (Ok(u), Ok(e)) => u == e,
            _ => url == expected,
        }
    } else {
        url.ends_with(&suffix)
    }
}

/// Computes the maximum live `(min_keys_revision, min_client_revision)` across all existing
/// published variants of `pack_name` on disk (used as fallback baseline for newly added or renamed variants).
pub(crate) fn pack_live_pins_from_disk(
    data_dir: &Path,
    old_index: Option<&IndexPayload>,
    pack_name: &str,
) -> (Option<u64>, Option<u64>) {
    let pdir = data_dir.join("packs").join(pack_name);
    let mut variant_names: BTreeSet<String> = BTreeSet::new();
    if let Some(idx) = old_index
        && let Some(pinfo) = idx.packs.iter().find(|p| p.name == pack_name)
    {
        variant_names.extend(pinfo.variants.keys().cloned());
    }
    if variant_names.is_empty()
        && pdir.is_dir()
        && let Ok(rd) = fs::read_dir(&pdir)
    {
        for entry in rd.flatten() {
            if entry.path().is_dir() {
                variant_names.insert(entry.file_name().to_string_lossy().into_owned());
            }
        }
    }
    let mut max_keys: Option<u64> = None;
    let mut max_client: Option<u64> = None;
    for vn in variant_names {
        if let Some(m) = read_existing_manifest(&pdir.join(&vn).join("manifest.json")) {
            if let Some(rk) = m.min_keys_revision.filter(|&v| v >= 1) {
                max_keys = Some(max_keys.map_or(rk, |cur| cur.max(rk)));
            }
            if let Some(rc) = m.min_client_revision.filter(|&v| v >= 1) {
                max_client = Some(max_client.map_or(rc, |cur| cur.max(rc)));
            }
        }
    }
    (max_keys, max_client)
}

fn should_report_url_change(old_sha: &str, new_sha: &str, old_url: &str, new_url: &str) -> bool {
    if old_url == new_url {
        return false;
    }
    if old_sha == new_sha {
        return true;
    }
    match (
        crate::storage::canonical_origin_key(old_url),
        crate::storage::canonical_origin_key(new_url),
    ) {
        (Some(a), Some(b)) => a != b,
        _ => true,
    }
}

static STEM_SUFFIX_RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
    regex::Regex::new(r"(?i)([-_+.\s]+(fabric|neoforge|forge|quilt|mc\d[\d.]*|v?\d[\d.+a-z-]*))+$")
        .unwrap()
});

struct PathParts<'a> {
    entry: &'a ManifestFileEntry,
    dir_lower: String,
    base_lower: String,
    ext_lower: String,
    stem: String,
    matched: bool,
    case_only: bool,
}

fn split_manifest_path(entry: &ManifestFileEntry) -> PathParts<'_> {
    let s = entry.path.as_str();
    let (dir, name) = match s.rfind('/') {
        Some(idx) => (&s[..=idx], &s[idx + 1..]),
        None => ("", s),
    };
    let (base, ext) = match name.rfind('.') {
        Some(dot) if dot > 0 => (&name[..dot], &name[dot..]),
        _ => (name, ""),
    };
    let base_lower = base.to_lowercase();
    let stripped = STEM_SUFFIX_RE.replace(&base_lower, "");
    let trimmed = stripped.trim_end_matches(|c: char| matches!(c, '-' | '_' | '+' | '.') || c.is_whitespace());
    let stem = if trimmed.is_empty() {
        base_lower.clone()
    } else {
        trimmed.to_string()
    };
    PathParts {
        entry,
        dir_lower: dir.to_lowercase(),
        base_lower,
        ext_lower: ext.to_lowercase(),
        stem,
        matched: false,
        case_only: false,
    }
}

fn common_prefix_chars(a: &str, b: &str) -> usize {
    a.chars().zip(b.chars()).take_while(|(ca, cb)| ca == cb).count()
}

/// Computes source URL changes keyed by manifest file path (`path -> [old_url, new_url]`) for
/// updated entries and paired replacements (case-only renames, versioned stem replacements, and
/// 1-for-1 same-directory swaps, matching Admin UI `classifyVariantDiff`): reports any URL change
/// when SHA-256 is unchanged, and cross-origin source changes when SHA-256 changed (avoiding noise
/// on routine same-origin `/files/<old_sha>` -> `/files/<new_sha>` or same-CDN version updates).
pub(crate) fn compute_preview_url_changes(
    old: Option<&ManifestPayload>,
    new_files: &[ManifestFileEntry],
    updated: &[String],
) -> BTreeMap<String, [String; 2]> {
    let Some(prev) = old else {
        return BTreeMap::new();
    };
    let old_entries: HashMap<&str, (&str, &str)> = prev
        .files
        .iter()
        .map(|e| (e.path.as_str(), (e.sha256.as_str(), e.url.as_str())))
        .collect();
    let new_entries: HashMap<&str, (&str, &str)> = new_files
        .iter()
        .map(|e| (e.path.as_str(), (e.sha256.as_str(), e.url.as_str())))
        .collect();
    let mut out = BTreeMap::new();
    for p in updated {
        if let (Some(&(old_sha, ou)), Some(&(new_sha, nu))) =
            (old_entries.get(p.as_str()), new_entries.get(p.as_str()))
            && should_report_url_change(old_sha, new_sha, ou, nu)
        {
            out.insert(p.clone(), [ou.to_string(), nu.to_string()]);
        }
    }

    // Collect added/removed entries in deterministic path order (matching diff_files / classifyVariantDiff)
    let mut rem_meta: Vec<PathParts<'_>> = prev
        .files
        .iter()
        .filter(|e| !new_entries.contains_key(e.path.as_str()))
        .map(split_manifest_path)
        .collect();
    rem_meta.sort_by(|a, b| a.entry.path.cmp(&b.entry.path));
    let mut add_meta: Vec<PathParts<'_>> = new_files
        .iter()
        .filter(|e| !old_entries.contains_key(e.path.as_str()))
        .map(split_manifest_path)
        .collect();
    add_meta.sort_by(|a, b| a.entry.path.cmp(&b.entry.path));

    let mut pairs: Vec<(&ManifestFileEntry, &ManifestFileEntry)> = Vec::new();

    // Pass 0: exact case-only path renames first
    let mut add_by_lower: HashMap<String, usize> = HashMap::with_capacity(add_meta.len());
    for (ai, a) in add_meta.iter().enumerate() {
        add_by_lower.entry(a.entry.path.to_lowercase()).or_insert(ai);
    }
    for r in &mut rem_meta {
        if let Some(&ai) = add_by_lower.get(&r.entry.path.to_lowercase())
            && !add_meta[ai].matched
        {
            r.matched = true;
            r.case_only = true;
            add_meta[ai].matched = true;
            add_meta[ai].case_only = true;
            pairs.push((r.entry, add_meta[ai].entry));
        }
    }

    // Pass 1: same directory (case-insensitive), same extension, and normalized stem
    for r in &mut rem_meta {
        if r.matched {
            continue;
        }
        let mut best_idx: Option<usize> = None;
        let mut best_score: usize = 0;
        for (ai, a) in add_meta.iter().enumerate() {
            if a.matched {
                continue;
            }
            if a.dir_lower != r.dir_lower || a.ext_lower != r.ext_lower || a.stem != r.stem {
                continue;
            }
            let score = common_prefix_chars(&r.base_lower, &a.base_lower);
            if best_idx.is_none() || score > best_score {
                best_score = score;
                best_idx = Some(ai);
            }
        }
        if let Some(ai) = best_idx {
            r.matched = true;
            add_meta[ai].matched = true;
            pairs.push((r.entry, add_meta[ai].entry));
        }
    }

    // Pass 2: pure 1-for-1 non-case-only same-directory/extension swap
    let mut total_rem_by_dir: HashMap<(String, String), usize> = HashMap::new();
    let mut total_add_by_dir: HashMap<(String, String), usize> = HashMap::new();
    for r in &rem_meta {
        if !r.case_only {
            *total_rem_by_dir
                .entry((r.dir_lower.clone(), r.ext_lower.clone()))
                .or_insert(0) += 1;
        }
    }
    for a in &add_meta {
        if !a.case_only {
            *total_add_by_dir
                .entry((a.dir_lower.clone(), a.ext_lower.clone()))
                .or_insert(0) += 1;
        }
    }
    for r in &mut rem_meta {
        if r.matched {
            continue;
        }
        let key = (r.dir_lower.clone(), r.ext_lower.clone());
        if total_rem_by_dir.get(&key) == Some(&1) && total_add_by_dir.get(&key) == Some(&1)
            && let Some(ai) = add_meta
                .iter()
                .position(|a| !a.matched && a.dir_lower == r.dir_lower && a.ext_lower == r.ext_lower)
        {
            r.matched = true;
            add_meta[ai].matched = true;
            pairs.push((r.entry, add_meta[ai].entry));
        }
    }

    for (old_e, new_e) in pairs {
        if should_report_url_change(&old_e.sha256, &new_e.sha256, &old_e.url, &new_e.url) {
            out.insert(new_e.path.clone(), [old_e.url.clone(), new_e.url.clone()]);
        }
    }
    out
}

/// Computes human-readable warnings for a manifest update (freeze-defense pin downgrades/removals
/// and disabled-by-default mods emitted without `min_client_revision`).
#[cfg(test)]
pub(crate) fn compute_variant_preview_warnings(
    old: Option<&ManifestPayload>,
    new_payload: &ManifestPayload,
) -> Vec<String> {
    compute_variant_preview_warnings_with_pack_pins(old, (None, None), new_payload)
}

/// Like `compute_variant_preview_warnings`, but when `old` is `None` (a newly added or renamed
/// variant), falls back to `pack_live_pins` `(max_live_min_keys_revision, max_live_min_client_revision)`
/// from existing live variants of the same pack so renaming a variant cannot bypass pin-downgrade warnings.
pub(crate) fn compute_variant_preview_warnings_with_pack_pins(
    old: Option<&ManifestPayload>,
    pack_live_pins: (Option<u64>, Option<u64>),
    new_payload: &ManifestPayload,
) -> Vec<String> {
    let mut warnings = Vec::new();
    let (baseline_keys, baseline_client) = match old {
        Some(prev) => (prev.min_keys_revision, prev.min_client_revision),
        None => pack_live_pins,
    };
    if let Some(prev_keys) = baseline_keys
        && new_payload.min_keys_revision.is_none_or(|cur| cur < prev_keys)
    {
        let new_disp = new_payload
            .min_keys_revision
            .map_or_else(|| "(none)".to_string(), |v| v.to_string());
        warnings.push(format!(
            "min_keys_revision is being lowered/removed ({prev_keys} -> {new_disp}); freeze-defense pin weakened!"
        ));
    }
    if let Some(prev_client) = baseline_client
        && new_payload.min_client_revision.is_none_or(|cur| cur < prev_client)
    {
        let new_disp = new_payload
            .min_client_revision
            .map_or_else(|| "(none)".to_string(), |v| v.to_string());
        warnings.push(format!(
            "min_client_revision is being lowered/removed ({prev_client} -> {new_disp}); older clients may be allowed to sync this variant"
        ));
    }
    if new_payload.files.iter().any(|e| e.disabled) && new_payload.min_client_revision.is_none() {
        warnings.push(
            "manifest contains disabled-by-default mods (requires packsync-core v2.3.0+); older clients will install them enabled unless min_client_revision is set or clients self-update first"
                .to_string(),
        );
    }
    warnings
}

pub const MAX_EXPIRES_DAYS: u64 = 3650; // 10 years

pub fn validate_expires_days(days: Option<u64>) -> Result<(), String> {
    if let Some(d) = days
        && d > MAX_EXPIRES_DAYS
    {
        return Err(format!(
            "expires_days exceeds maximum allowed ({MAX_EXPIRES_DAYS} days)"
        ));
    }
    Ok(())
}

pub fn validate_min_revisions(
    min_keys_revision: Option<u64>,
    min_client_revision: Option<u64>,
) -> Result<(), String> {
    if min_keys_revision == Some(0) {
        return Err("min_keys_revision must be >= 1 (or omitted)".into());
    }
    if min_client_revision == Some(0) {
        return Err("min_client_revision must be >= 1 (or omitted)".into());
    }
    Ok(())
}

pub(crate) fn iso_now_plus_days(days: Option<u64>) -> Result<(String, Option<String>), String> {
    validate_expires_days(days)?;
    let now = Utc::now();
    let generated_ts = now.to_rfc3339_opts(SecondsFormat::Secs, true);
    let exp = match days {
        Some(d) => {
            let dur = Duration::try_days(d as i64)
                .ok_or_else(|| "expires_days out of range".to_string())?;
            let dt = now
                .checked_add_signed(dur)
                .ok_or_else(|| "expires_days timestamp overflow".to_string())?;
            Some(dt.to_rfc3339_opts(SecondsFormat::Secs, true))
        }
        None => None,
    };
    Ok((generated_ts, exp))
}

struct PackPlan {
    pack: PackConfig,
    variants: BTreeMap<String, ResolvedVariant>,
    variant_files: BTreeMap<String, BTreeMap<String, crate::validate::BuiltFile>>,
    external: HashMap<PathBuf, String>,
}

pub fn run_publish(opts: PublishOptions<'_>) -> Result<(), String> {
    let public_url = validate_public_base_url(&opts.public_base_url, opts.insecure_dev)?;
    if opts.sources.is_empty() {
        return Err("at least one pack source folder is required".into());
    }
    if opts.signers.is_empty() {
        return Err("at least one signing key is required".into());
    }
    validate_expires_days(opts.index_expires_days)?;

    let _lock = if !opts.dry_run {
        Some(PublishLock::acquire(&opts.data_dir)?)
    } else {
        None
    };

    let blobs_dir = opts.data_dir.join("blobs");
    let tmp_dir = opts.data_dir.join("tmp");
    let packs_dir = opts.data_dir.join("packs");
    let verify_keys = build_verify_keys(&opts.signers, opts.trusted_keys);
    let old_index = read_verified_existing_index(&packs_dir.join("index.json"), &verify_keys)?;

    // 1. Parse, validate, and build file lists for ALL packs BEFORE writing anything
    let mut plans = Vec::new();
    let mut seen_names = HashSet::new();

    for src in &opts.sources {
        let pj = src.join("pack.json");
        if !pj.is_file() {
            return Err(format!("{} has no pack.json", src.display()));
        }
        let raw = fs::read_to_string(&pj)
            .map_err(|e| format!("read {}: {e}", pj.display()))?;
        let pack: PackConfig = serde_json::from_str(&raw)
            .map_err(|e| format!("parse {}: {e}", pj.display()))?;
        if !is_valid_pack_name(&pack.name) {
            return Err(format!("{}: bad pack name '{}'", pj.display(), pack.name));
        }
        validate_expires_days(pack.expires_days)
            .map_err(|e| format!("{}: invalid expires_days: {e}", pj.display()))?;
        validate_min_revisions(pack.min_keys_revision, pack.min_client_revision)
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

        let (external, ext_warnings) =
            resolve_external_urls(&pack, &variant_files, opts.insecure_dev)?;
        for w in ext_warnings {
            eprintln!("  WARNING: {w}");
        }

        plans.push(PackPlan {
            pack,
            variants,
            variant_files,
            external,
        });
    }

    // 2. Collect unique files across ALL packs & variants; ingest blobs in parallel BEFORE writing any manifest
    let mut local_files: BTreeSet<PathBuf> = BTreeSet::new();
    let mut external_files: BTreeSet<PathBuf> = BTreeSet::new();
    for plan in &plans {
        for vf in plan.variant_files.values() {
            for bf in vf.values() {
                if plan.external.contains_key(&bf.disk_path) {
                    external_files.insert(bf.disk_path.clone());
                } else {
                    local_files.insert(bf.disk_path.clone());
                }
            }
        }
    }

    let local_vec: Vec<PathBuf> = local_files.into_iter().collect();
    let ext_vec: Vec<PathBuf> = external_files.into_iter().collect();

    let local_results: Result<Vec<(PathBuf, (String, u64))>, String> = local_vec
        .par_iter()
        .map(|f| {
            let pair = if opts.dry_run {
                sha256_file(f)?
            } else {
                ingest_blob(f, &blobs_dir, &tmp_dir)?
            };
            Ok((f.clone(), pair))
        })
        .collect();
    let ext_results: Result<Vec<(PathBuf, (String, u64))>, String> = ext_vec
        .par_iter()
        .map(|f| Ok((f.clone(), sha256_file(f)?)))
        .collect();

    let mut file_hashes: HashMap<PathBuf, (String, u64)> = HashMap::new();
    for (p, hs) in local_results? {
        file_hashes.insert(p, hs);
    }
    for (p, hs) in ext_results? {
        file_hashes.insert(p, hs);
    }

    // 3. Build, sign, and atomically write manifests (all blobs are already safely on disk!)
    let mut updated_packs: Vec<IndexPackInfo> = Vec::new();
    let mut audit_packs = serde_json::Map::new();
    let key_ids: Vec<String> = opts.signers.iter().map(|s| s.key_id.clone()).collect();

    for plan in &plans {
        let name = &plan.pack.name;
        let pdir = packs_dir.join(name);
        let (generated, expires) = iso_now_plus_days(plan.pack.expires_days)?;
        let (deps_opt, deps_warn) = if opts.client_jar.is_some() {
            mrpack_dependencies(&plan.pack)
        } else {
            (None, None)
        };
        if let Some(w) = deps_warn {
            eprintln!("  WARNING: {w}");
        }

        // Snapshot pack-wide live freeze-defense pins across existing variants before writing or pruning
        let mut pack_live_pins: (Option<u64>, Option<u64>) = (None, None);
        if pdir.is_dir()
            && let Ok(rd) = fs::read_dir(&pdir)
        {
            for entry in rd.flatten() {
                if !entry.path().is_dir() {
                    continue;
                }
                let existing_vn = entry.file_name().to_string_lossy().into_owned();
                let mf_p = entry.path().join("manifest.json");
                if let Ok(Some(m)) = read_verified_existing_manifest(&mf_p, name, &existing_vn, &verify_keys) {
                    if let Some(rk) = m.min_keys_revision.filter(|&v| v >= 1) {
                        pack_live_pins.0 = Some(pack_live_pins.0.map_or(rk, |cur| cur.max(rk)));
                    }
                    if let Some(rc) = m.min_client_revision.filter(|&v| v >= 1) {
                        pack_live_pins.1 = Some(pack_live_pins.1.map_or(rc, |cur| cur.max(rc)));
                    }
                }
            }
        }

        let mut var_infos = BTreeMap::new();
        let mut audit_variants = serde_json::Map::new();

        for (vn, vf) in &plan.variant_files {
            let mut entries = Vec::with_capacity(vf.len());
            for bf in vf.values() {
                let (sha, size) = &file_hashes[&bf.disk_path];
                let url = plan
                    .external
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

            let mf_path = pdir.join(vn).join("manifest.json");
            let old = read_verified_existing_manifest(&mf_path, name, vn, &verify_keys)?;
            let next_rev = old.as_ref().map(|m| m.revision + 1).unwrap_or(1);
            let (added, updated, removed) = diff_files(old.as_ref(), &entries);
            let disabled_states =
                compute_preview_disabled_states(old.as_ref(), &entries, &added, &updated, &removed);
            let url_changes = compute_preview_url_changes(old.as_ref(), &entries, &updated);

            let payload = ManifestPayload {
                schema: 2,
                pack: name.clone(),
                variant: vn.clone(),
                revision: next_rev,
                generated: generated.clone(),
                expires: expires.clone(),
                files: entries,
                clean: plan.variants[vn].clean.clone(),
                min_keys_revision: plan.pack.min_keys_revision,
                min_client_revision: plan.pack.min_client_revision,
            };
            let variant_warnings = compute_variant_preview_warnings_with_pack_pins(old.as_ref(), pack_live_pins, &payload);
            for w in &variant_warnings {
                eprintln!("  WARNING: [{name}/{vn}] {w}");
            }
            let payload_bytes = serde_json::to_vec_pretty(&payload)
                .map_err(|e| format!("serialize manifest {name}/{vn}: {e}"))?;
            let envelope = sign_envelope(&payload_bytes, CTX_MANIFEST, &opts.signers)?;

            let total_bytes: u64 = payload.files.iter().map(|e| e.size).sum();
            println!(
                "  {name}/{vn} (rev {next_rev}): {} files ({:.1} MB), +{} ~{} -{}{}",
                payload.files.len(),
                (total_bytes as f64) / 1_000_000.0,
                added.len(),
                updated.len(),
                removed.len(),
                if opts.dry_run { " [DRY RUN]" } else { "" }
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

            let manifest_sha256 = {
                use sha2::{Digest, Sha256};
                hex::encode(Sha256::digest(&payload_bytes))
            };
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

            if !opts.dry_run {
                atomic_write_json(&mf_path, &envelope)?;
                if let (Some(jar), Some(deps)) = (&opts.client_jar, &deps_opt) {
                    let mr_path = pdir.join(vn).join("pack.mrpack");
                    write_mrpack(
                        &mr_path,
                        name,
                        vn,
                        deps,
                        jar,
                        &murl,
                        &format!("{vn}-r{next_rev}"),
                    )?;
                    let (mr_sha, _) = sha256_file(&mr_path)?;
                    vinfo.mrpack = Some(format!("{public_url}/packs/{name}/{vn}/pack.mrpack"));
                    vinfo.mrpack_sha256 = Some(mr_sha);

                    let pr_path = pdir.join(vn).join("prism.zip");
                    write_prism_zip(
                        &pr_path,
                        name,
                        vn,
                        deps,
                        jar,
                        &murl,
                    )?;
                    let (pr_sha, _) = sha256_file(&pr_path)?;
                    vinfo.prism = Some(format!("{public_url}/packs/{name}/{vn}/prism.zip"));
                    vinfo.prism_sha256 = Some(pr_sha);
                }
            }

            var_infos.insert(vn.clone(), vinfo);
            let mut audit_v = serde_json::Map::new();
            audit_v.insert("revision".into(), json!(next_rev));
            audit_v.insert("files".into(), json!(payload.files.len()));
            audit_v.insert("added".into(), json!(added));
            audit_v.insert("updated".into(), json!(updated));
            audit_v.insert("removed".into(), json!(removed));
            if !disabled_states.is_empty() {
                audit_v.insert("disabled_states".into(), json!(disabled_states));
            }
            if !url_changes.is_empty() {
                audit_v.insert("url_changes".into(), json!(url_changes));
            }
            if let Some(old_mk) = old.as_ref().and_then(|m| m.min_keys_revision) {
                audit_v.insert("old_min_keys_revision".into(), json!(old_mk));
            }
            if let Some(mk) = payload.min_keys_revision {
                audit_v.insert("min_keys_revision".into(), json!(mk));
            }
            if let Some(old_mc) = old.as_ref().and_then(|m| m.min_client_revision) {
                audit_v.insert("old_min_client_revision".into(), json!(old_mc));
            }
            if let Some(mc) = payload.min_client_revision {
                audit_v.insert("min_client_revision".into(), json!(mc));
            }
            if !variant_warnings.is_empty() {
                audit_v.insert("warnings".into(), json!(variant_warnings));
            }
            audit_variants.insert(vn.clone(), serde_json::Value::Object(audit_v));
        }

        // Delete removed variants so their URLs start returning 404
        let mut removed_variants = Vec::new();
        if pdir.is_dir() {
            for entry in fs::read_dir(&pdir).map_err(|e| format!("read {}: {e}", pdir.display()))? {
                let entry = entry.map_err(|e| format!("read dir entry: {e}"))?;
                let vpath = entry.path();
                if vpath.is_dir() {
                    let vn = entry.file_name().to_string_lossy().into_owned();
                    if !plan.variant_files.contains_key(&vn) {
                        println!(
                            "  {name}/{vn}: variant removed{}",
                            if opts.dry_run { " [DRY RUN]" } else { "" }
                        );
                        removed_variants.push(vn);
                        if !opts.dry_run {
                            fs::remove_dir_all(&vpath)
                                .map_err(|e| format!("remove variant {}: {e}", vpath.display()))?;
                        }
                    }
                }
            }
            if !opts.dry_run && !removed_variants.is_empty() {
                fsync_dir(&pdir)?;
            }
        }

        updated_packs.push(IndexPackInfo {
            name: name.clone(),
            minecraft: plan.pack.minecraft.clone(),
            loader: plan.pack.loader.clone(),
            description: plan.pack.description.clone(),
            variants: var_infos,
        });
        audit_packs.insert(
            name.clone(),
            json!({
                "variants": audit_variants,
                "removed_variants": removed_variants,
            }),
        );
    }

    if opts.dry_run {
        println!("Dry run complete; no files were written.");
        return Ok(());
    }

    // 4. Rebuild signed packs/index.json (preserving other already-published packs) + static index.html
    let index_path = packs_dir.join("index.json");
    let mut merged_packs = updated_packs;
    if let Some(ref old_idx) = old_index {
        for p in &old_idx.packs {
            if !seen_names.contains(&p.name) && packs_dir.join(&p.name).is_dir() {
                merged_packs.push(p.clone());
            }
        }
    }
    merged_packs.sort_by(|a, b| a.name.cmp(&b.name));

    let (installer_url, installer_sha256) = if let Some(ref jar) = opts.client_jar {
        let inst_dest = opts.data_dir.join("packsync-installer.jar");
        write_installer_jar(&inst_dest, jar, &public_url)?;
        let (inst_sha, _) = sha256_file(&inst_dest)?;
        (
            Some(format!("{public_url}/packsync-installer.jar")),
            Some(inst_sha),
        )
    } else {
        (
            old_index.as_ref().and_then(|i| i.installer.clone()),
            old_index.as_ref().and_then(|i| i.installer_sha256.clone()),
        )
    };

    let (idx_gen, idx_exp) = iso_now_plus_days(opts.index_expires_days)?;
    let idx_rev = old_index.as_ref().map(|i| i.revision + 1).unwrap_or(1);
    let index_payload = IndexPayload {
        schema: 2,
        revision: idx_rev,
        generated: idx_gen,
        expires: idx_exp,
        installer: installer_url,
        installer_sha256,
        packs: merged_packs,
    };
    let idx_bytes = serde_json::to_vec_pretty(&index_payload)
        .map_err(|e| format!("serialize index.json: {e}"))?;
    let idx_env = sign_envelope(&idx_bytes, CTX_INDEX, &opts.signers)?;
    atomic_write_json(&index_path, &idx_env)?;

    let idx_val = serde_json::to_value(&index_payload).unwrap();
    write_index_html(&opts.data_dir.join("index.html"), &idx_val, &key_ids)?;

    let mut pub_details = serde_json::Map::new();
    pub_details.insert("index_revision".into(), json!(idx_rev));
    pub_details.insert("packs".into(), json!(audit_packs));
    if opts.client_jar.is_some() {
        pub_details.insert("has_installer_jar".into(), json!(true));
        if let Some(ref isha) = index_payload.installer_sha256 {
            pub_details.insert("installer_sha256".into(), json!(isha));
        }
    }
    append_audit_log(
        &opts.data_dir,
        &AuditLogEntry {
            timestamp: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            user: current_user(),
            action: "publish".to_string(),
            key_ids: key_ids.clone(),
            details: serde_json::Value::Object(pub_details),
        },
    )?;

    println!("index (rev {idx_rev}): {public_url}/packs/index.json");
    Ok(())
}

/// Re-signs all existing manifests and index.json (bumps revision and refreshes expiry if requested).
/// Useful for key rotation (with --extra-key) or extending opt-in expiry timestamps.
pub fn run_resign(
    data_dir: &Path,
    signers: &[&HybridKeyPair],
    trusted_keys: Option<&[HybridPublicKey]>,
    expires_days: Option<u64>,
) -> Result<(), String> {
    if signers.is_empty() {
        return Err("at least one signing key is required".into());
    }
    let verify_keys: Vec<HybridPublicKey> = match trusted_keys {
        Some(k) if !k.is_empty() => k.to_vec(),
        _ => signers.iter().filter_map(|s| s.to_public().ok()).collect(),
    };
    let _lock = PublishLock::acquire(data_dir)?;
    let key_ids: Vec<String> = signers.iter().map(|s| s.key_id.clone()).collect();
    let (generated, new_expires) = iso_now_plus_days(expires_days)?;

    let manifests = list_manifests(data_dir)?;
    let mut resigned_meta: HashMap<(String, String), (u64, String)> = HashMap::new();
    for (pack, variant, mf_path) in &manifests {
        let (existing_env, _) = decode_envelope_payload(mf_path)?;
        let (verified_bytes, _) = verify_envelope(&existing_env, CTX_MANIFEST, &verify_keys)
            .map_err(|e| {
                format!(
                    "refusing to resign unverified manifest {pack}/{variant} ({e}); pass --root-keys packsync-root.json (with verified data/client/keys.json) if signed by another trusted key"
                )
            })?;
        let mut payload: ManifestPayload = serde_json::from_slice(&verified_bytes)
            .map_err(|e| format!("parse verified manifest {pack}/{variant}: {e}"))?;
        if payload.pack != *pack || payload.variant != *variant {
            return Err(format!(
                "refusing to resign manifest {pack}/{variant}: scope mismatch ({}/{})",
                payload.pack, payload.variant
            ));
        }
        payload.revision += 1;
        payload.generated = generated.clone();
        if expires_days.is_some() {
            payload.expires = new_expires.clone();
        }
        let bytes = serde_json::to_vec_pretty(&payload)
            .map_err(|e| format!("serialize {pack}/{variant}: {e}"))?;
        let mf_sha = {
            use sha2::{Digest, Sha256};
            hex::encode(Sha256::digest(&bytes))
        };
        let env = sign_envelope(&bytes, CTX_MANIFEST, signers)?;
        atomic_write_json(mf_path, &env)?;
        resigned_meta.insert((pack.clone(), variant.clone()), (payload.revision, mf_sha));
        println!("  re-signed {pack}/{variant} -> rev {}", payload.revision);
    }

    let index_path = data_dir.join("packs").join("index.json");
    if index_path.is_file() {
        let (existing_idx_env, _) = decode_envelope_payload(&index_path)?;
        let (verified_idx_bytes, _) = verify_envelope(&existing_idx_env, CTX_INDEX, &verify_keys)
            .map_err(|e| {
                format!(
                    "refusing to resign unverified packs/index.json ({e}); pass --root-keys packsync-root.json (with verified data/client/keys.json) if signed by another trusted key"
                )
            })?;
        let mut idx: IndexPayload = serde_json::from_slice(&verified_idx_bytes)
            .map_err(|e| format!("parse verified packs/index.json: {e}"))?;
        for p in &mut idx.packs {
            for (vn, vi) in &mut p.variants {
                if let Some((rev, sha)) = resigned_meta.get(&(p.name.clone(), vn.clone())) {
                    vi.revision = Some(*rev);
                    vi.manifest_sha256 = Some(sha.clone());
                }
            }
        }
        idx.revision += 1;
        idx.generated = generated;
        if expires_days.is_some() {
            idx.expires = new_expires;
        }
        let bytes = serde_json::to_vec_pretty(&idx).map_err(|e| format!("serialize index: {e}"))?;
        let env = sign_envelope(&bytes, CTX_INDEX, signers)?;
        atomic_write_json(&index_path, &env)?;
        let idx_val = serde_json::to_value(&idx).unwrap();
        write_index_html(&data_dir.join("index.html"), &idx_val, &key_ids)?;
        println!("  re-signed packs/index.json -> rev {}", idx.revision);
    }

    append_audit_log(
        data_dir,
        &AuditLogEntry {
            timestamp: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            user: current_user(),
            action: "resign".to_string(),
            key_ids,
            details: json!({
                "manifests": manifests.len(),
                "expires_days": expires_days,
            }),
        },
    )?;
    Ok(())
}

/// Removes an entire pack from `data/packs/<pack>` and re-signs `packs/index.json`.
pub fn run_unpublish(
    data_dir: &Path,
    pack_name: &str,
    signers: &[&HybridKeyPair],
    trusted_keys: Option<&[HybridPublicKey]>,
) -> Result<(), String> {
    if !is_valid_pack_name(pack_name) {
        return Err(format!("invalid pack name '{pack_name}'"));
    }
    let _lock = PublishLock::acquire(data_dir)?;
    let packs_dir = data_dir.join("packs");
    let target = packs_dir.join(pack_name);
    if !target.is_dir() {
        return Err(format!("pack '{pack_name}' is not published"));
    }
    let index_path = packs_dir.join("index.json");
    let verify_keys = build_verify_keys(signers, trusted_keys);
    let existing_idx = read_verified_existing_index(&index_path, &verify_keys)?;

    fs::remove_dir_all(&target)
        .map_err(|e| format!("remove {}: {e}", target.display()))?;
    fsync_dir(&packs_dir)?;

    let key_ids: Vec<String> = signers.iter().map(|s| s.key_id.clone()).collect();
    if let Some(mut idx) = existing_idx {
        idx.packs.retain(|p| p.name != pack_name);
        idx.revision += 1;
        idx.generated = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
        let bytes = serde_json::to_vec_pretty(&idx).map_err(|e| format!("serialize index: {e}"))?;
        let env = sign_envelope(&bytes, CTX_INDEX, signers)?;
        atomic_write_json(&index_path, &env)?;
        let idx_val = serde_json::to_value(&idx).unwrap();
        write_index_html(&data_dir.join("index.html"), &idx_val, &key_ids)?;
    }

    append_audit_log(
        data_dir,
        &AuditLogEntry {
            timestamp: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            user: current_user(),
            action: "unpublish".to_string(),
            key_ids,
            details: json!({ "pack": pack_name }),
        },
    )?;
    println!("Unpublished pack '{pack_name}'");
    Ok(())
}

/// Creates a sample pack source with fake Fabric jars for quick testing.
pub fn run_example(dest: &Path) -> Result<(), String> {
    let src = dest.join("survival-1.21.1");
    if src.exists() {
        return Err(format!("{} already exists", src.display()));
    }
    let mods = src.join("mods");
    fs::create_dir_all(&mods).map_err(|e| format!("create {}: {e}", mods.display()))?;

    let make_mod = |filename: &str, id: &str, env: &str, deps: &[&str]| -> Result<(), String> {
        let mut dep_map = serde_json::Map::new();
        dep_map.insert("fabricloader".into(), json!("*"));
        for d in deps {
            dep_map.insert((*d).into(), json!("*"));
        }
        let meta = json!({
            "schemaVersion": 1,
            "id": id,
            "version": "1.0.0",
            "environment": env,
            "depends": dep_map,
        });
        let f = fs::File::create(mods.join(filename))
            .map_err(|e| format!("create {filename}: {e}"))?;
        let mut zw = ZipWriter::new(f);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        zw.start_file("fabric.mod.json", opts).map_err(|e| format!("start fabric.mod.json: {e}"))?;
        zw.write_all(serde_json::to_string_pretty(&meta).unwrap().as_bytes())
            .map_err(|e| format!("write fabric.mod.json: {e}"))?;
        zw.start_file(format!("{id}.txt"), opts).map_err(|e| format!("start txt: {e}"))?;
        zw.write_all(format!("fake mod {id}\n").as_bytes())
            .map_err(|e| format!("write txt: {e}"))?;
        zw.finish().map_err(|e| format!("finish jar: {e}"))?;
        Ok(())
    };

    make_mod("fabric-api-0.110.0.jar", "fabric-api", "*", &[])?;
    make_mod("lithium-0.14.3.jar", "lithium", "*", &[])?;
    make_mod("sodium-0.6.5.jar", "sodium", "client", &[])?;
    make_mod("iris-1.8.1.jar", "iris", "client", &["sodium"])?;
    make_mod("distanthorizons-2.3.0.jar", "distanthorizons", "client", &[])?;
    make_mod("entity_model_features-2.4.jar", "entity_model_features", "client", &[])?;
    make_mod("farmersdelight-1.2.6.jar", "farmersdelight", "*", &["fabric-api"])?;

    fs::create_dir_all(src.join("config")).map_err(|e| e.to_string())?;
    fs::write(
        src.join("config/sodium-options.json"),
        "{\"quality\": \"fancy\"}\n",
    )
    .map_err(|e| e.to_string())?;
    fs::create_dir_all(src.join("variants/lite/config")).map_err(|e| e.to_string())?;
    fs::write(
        src.join("variants/lite/config/sodium-options.json"),
        "{\"quality\": \"fast\"}\n",
    )
    .map_err(|e| e.to_string())?;

    let pack_json = json!({
        "name": "survival-1.21.1",
        "minecraft": "1.21.1",
        "loader": "fabric 0.16.10",
        "include": ["mods", "config"],
        "clean": ["mods"],
        "variants": {
            "full": {},
            "lite": {
                "exclude": ["mods/iris-*.jar", "mods/distanthorizons-*.jar"],
                "overlay": "variants/lite"
            },
            "potato": {
                "extends": "lite",
                "exclude": ["mods/entity_model_features-*.jar"]
            }
        }
    });
    fs::write(
        src.join("pack.json"),
        serde_json::to_string_pretty(&pack_json).unwrap() + "\n",
    )
    .map_err(|e| e.to_string())?;
    println!("Created example pack in {}", src.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expires_days_bounds_checked() {
        assert!(iso_now_plus_days(None).unwrap().1.is_none());
        assert!(iso_now_plus_days(Some(1)).unwrap().1.is_some());
        assert!(iso_now_plus_days(Some(MAX_EXPIRES_DAYS)).unwrap().1.is_some());
        assert!(iso_now_plus_days(Some(0)).unwrap().1.is_some());
        assert!(iso_now_plus_days(Some(MAX_EXPIRES_DAYS + 1)).is_err());
        assert!(iso_now_plus_days(Some(u64::MAX)).is_err());
        assert!(iso_now_plus_days(Some(100_000_000_000)).is_err());
    }

    #[test]
    fn run_publish_rejects_zero_min_revisions_before_writing_blobs_or_manifests() {
        let dir = tempfile::tempdir().unwrap();
        let src_ok = dir.path().join("pack-ok");
        let src_bad = dir.path().join("pack-bad");
        let data_dir = dir.path().join("data");
        fs::create_dir_all(src_ok.join("mods")).unwrap();
        fs::create_dir_all(src_bad.join("mods")).unwrap();
        fs::write(src_ok.join("mods/a.jar"), b"ok-mod").unwrap();
        fs::write(src_bad.join("mods/b.jar"), b"bad-mod").unwrap();
        fs::write(
            src_ok.join("pack.json"),
            serde_json::to_string_pretty(&json!({
                "name": "ok-pack",
                "include": ["mods"],
                "clean": ["mods"]
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            src_bad.join("pack.json"),
            serde_json::to_string_pretty(&json!({
                "name": "bad-pack",
                "include": ["mods"],
                "clean": ["mods"],
                "min_client_revision": 0
            }))
            .unwrap(),
        )
        .unwrap();

        let kp = HybridKeyPair::generate(Some("test".into())).unwrap();
        let err = run_publish(PublishOptions {
            sources: vec![src_ok, src_bad],
            data_dir: data_dir.clone(),
            public_base_url: "https://packs.example.com".into(),
            signers: vec![&kp],
            trusted_keys: None,
            client_jar: None,
            dry_run: false,
            index_expires_days: None,
            insecure_dev: false,
        })
        .unwrap_err();
        assert!(err.contains("min_client_revision"), "got: {err}");
        assert!(
            !data_dir.join("blobs").exists(),
            "no blobs should be ingested before Phase 1 validation succeeds"
        );
        assert!(
            !data_dir.join("packs/ok-pack").exists(),
            "earlier pack manifests must not be written when a later pack fails Phase 1 validation"
        );
    }

    #[test]
    fn run_publish_records_pins_and_warnings_in_audit_log() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("pack");
        let data_dir = dir.path().join("data");
        fs::create_dir_all(src.join("mods")).unwrap();
        fs::write(src.join("mods/core.jar"), b"core").unwrap();
        fs::write(src.join("mods/opt.jar"), b"opt").unwrap();

        let write_pack = |min_keys: Option<u64>, min_client: Option<u64>| {
            let mut obj = serde_json::Map::new();
            obj.insert("name".into(), json!("demo"));
            obj.insert("include".into(), json!(["mods"]));
            obj.insert("clean".into(), json!(["mods"]));
            obj.insert(
                "variants".into(),
                json!({
                    "lite": {
                        "exclude": ["mods/opt.jar"],
                        "disable_excluded_mods": true
                    }
                }),
            );
            if let Some(v) = min_keys {
                obj.insert("min_keys_revision".into(), json!(v));
            }
            if let Some(v) = min_client {
                obj.insert("min_client_revision".into(), json!(v));
            }
            fs::write(
                src.join("pack.json"),
                serde_json::to_string_pretty(&serde_json::Value::Object(obj)).unwrap(),
            )
            .unwrap();
        };

        let kp = HybridKeyPair::generate(Some("test".into())).unwrap();
        let pub_keys = vec![kp.to_public().unwrap()];

        // Rev 1: pins set (min_keys=3, min_client=2)
        write_pack(Some(3), Some(2));
        run_publish(PublishOptions {
            sources: vec![src.clone()],
            data_dir: data_dir.clone(),
            public_base_url: "https://packs.example.com".into(),
            signers: vec![&kp],
            trusted_keys: Some(&pub_keys),
            client_jar: None,
            dry_run: false,
            index_expires_days: None,
            insecure_dev: false,
        })
        .unwrap();

        // Rev 2: lower min_keys_revision (3 -> 1) and remove min_client_revision (2 -> none) while disabled mod remains
        write_pack(Some(1), None);
        run_publish(PublishOptions {
            sources: vec![src.clone()],
            data_dir: data_dir.clone(),
            public_base_url: "https://packs.example.com".into(),
            signers: vec![&kp],
            trusted_keys: Some(&pub_keys),
            client_jar: None,
            dry_run: false,
            index_expires_days: None,
            insecure_dev: false,
        })
        .unwrap();

        let log_raw = fs::read_to_string(data_dir.join("publish.log")).unwrap();
        let last_line = log_raw.lines().last().unwrap();
        let entry: serde_json::Value = serde_json::from_str(last_line).unwrap();
        let lite = &entry["details"]["packs"]["demo"]["variants"]["lite"];
        assert_eq!(lite["old_min_keys_revision"].as_u64(), Some(3));
        assert_eq!(lite["min_keys_revision"].as_u64(), Some(1));
        assert_eq!(lite["old_min_client_revision"].as_u64(), Some(2));
        assert!(lite.get("min_client_revision").is_none());
        let warns = lite["warnings"].as_array().unwrap();
        assert!(
            warns.iter().any(|w| w.as_str().unwrap_or("").contains("min_keys_revision") && w.as_str().unwrap_or("").contains("3 -> 1")),
            "expected min_keys downgrade warning in audit log, got: {warns:?}"
        );
        assert!(
            warns.iter().any(|w| w.as_str().unwrap_or("").contains("min_client_revision") && w.as_str().unwrap_or("").contains("2 -> (none)")),
            "expected min_client removal warning in audit log, got: {warns:?}"
        );
        assert!(
            warns.iter().any(|w| w.as_str().unwrap_or("").contains("disabled-by-default mods")),
            "expected disabled-without-min_client warning in audit log, got: {warns:?}"
        );
    }

    #[test]
    fn run_publish_warns_when_renamed_variant_lowers_or_removes_pack_live_pins() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("pack");
        let data_dir = dir.path().join("data");
        fs::create_dir_all(src.join("mods")).unwrap();
        fs::write(src.join("mods/core.jar"), b"core").unwrap();

        let kp = HybridKeyPair::generate(Some("test".into())).unwrap();
        let pub_keys = vec![kp.to_public().unwrap()];

        // Rev 1: publish `full` + `lite` with freeze-defense pins
        fs::write(
            src.join("pack.json"),
            serde_json::to_string_pretty(&json!({
                "name": "demo",
                "include": ["mods"],
                "clean": ["mods"],
                "min_keys_revision": 4,
                "min_client_revision": 3,
                "variants": {
                    "full": {},
                    "lite": {}
                }
            }))
            .unwrap(),
        )
        .unwrap();
        run_publish(PublishOptions {
            sources: vec![src.clone()],
            data_dir: data_dir.clone(),
            public_base_url: "https://packs.example.com".into(),
            signers: vec![&kp],
            trusted_keys: Some(&pub_keys),
            client_jar: None,
            dry_run: false,
            index_expires_days: None,
            insecure_dev: false,
        })
        .unwrap();

        // Rev 2: rename `lite` -> `lite2` and drop both pins
        fs::write(
            src.join("pack.json"),
            serde_json::to_string_pretty(&json!({
                "name": "demo",
                "include": ["mods"],
                "clean": ["mods"],
                "variants": {
                    "full": {},
                    "lite2": {}
                }
            }))
            .unwrap(),
        )
        .unwrap();
        run_publish(PublishOptions {
            sources: vec![src.clone()],
            data_dir: data_dir.clone(),
            public_base_url: "https://packs.example.com".into(),
            signers: vec![&kp],
            trusted_keys: Some(&pub_keys),
            client_jar: None,
            dry_run: false,
            index_expires_days: None,
            insecure_dev: false,
        })
        .unwrap();

        let log_raw = fs::read_to_string(data_dir.join("publish.log")).unwrap();
        let last_line = log_raw.lines().last().unwrap();
        let entry: serde_json::Value = serde_json::from_str(last_line).unwrap();
        let lite2 = &entry["details"]["packs"]["demo"]["variants"]["lite2"];
        let warns = lite2["warnings"].as_array().unwrap();
        assert!(
            warns.iter().any(|w| w.as_str().unwrap_or("").contains("min_keys_revision") && w.as_str().unwrap_or("").contains("4 -> (none)")),
            "expected renamed variant to warn on pack-wide min_keys_revision removal, got: {warns:?}"
        );
        assert!(
            warns.iter().any(|w| w.as_str().unwrap_or("").contains("min_client_revision") && w.as_str().unwrap_or("").contains("3 -> (none)")),
            "expected renamed variant to warn on pack-wide min_client_revision removal, got: {warns:?}"
        );
    }

    #[test]
    fn preview_url_changes_surfaces_case_only_rename_url_changes() {
        let sha = "a".repeat(64);
        let old_url = format!("https://packs.example.com/files/{sha}");
        let new_url = "https://cdn.modrinth.com/data/abc/versions/1/iris.jar".to_string();
        let old = ManifestPayload {
            schema: 2,
            pack: "demo".into(),
            variant: "lite".into(),
            revision: 1,
            generated: "2026-01-01T00:00:00Z".into(),
            expires: None,
            files: vec![
                ManifestFileEntry {
                    path: "mods/Iris.jar".into(),
                    sha256: sha.clone(),
                    size: 10,
                    url: old_url.clone(),
                    disabled: true,
                },
                ManifestFileEntry {
                    path: "mods/Same.jar".into(),
                    sha256: sha.clone(),
                    size: 10,
                    url: old_url.clone(),
                    disabled: false,
                },
            ],
            clean: vec!["mods".into()],
            min_keys_revision: None,
            min_client_revision: None,
        };
        let new_files = vec![
            ManifestFileEntry {
                path: "mods/iris.jar".into(),
                sha256: sha.clone(),
                size: 10,
                url: new_url.clone(),
                disabled: true,
            },
            ManifestFileEntry {
                path: "mods/same.jar".into(),
                sha256: sha,
                size: 10,
                url: old_url.clone(),
                disabled: false,
            },
        ];
        let (_added, updated, _removed) = diff_files(Some(&old), &new_files);
        let urls = compute_preview_url_changes(Some(&old), &new_files, &updated);
        assert_eq!(urls.get("mods/iris.jar"), Some(&[old_url, new_url]));
        assert!(!urls.contains_key("mods/same.jar"));
    }

    #[test]
    fn preview_url_changes_ignores_same_origin_content_updates_and_surfaces_cross_origin_and_same_sha() {
        let sha_old = "a".repeat(64);
        let sha_new = "b".repeat(64);
        let old_local = format!("https://packs.example.com/files/{sha_old}");
        let new_local = format!("https://packs.example.com/files/{sha_new}");
        let old_cdn = "https://cdn.modrinth.com/data/abc/versions/1/mod.jar".to_string();
        let new_cdn = "https://cdn.modrinth.com/data/abc/versions/2/mod.jar".to_string();
        let mirror_same_sha = format!("https://mirror.example.com/files/{sha_old}");

        let mk = |path: &str, sha: &str, url: &str| ManifestFileEntry {
            path: path.into(),
            sha256: sha.into(),
            size: 10,
            url: url.into(),
            disabled: false,
        };
        let old = ManifestPayload {
            schema: 2,
            pack: "demo".into(),
            variant: "lite".into(),
            revision: 1,
            generated: "2026-01-01T00:00:00Z".into(),
            expires: None,
            files: vec![
                mk("config/local.json", &sha_old, &old_local),
                mk("mods/cdn-update.jar", &sha_old, &old_cdn),
                mk("mods/origin-switch.jar", &sha_old, &old_local),
                mk("mods/same-sha-swap.jar", &sha_old, &old_local),
                mk("mods/CaseLocal.jar", &sha_old, &old_local),
                mk("mods/CaseSwitch.jar", &sha_old, &old_local),
            ],
            clean: vec!["mods".into()],
            min_keys_revision: None,
            min_client_revision: None,
        };
        let new_files = vec![
            mk("config/local.json", &sha_new, &new_local),
            mk("mods/cdn-update.jar", &sha_new, &new_cdn),
            mk("mods/origin-switch.jar", &sha_new, &new_cdn),
            mk("mods/same-sha-swap.jar", &sha_old, &mirror_same_sha),
            mk("mods/caselocal.jar", &sha_new, &new_local),
            mk("mods/caseswitch.jar", &sha_new, &new_cdn),
        ];
        let (_added, updated, _removed) = diff_files(Some(&old), &new_files);
        let urls = compute_preview_url_changes(Some(&old), &new_files, &updated);

        assert!(
            !urls.contains_key("config/local.json"),
            "routine local blob content update must not be flagged as URL change: {urls:?}"
        );
        assert!(
            !urls.contains_key("mods/cdn-update.jar"),
            "same-origin CDN version update must not be flagged as URL change: {urls:?}"
        );
        assert!(
            !urls.contains_key("mods/caselocal.jar"),
            "same-origin case-only rename content update must not be flagged as URL change: {urls:?}"
        );
        assert_eq!(urls.get("mods/origin-switch.jar"), Some(&[old_local.clone(), new_cdn.clone()]));
        assert_eq!(urls.get("mods/same-sha-swap.jar"), Some(&[old_local.clone(), mirror_same_sha]));
        assert_eq!(urls.get("mods/caseswitch.jar"), Some(&[old_local, new_cdn]));
    }

    #[test]
    fn is_local_blob_url_normalizes_host_case_and_default_port() {
        let sha = "c".repeat(64);
        assert!(is_local_blob_url(
            &format!("https://PACKS.EXAMPLE.COM:443/files/{sha}"),
            &sha,
            Some("https://packs.example.com/")
        ));
        assert!(is_local_blob_url(
            &format!("https://packs.example.com/packsync/files/{sha}"),
            &sha,
            Some("https://PACKS.EXAMPLE.COM:443/packsync")
        ));
        assert!(!is_local_blob_url(
            &format!("https://mirror.example.com/files/{sha}"),
            &sha,
            Some("https://packs.example.com")
        ));
    }

    #[test]
    fn extract_local_blob_url_sha_handles_subpath_origin_and_mismatched_sha() {
        let sha_a = "a".repeat(64);
        let sha_b = "b".repeat(64);
        assert_eq!(
            extract_local_blob_url_sha(
                &format!("https://PACKS.EXAMPLE.COM:443/files/{sha_b}"),
                Some("https://packs.example.com/"),
                None,
            ),
            Some(sha_b.clone())
        );
        assert_eq!(
            extract_local_blob_url_sha(
                &format!("https://packs.example.com/packsync/files/{sha_b}"),
                Some("https://PACKS.EXAMPLE.COM:443/packsync"),
                None,
            ),
            Some(sha_b.clone())
        );
        assert_eq!(
            extract_local_blob_url_sha(
                &format!("https://packs.example.com/files/{sha_a}"),
                Some("https://packs.example.com/packsync"),
                None,
            ),
            None,
            "different subpath must not match local base_url"
        );
        assert_eq!(
            extract_local_blob_url_sha(
                &format!("https://mirror.example.com/files/{sha_a}"),
                Some("https://packs.example.com"),
                None,
            ),
            None
        );
        assert_eq!(
            extract_local_blob_url_sha(
                &format!("https://PACKS.EXAMPLE.COM:443/files/{sha_b}"),
                None,
                Some("https://packs.example.com"),
            ),
            Some(sha_b.clone())
        );
        assert_eq!(
            extract_local_blob_url_sha(
                &format!("https://packs.example.com:8443/files/{sha_a}"),
                None,
                Some("https://packs.example.com"),
            ),
            None
        );
        // Query parameters and fragments on local /files/<sha> URLs must still be detected
        assert_eq!(
            extract_local_blob_url_sha(
                &format!("https://packs.example.com/files/{sha_a}?v=1"),
                Some("https://packs.example.com"),
                None,
            ),
            Some(sha_a.clone())
        );
        assert_eq!(
            extract_local_blob_url_sha(
                &format!("https://packs.example.com/files/{sha_a}#frag"),
                None,
                Some("https://packs.example.com"),
            ),
            Some(sha_a.clone())
        );

        // check_local_blob_url rejects query/fragment and mismatched SHA, allows canonical local & external URLs
        assert_eq!(
            check_local_blob_url(
                &format!("https://PACKS.EXAMPLE.COM:443/files/{sha_a}"),
                &sha_a,
                Some("https://packs.example.com"),
                None,
            ),
            Ok(true)
        );
        assert_eq!(
            check_local_blob_url(
                &format!("https://mirror.example.com/files/{sha_a}?v=1"),
                &sha_a,
                Some("https://packs.example.com"),
                None,
            ),
            Ok(false)
        );
        let q_err = check_local_blob_url(
            &format!("https://packs.example.com/files/{sha_a}?v=1"),
            &sha_a,
            Some("https://packs.example.com"),
            None,
        )
        .unwrap_err();
        assert!(q_err.contains("query parameters or fragments"), "got: {q_err}");
        let f_err = check_local_blob_url(
            &format!("https://packs.example.com/files/{sha_a}#frag"),
            &sha_a,
            None,
            Some("https://packs.example.com"),
        )
        .unwrap_err();
        assert!(f_err.contains("query parameters or fragments"), "got: {f_err}");
        let m_err = check_local_blob_url(
            &format!("https://packs.example.com/files/{sha_b}?v=1"),
            &sha_a,
            Some("https://packs.example.com"),
            None,
        )
        .unwrap_err();
        assert!(m_err.contains("references sha256") && m_err.contains(&sha_b), "got: {m_err}");

        // Non-canonical same-origin /files/ variants must be rejected rather than treated as external
        for bad_url in [
            format!("https://packs.example.com//files/{sha_a}"),
            format!("https://packs.example.com/%66iles/{sha_a}"),
            format!("https://packs.example.com/files%2F{sha_a}"),
            format!("https://packs.example.com/files/{sha_a}/"),
            format!("https://packs.example.com/files/{sha_a}/extra"),
            "https://packs.example.com/files/".to_string(),
            "https://packs.example.com/files".to_string(),
            format!("https://user@packs.example.com/files/{sha_a}"),
        ] {
            let err_base = check_local_blob_url(
                &bad_url,
                &sha_a,
                Some("https://packs.example.com"),
                None,
            )
            .expect_err(&format!("expected base_url rejection for {bad_url}"));
            assert!(
                err_base.contains("non-canonical") || err_base.contains("userinfo"),
                "unexpected err for {bad_url}: {err_base}"
            );
            let err_orig = check_local_blob_url(
                &bad_url,
                &sha_a,
                None,
                Some("https://packs.example.com"),
            )
            .expect_err(&format!("expected expected_origin rejection for {bad_url}"));
            assert!(
                err_orig.contains("non-canonical") || err_orig.contains("userinfo"),
                "unexpected origin err for {bad_url}: {err_orig}"
            );
        }
        // Same-origin URLs whose path merely starts with /files-mirror must remain external Ok(false)
        assert_eq!(
            check_local_blob_url(
                &format!("https://packs.example.com/files-mirror/{sha_a}"),
                &sha_a,
                Some("https://packs.example.com"),
                None,
            ),
            Ok(false)
        );
    }

    #[test]
    fn preview_url_changes_surfaces_versioned_and_1for1_replacement_url_changes() {
        let sha_old = "a".repeat(64);
        let sha_new = "b".repeat(64);
        let old_cdn = "https://cdn.modrinth.com/data/iris/versions/1/iris-1.8.0.jar".to_string();
        let new_cdn = "https://cdn.modrinth.com/data/iris/versions/2/iris-1.8.1.jar".to_string();
        let evil_url = "https://evil.example.com/iris-1.8.1.jar".to_string();
        let old_local = format!("https://packs.example.com/files/{sha_old}");
        let new_local = format!("https://packs.example.com/files/{sha_new}");

        let mk = |path: &str, sha: &str, url: &str, disabled: bool| ManifestFileEntry {
            path: path.into(),
            sha256: sha.into(),
            size: 10,
            url: url.into(),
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
                // Same-origin versioned bump -> must NOT flag
                mk("mods/sodium-0.6.0.jar", &sha_old, &old_cdn, false),
                // Cross-origin versioned bump -> MUST flag
                mk("mods/iris-1.8.0.jar", &sha_old, &old_cdn, true),
                // Case-only rename in config/ alongside an unrelated 1-for-1 swap in config/
                mk("config/Main.json", &sha_old, &old_local, false),
                mk("config/old-theme.json", &sha_old, &old_local, false),
            ],
            clean: vec!["mods".into()],
            min_keys_revision: None,
            min_client_revision: None,
        };
        let new_files = vec![
            mk("mods/sodium-0.6.1.jar", &sha_new, &new_cdn, false),
            mk("mods/iris-1.8.1.jar", &sha_new, &evil_url, true),
            mk("config/main.json", &sha_new, &new_local, false),
            mk("config/new-palette.json", &sha_new, &evil_url, false),
        ];
        let (_added, updated, _removed) = diff_files(Some(&old), &new_files);
        let urls = compute_preview_url_changes(Some(&old), &new_files, &updated);

        assert!(
            !urls.contains_key("mods/sodium-0.6.1.jar"),
            "same-origin versioned bump must not flag URL change: {urls:?}"
        );
        assert_eq!(
            urls.get("mods/iris-1.8.1.jar"),
            Some(&[old_cdn, evil_url.clone()]),
            "cross-origin versioned replacement must surface URL change: {urls:?}"
        );
        assert!(
            !urls.contains_key("config/main.json"),
            "same-origin case-only rename must not flag URL change: {urls:?}"
        );
        assert_eq!(
            urls.get("config/new-palette.json"),
            Some(&[old_local, evil_url]),
            "Pass 2 1-for-1 swap must still pair alongside a case-only rename in the same dir: {urls:?}"
        );
    }
}
