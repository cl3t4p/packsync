use crate::crypto::{CTX_INDEX, CTX_MANIFEST, HybridKeyPair, HybridPublicKey, sign_envelope, verify_envelope};
use crate::publish::{
    IndexPackInfo, IndexPayload, IndexVariantInfo, ManifestFileEntry, ManifestPayload, diff_files,
    iso_now_plus_days, read_existing_index, read_existing_manifest,
};
use crate::remote::{
    BUNDLE_FORMAT, BundleMeta, PublishCommitRequest, SignedManifestCommit,
};
use crate::storage::{
    DRAFT_BLOBS_DIR, check_known_index_revision, check_known_manifest_revision, ensure_private_dir,
    fsync_dir, known_index_revision, known_manifest_revision, record_known_index_state,
    record_known_manifest_revision,
};
use crate::validate::{
    SHA256_RE, check_path, glob_to_regex, is_modrinth_cdn_url, is_valid_pack_name,
    is_valid_variant_name, validate_https_only_url, validate_public_base_url,
};
use chrono::{SecondsFormat, Utc};
use rayon::prelude::*;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256, Sha512};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;
use std::time::Duration;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

pub const UNSIGNED_FORMAT: &str = "packsync-unsigned-v1";
const MAX_SAVED_DRAFTS: i64 = 100;
const MODRINTH_API: &str = "https://api.modrinth.com/v2";
const USER_AGENT: &str = "packsync-srv/2.0.0 (pack-builder)";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DraftFile {
    pub path: String,
    pub sha256: String,
    pub size: u64,
    /// Explicit HTTPS URL (e.g. Modrinth CDN) or None for local server `/files/<sha256>`
    #[serde(default)]
    pub url: Option<String>,
    /// "modrinth" | "blob" | "external"
    #[serde(default = "default_source")]
    pub source: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub modrinth_project_id: Option<String>,
    #[serde(default)]
    pub modrinth_version_id: Option<String>,
    /// "client", "server", "*", or None
    #[serde(default)]
    pub environment: Option<String>,
    /// When true on a variant overlay, emits the entry with `"disabled": true` in that variant's manifest.
    #[serde(default, skip_serializing_if = "crate::validate::is_false")]
    pub disabled: bool,
}

fn default_source() -> String {
    "blob".to_string()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DraftVariant {
    #[serde(default)]
    pub extends: Option<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub overlays: Vec<DraftFile>,
    #[serde(default)]
    pub clean: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "crate::validate::is_false")]
    pub disable_excluded_mods: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DraftPack {
    pub name: String,
    #[serde(default)]
    pub minecraft: Option<String>,
    #[serde(default)]
    pub loader: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default = "default_clean")]
    pub clean: Vec<String>,
    #[serde(default)]
    pub expires_days: Option<u64>,
    /// Optional freeze-defense pin: minimum verified client core release revision required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_client_revision: Option<u64>,
    #[serde(default)]
    pub files: Vec<DraftFile>,
    #[serde(default)]
    pub variants: BTreeMap<String, DraftVariant>,
}

fn default_clean() -> Vec<String> {
    vec!["mods".to_string()]
}

#[derive(Debug, Serialize)]
pub struct DraftSummary {
    pub name: String,
    pub minecraft: Option<String>,
    pub loader: Option<String>,
    pub files: usize,
    pub variants: usize,
    pub updated_at: i64,
    pub updated_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnsignedManifestProposal {
    pub pack: String,
    pub variant: String,
    pub payload: ManifestPayload,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnsignedReleaseProposal {
    pub format: String,
    pub action: String, // "publish"
    pub base_url: String,
    pub created_by: String,
    pub created_at: String,
    pub index_payload: IndexPayload,
    pub manifests: Vec<UnsignedManifestProposal>,
    #[serde(default)]
    pub removed_variants: Vec<(String, String)>,
    #[serde(default)]
    pub removed_packs: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct ExportUnsignedResponse {
    pub filename: String,
    pub warnings: Vec<String>,
    pub proposal: UnsignedReleaseProposal,
}

// =============================================================================
// SQLite Draft Persistence (shares data/.packsync.db)
// =============================================================================

pub fn init_drafts_table(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS pack_drafts (
             name        TEXT PRIMARY KEY,
             config_json TEXT NOT NULL,
             updated_at  INTEGER NOT NULL,
             updated_by  TEXT NOT NULL
         );",
    )
    .map_err(|e| format!("init pack_drafts table: {e}"))
}

pub fn list_drafts(conn: &Connection) -> Result<Vec<DraftSummary>, String> {
    let mut stmt = conn
        .prepare("SELECT name, config_json, updated_at, updated_by FROM pack_drafts ORDER BY updated_at DESC")
        .map_err(|e| format!("prepare list_drafts: {e}"))?;
    let rows = stmt
        .query_map([], |r| {
            let name: String = r.get(0)?;
            let raw: String = r.get(1)?;
            let updated_at: i64 = r.get(2)?;
            let updated_by: String = r.get(3)?;
            Ok((name, raw, updated_at, updated_by))
        })
        .map_err(|e| format!("query list_drafts: {e}"))?;

    let mut out = Vec::new();
    for row in rows {
        let (name, raw, updated_at, updated_by) = row.map_err(|e| e.to_string())?;
        if let Ok(d) = serde_json::from_str::<DraftPack>(&raw) {
            out.push(DraftSummary {
                name,
                minecraft: d.minecraft,
                loader: d.loader,
                files: d.files.len(),
                variants: d.variants.len().max(1),
                updated_at,
                updated_by,
            });
        }
    }
    Ok(out)
}

pub fn get_draft(conn: &Connection, name: &str) -> Result<Option<DraftPack>, String> {
    let raw: Option<String> = conn
        .query_row(
            "SELECT config_json FROM pack_drafts WHERE name = ?1",
            params![name],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| format!("query draft '{name}': {e}"))?;
    match raw {
        Some(s) => serde_json::from_str(&s)
            .map(Some)
            .map_err(|e| format!("parse draft '{name}': {e}")),
        None => Ok(None),
    }
}

pub fn save_draft(conn: &Connection, draft: &DraftPack, user: &str) -> Result<(), String> {
    save_draft_with_mode(conn, draft, user, false)
}

pub fn save_draft_with_mode(
    conn: &Connection,
    draft: &DraftPack,
    user: &str,
    insecure_dev: bool,
) -> Result<(), String> {
    validate_draft_basic(draft, insecure_dev)?;
    let exists: bool = conn
        .query_row(
            "SELECT 1 FROM pack_drafts WHERE name = ?1",
            params![draft.name],
            |_| Ok(()),
        )
        .optional()
        .map_err(|e| format!("check draft '{}': {e}", draft.name))?
        .is_some();
    if !exists {
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM pack_drafts", [], |r| r.get(0))
            .unwrap_or(0);
        if count >= MAX_SAVED_DRAFTS {
            return Err(format!(
                "Draft limit reached ({MAX_SAVED_DRAFTS}); delete an unused draft first"
            ));
        }
    }
    let raw = serde_json::to_string(draft).map_err(|e| format!("serialize draft: {e}"))?;
    let now = Utc::now().timestamp();
    conn.execute(
        "INSERT INTO pack_drafts (name, config_json, updated_at, updated_by)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(name) DO UPDATE SET
           config_json = excluded.config_json,
           updated_at  = excluded.updated_at,
           updated_by  = excluded.updated_by",
        params![draft.name, raw, now, user],
    )
    .map_err(|e| format!("save draft '{}': {e}", draft.name))?;
    crate::search::sync_draft_files_fts(conn, &draft.name, &draft.files)?;
    Ok(())
}

pub fn delete_draft(conn: &Connection, name: &str) -> Result<bool, String> {
    let n = conn
        .execute("DELETE FROM pack_drafts WHERE name = ?1", params![name])
        .map_err(|e| format!("delete draft '{name}': {e}"))?;
    let _ = crate::search::delete_draft_files_fts(conn, name);
    Ok(n > 0)
}

#[derive(Clone)]
struct ResolvedDraftVariant {
    exclude: Vec<String>,
    overlays: Vec<DraftFile>,
    clean: Vec<String>,
    disable_excluded_mods: bool,
}

fn resolve_draft_variants(
    draft: &DraftPack,
) -> Result<BTreeMap<String, ResolvedDraftVariant>, String> {
    let mut raw_variants = draft.variants.clone();
    if raw_variants.is_empty() {
        raw_variants.insert("full".to_string(), DraftVariant::default());
    }

    let mut resolved: HashMap<String, ResolvedDraftVariant> = HashMap::new();
    fn resolve_one(
        vn: &str,
        stack: &mut Vec<String>,
        raw: &BTreeMap<String, DraftVariant>,
        draft: &DraftPack,
        out: &mut HashMap<String, ResolvedDraftVariant>,
    ) -> Result<ResolvedDraftVariant, String> {
        if let Some(r) = out.get(vn) {
            return Ok(r.clone());
        }
        if stack.iter().any(|s| s == vn) {
            stack.push(vn.to_string());
            return Err(format!("extends cycle: {}", stack.join(" -> ")));
        }
        let v = raw
            .get(vn)
            .ok_or_else(|| format!("variant extends unknown variant '{vn}'"))?;
        stack.push(vn.to_string());
        let parent = if let Some(ref p) = v.extends {
            resolve_one(p, stack, raw, draft, out)?
        } else {
            ResolvedDraftVariant {
                exclude: Vec::new(),
                overlays: Vec::new(),
                clean: draft.clean.clone(),
                disable_excluded_mods: false,
            }
        };
        stack.pop();

        let mut exclude = parent.exclude;
        exclude.extend(v.exclude.iter().cloned());
        let mut overlays = parent.overlays;
        overlays.extend(v.overlays.iter().cloned());
        let clean = v.clean.clone().unwrap_or(parent.clean);

        let r = ResolvedDraftVariant {
            exclude,
            overlays,
            clean,
            disable_excluded_mods: v.disable_excluded_mods,
        };
        out.insert(vn.to_string(), r.clone());
        Ok(r)
    }

    let mut resolved_variants = BTreeMap::new();
    for vn in raw_variants.keys() {
        let mut stack = Vec::new();
        let r = resolve_one(vn, &mut stack, &raw_variants, draft, &mut resolved)?;
        resolved_variants.insert(vn.clone(), r);
    }
    Ok(resolved_variants)
}

fn build_draft_variant_files(
    draft: &DraftPack,
    vn: &str,
    rv: &ResolvedDraftVariant,
    warnings: &mut Vec<String>,
) -> Result<BTreeMap<String, (DraftFile, bool)>, String> {
    let mut files_map: BTreeMap<String, (DraftFile, bool)> = draft
        .files
        .iter()
        .map(|f| (f.path.to_lowercase(), (f.clone(), false)))
        .collect();

    for g in &rv.exclude {
        let rx = glob_to_regex(g)?;
        let hits: Vec<String> = files_map
            .iter()
            .filter(|(_, (f, dis))| !*dis && rx.is_match(&f.path))
            .map(|(k, _)| k.clone())
            .collect();
        if hits.is_empty() {
            let matched_disabled = files_map
                .values()
                .any(|(f, dis)| *dis && rx.is_match(&f.path));
            if !matched_disabled {
                warnings.push(format!("[{vn}] exclude '{g}' matches nothing"));
            }
        }
        for k in hits {
            if rv.disable_excluded_mods
                && let Some((f, dis)) = files_map.get_mut(&k)
                && crate::validate::is_mod_jar(&f.path)
            {
                *dis = true;
            } else {
                files_map.remove(&k);
            }
        }
    }

    for ov in &rv.overlays {
        files_map.insert(ov.path.to_lowercase(), (ov.clone(), ov.disabled));
    }

    Ok(files_map)
}

fn validate_draft_basic(draft: &DraftPack, insecure_dev: bool) -> Result<(), String> {
    if !is_valid_pack_name(&draft.name) {
        return Err(format!("Invalid pack name '{}'", draft.name));
    }
    crate::publish::validate_expires_days(draft.expires_days)?;
    crate::publish::validate_min_revisions(None, draft.min_client_revision)?;
    if let Some(ref ld) = draft.loader
        && !ld.trim().is_empty()
    {
        let kind = ld.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
        if !matches!(kind.as_str(), "fabric" | "forge" | "neoforge" | "quilt" | "vanilla") {
            return Err(format!(
                "Unsupported mod loader '{kind}': must be one of fabric, forge, neoforge, quilt, vanilla"
            ));
        }
    }
    for c in &draft.clean {
        check_path(c).map_err(|e| format!("Invalid clean folder '{c}': {e}"))?;
    }
    let mut seen = HashSet::new();
    for f in &draft.files {
        check_path(&f.path).map_err(|e| format!("Invalid file path '{}': {e}", f.path))?;
        if f.disabled {
            return Err(format!(
                "Base file '{}' cannot be marked disabled; use variant excludes or overlays instead",
                f.path
            ));
        }
        if !SHA256_RE.is_match(&f.sha256) {
            return Err(format!("Invalid sha256 for '{}'", f.path));
        }
        if let Some(ref u) = f.url
            && !u.is_empty()
        {
            validate_https_only_url(u, insecure_dev)
                .map_err(|e| format!("Invalid url for '{}': {e}", f.path))?;
        }
        if !seen.insert(f.path.to_lowercase()) {
            return Err(format!("Duplicate file path '{}'", f.path));
        }
    }
    crate::validate::check_path_prefix_collisions(draft.files.iter().map(|f| f.path.as_str()))?;
    for (vn, v) in &draft.variants {
        if !is_valid_variant_name(vn) {
            return Err(format!("Invalid variant name '{vn}'"));
        }
        for ov in &v.overlays {
            check_path(&ov.path).map_err(|e| format!("[{vn}] invalid overlay path '{}': {e}", ov.path))?;
            if !SHA256_RE.is_match(&ov.sha256) {
                return Err(format!("[{vn}] invalid overlay sha256 for '{}'", ov.path));
            }
            if let Some(ref u) = ov.url
                && !u.is_empty()
            {
                validate_https_only_url(u, insecure_dev)
                    .map_err(|e| format!("[{vn}] invalid overlay url for '{}': {e}", ov.path))?;
            }
        }
        crate::validate::check_manifest_entry_paths(
            v.overlays.iter().map(|o| (o.path.as_str(), o.disabled)),
        )
        .map_err(|e| format!("[{vn}] invalid overlay: {e}"))?;
        if let Some(ref vc) = v.clean {
            for c in vc {
                check_path(c).map_err(|e| format!("[{vn}] invalid clean folder '{c}': {e}"))?;
            }
        }
    }
    let resolved_variants = resolve_draft_variants(draft)?;
    let mut dummy_warnings = Vec::new();
    for (vn, rv) in &resolved_variants {
        let files_map = build_draft_variant_files(draft, vn, rv, &mut dummy_warnings)?;
        crate::validate::check_manifest_entry_paths(
            files_map.values().map(|(f, dis)| (f.path.as_str(), *dis)),
        )
        .map_err(|e| format!("[{vn}] {e}"))?;
    }
    Ok(())
}

/// Imports an already-published pack from `data/packs/<pack>/` into a DraftPack for UI editing.
pub fn import_live_pack_to_draft(data_dir: &Path, pack_name: &str) -> Result<DraftPack, String> {
    import_live_pack_to_draft_with_base_url(data_dir, pack_name, None)
}

/// Imports an already-published pack into a `DraftPack`, using `public_base_url` (or the base URL
/// inferred from `packs/index.json`) to distinguish this server's local `/files/<sha256>` blobs
/// from external URLs that happen to end with `/files/<sha256>`.
pub fn import_live_pack_to_draft_with_base_url(
    data_dir: &Path,
    pack_name: &str,
    public_base_url: Option<&str>,
) -> Result<DraftPack, String> {
    if !is_valid_pack_name(pack_name) {
        return Err(format!("Invalid pack name '{pack_name}'"));
    }
    let idx = read_existing_index(&data_dir.join("packs/index.json"))
        .ok_or_else(|| "No published packs/index.json found".to_string())?;
    let pinfo = idx
        .packs
        .iter()
        .find(|p| p.name == pack_name)
        .ok_or_else(|| format!("Pack '{pack_name}' is not published"))?;

    let mut manifests: BTreeMap<String, ManifestPayload> = BTreeMap::new();
    for vn in pinfo.variants.keys() {
        let mf_path = data_dir.join("packs").join(pack_name).join(vn).join("manifest.json");
        let mf = read_existing_manifest(&mf_path)
            .ok_or_else(|| format!("Cannot read manifest for {pack_name}/{vn}"))?;
        manifests.insert(vn.clone(), mf);
    }

    // Use `full` (or the variant with the most enabled files, then total files, then
    // alphabetically earliest name) as the base file list so variants with disabled-by-default
    // mods do not tie with and displace an all-enabled primary variant.
    let base_vn = if manifests.contains_key("full") {
        "full".to_string()
    } else {
        manifests
            .iter()
            .max_by(|(a_name, a_mf), (b_name, b_mf)| {
                let a_en = a_mf.files.iter().filter(|f| !f.disabled).count();
                let b_en = b_mf.files.iter().filter(|f| !f.disabled).count();
                a_en.cmp(&b_en)
                    .then_with(|| a_mf.files.len().cmp(&b_mf.files.len()))
                    .then_with(|| b_name.cmp(a_name))
            })
            .map(|(k, _)| k.clone())
            .ok_or_else(|| "Pack has no variants".to_string())?
    };

    let blobs_dir = data_dir.join("blobs");
    let norm_base: Option<String> = public_base_url
        .map(|u| u.trim().trim_end_matches('/').to_string())
        .filter(|u| !u.is_empty())
        .or_else(|| crate::publish::infer_base_url_from_index(&idx, pack_name, &base_vn));
    let is_local_entry = |e: &ManifestFileEntry| -> bool {
        if norm_base.is_some() {
            crate::publish::is_local_blob_url(&e.url, &e.sha256, norm_base.as_deref())
        } else {
            e.url.ends_with(&format!("/files/{}", e.sha256))
                && blobs_dir.join(&e.sha256).is_file()
        }
    };
    let mut local_env_cache: HashMap<String, Option<String>> = HashMap::new();
    let mut base_files_map: BTreeMap<String, DraftFile> = BTreeMap::new();
    let mut to_draft_file = |e: &ManifestFileEntry, disabled: bool| -> DraftFile {
        let is_local = is_local_entry(e);
        let is_modrinth = is_modrinth_cdn_url(&e.url);
        let environment = if is_local && e.path.to_ascii_lowercase().ends_with(".jar") {
            local_env_cache
                .entry(e.sha256.clone())
                .or_insert_with(|| {
                    let bpath = blobs_dir.join(&e.sha256);
                    if bpath.is_file() {
                        crate::mods::read_mod_metadata(&bpath).map(|m| m.environment)
                    } else {
                        None
                    }
                })
                .clone()
        } else {
            None
        };
        DraftFile {
            path: e.path.clone(),
            sha256: e.sha256.clone(),
            size: e.size,
            url: if is_local { None } else { Some(e.url.clone()) },
            source: if is_local {
                "blob".into()
            } else if is_modrinth {
                "modrinth".into()
            } else {
                "external".into()
            },
            title: None,
            modrinth_project_id: None,
            modrinth_version_id: None,
            environment,
            disabled,
        }
    };
    let entry_same_source = |entry: &ManifestFileEntry, bf: &DraftFile| -> bool {
        let is_local = is_local_entry(entry);
        let entry_url = if is_local { None } else { Some(entry.url.as_str()) };
        entry_url == bf.url.as_deref()
    };

    for f in &manifests[&base_vn].files {
        base_files_map.insert(f.path.to_lowercase(), to_draft_file(f, false));
    }

    let clean = manifests[&base_vn].clean.clone();
    let mut variants = BTreeMap::new();
    for (vn, mf) in &manifests {
        let mf_map: BTreeMap<String, &ManifestFileEntry> = mf
            .files
            .iter()
            .map(|e| (e.path.to_lowercase(), e))
            .collect();
        // Only enable `disable_excluded_mods` if the variant has base mod JARs disabled with the
        // same SHA-256, path casing, and source URL AND does not completely omit any other base mod
        // JAR (otherwise excluding omitted mod JARs would re-introduce them as `disabled: true`).
        let has_disabled_base_mod = base_files_map.iter().any(|(k, bf)| {
            crate::validate::is_mod_jar(&bf.path)
                && mf_map.get(k).is_some_and(|e| {
                    e.disabled
                        && e.sha256 == bf.sha256
                        && e.path == bf.path
                        && entry_same_source(e, bf)
                })
        });
        let has_omitted_base_mod = base_files_map
            .iter()
            .any(|(k, bf)| crate::validate::is_mod_jar(&bf.path) && !mf_map.contains_key(k));
        let disable_excluded_mods = has_disabled_base_mod && !has_omitted_base_mod;
        let mut exclude = Vec::new();
        let mut overlays = Vec::new();
        for (k, bf) in &base_files_map {
            match mf_map.get(k) {
                None => exclude.push(bf.path.clone()),
                Some(entry) if entry.disabled => {
                    if disable_excluded_mods
                        && crate::validate::is_mod_jar(&bf.path)
                        && entry.sha256 == bf.sha256
                        && entry.path == bf.path
                        && entry_same_source(entry, bf)
                    {
                        exclude.push(bf.path.clone());
                    } else {
                        overlays.push(to_draft_file(entry, true));
                    }
                }
                Some(entry)
                    if entry.sha256 != bf.sha256
                        || entry.path != bf.path
                        || !entry_same_source(entry, bf) =>
                {
                    overlays.push(to_draft_file(entry, false));
                }
                _ => {}
            }
        }
        for (k, entry) in &mf_map {
            if !base_files_map.contains_key(k) {
                overlays.push(to_draft_file(entry, entry.disabled));
            }
        }
        variants.insert(
            vn.clone(),
            DraftVariant {
                extends: None,
                exclude,
                overlays,
                clean: if mf.clean == clean { None } else { Some(mf.clean.clone()) },
                disable_excluded_mods,
            },
        );
    }

    let min_client_revision = manifests
        .values()
        .filter_map(|m| m.min_client_revision.filter(|&v| v >= 1))
        .max();

    Ok(DraftPack {
        name: pinfo.name.clone(),
        minecraft: pinfo.minecraft.clone(),
        loader: pinfo.loader.clone(),
        description: pinfo.description.clone(),
        clean,
        expires_days: None,
        min_client_revision,
        files: base_files_map.into_values().collect(),
        variants,
    })
}


// =============================================================================
// Modrinth .mrpack Import into Pack Builder Draft
// =============================================================================

const MAX_MRPACK_ENTRIES: usize = 10_000;
const MAX_MRPACK_INDEX_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB
const MAX_MRPACK_OVERRIDE_ENTRY_BYTES: u64 = 256 * 1024 * 1024; // 256 MiB per override file
const MAX_MRPACK_TOTAL_OVERRIDE_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB cumulative decompressed cap across all overrides
const MAX_MRPACK_MODRINTH_FILE_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB per CDN download
const MAX_MRPACK_FILES: usize = 2_000;

#[derive(Debug, Serialize)]
pub struct MrpackImportStats {
    pub modrinth_files: usize,
    pub override_files: usize,
    pub skipped_files: usize,
}

#[derive(Debug, Serialize)]
pub struct MrpackImportResult {
    pub draft: DraftPack,
    pub stats: MrpackImportStats,
    pub warnings: Vec<String>,
}

fn sanitize_pack_name(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for c in raw.trim().chars() {
        let lc = c.to_ascii_lowercase();
        if lc.is_ascii_alphanumeric() || matches!(lc, '.' | '_' | '-') {
            out.push(lc);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches(|c| matches!(c, '.' | '-' | '_'));
    let mut candidate: String = trimmed.chars().take(64).collect();
    while candidate.ends_with('.') {
        candidate.pop();
    }
    if is_valid_pack_name(&candidate) {
        candidate
    } else {
        "imported-pack".to_string()
    }
}

fn parse_modrinth_cdn_ids(cdn_url: &str) -> (Option<String>, Option<String>) {
    let Ok(u) = url::Url::parse(cdn_url) else {
        return (None, None);
    };
    let segs: Vec<&str> = u.path().split('/').filter(|s| !s.is_empty()).collect();
    // Standard Modrinth CDN path: /data/<project_id>/versions/<version_id>/<filename>
    if segs.len() >= 4 && segs[0] == "data" && segs[2] == "versions" {
        let pid = is_valid_modrinth_id(segs[1]).then(|| segs[1].to_string());
        let vid = is_valid_modrinth_id(segs[3]).then(|| segs[3].to_string());
        return (pid, vid);
    }
    (None, None)
}

fn resolve_mrpack_cdn_file(
    path: String,
    cdn_url: String,
    expected_sha512: String,
    expected_size: Option<u64>,
    env_tag: Option<String>,
    cancel: &std::sync::atomic::AtomicBool,
) -> Result<DraftFile, String> {
    if cancel.load(std::sync::atomic::Ordering::Acquire) {
        return Err("import cancelled by client disconnect".into());
    }
    if !is_modrinth_cdn_url(&cdn_url) {
        return Err(format!("non-Modrinth CDN URL '{cdn_url}'"));
    }
    let agent = modrinth_agent();
    let (mut dl, _) = get_with_validated_redirects(&agent, &cdn_url, 3, |u| {
        if is_modrinth_cdn_url(u) {
            Ok(())
        } else {
            Err(format!("refusing non-Modrinth CDN redirect URL: {u}"))
        }
    })
    .map_err(|e| format!("download {path}: {e}"))?;

    let mut reader = dl.body_mut().as_reader();
    let mut h256 = Sha256::new();
    let mut h512 = Sha512::new();
    let mut buf = [0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        if cancel.load(std::sync::atomic::Ordering::Acquire) {
            return Err("import cancelled by client disconnect".into());
        }
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("read {path}: {e}"))?;
        if n == 0 {
            break;
        }
        size = size.saturating_add(n as u64);
        if size > MAX_MRPACK_MODRINTH_FILE_BYTES {
            return Err(format!(
                "{path} exceeds maximum size ({MAX_MRPACK_MODRINTH_FILE_BYTES} bytes)"
            ));
        }
        h256.update(&buf[..n]);
        h512.update(&buf[..n]);
    }
    if let Some(exp_sz) = expected_size
        && size != exp_sz
    {
        return Err(format!("{path} size mismatch (expected {exp_sz}, got {size})"));
    }
    let got_sha512 = hex::encode(h512.finalize());
    if !got_sha512.eq_ignore_ascii_case(&expected_sha512) {
        return Err(format!(
            "{path} SHA-512 mismatch (expected {expected_sha512}, got {got_sha512})"
        ));
    }
    let sha256 = hex::encode(h256.finalize());
    let (project_id, version_id) = parse_modrinth_cdn_ids(&cdn_url);
    Ok(DraftFile {
        path,
        sha256,
        size,
        url: Some(cdn_url),
        source: "modrinth".to_string(),
        title: None,
        modrinth_project_id: project_id,
        modrinth_version_id: version_id,
        environment: env_tag,
        disabled: false,
    })
}

/// Imports a Modrinth `.mrpack` archive into a `DraftPack`:
/// - Parses `modrinth.index.json` for Minecraft/loader versions and Modrinth CDN mod entries.
/// - Streams CDN mods concurrently (up to 8 threads), verifying SHA-512 and computing SHA-256 (zero server disk usage).
/// - Stages `overrides/` and `client-overrides/` privately into `data/draft-blobs/` under `max_draft_blob_bytes`.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MrpackProgressEvent {
    Stage {
        stage: String,
        message: String,
    },
    Progress {
        stage: String,
        done: usize,
        total: usize,
        item: String,
    },
}

pub fn import_mrpack_file_to_draft(
    mrpack_path: &Path,
    data_dir: &Path,
    name_override: Option<&str>,
    max_draft_blob_bytes: u64,
    draft_quota_lock: &std::sync::Mutex<()>,
) -> Result<MrpackImportResult, String> {
    import_mrpack_file_to_draft_with_progress(
        mrpack_path,
        data_dir,
        name_override,
        max_draft_blob_bytes,
        draft_quota_lock,
        |_| {},
    )
}

#[allow(dead_code)]
pub fn import_mrpack_file_to_draft_with_progress<F>(
    mrpack_path: &Path,
    data_dir: &Path,
    name_override: Option<&str>,
    max_draft_blob_bytes: u64,
    draft_quota_lock: &std::sync::Mutex<()>,
    on_progress: F,
) -> Result<MrpackImportResult, String>
where
    F: Fn(MrpackProgressEvent) + Sync,
{
    let never_cancel = std::sync::atomic::AtomicBool::new(false);
    import_mrpack_file_to_draft_with_limits(
        mrpack_path,
        data_dir,
        name_override,
        max_draft_blob_bytes,
        MAX_MRPACK_TOTAL_OVERRIDE_BYTES,
        draft_quota_lock,
        &never_cancel,
        on_progress,
    )
}

pub fn import_mrpack_file_to_draft_with_progress_and_cancel<F>(
    mrpack_path: &Path,
    data_dir: &Path,
    name_override: Option<&str>,
    max_draft_blob_bytes: u64,
    draft_quota_lock: &std::sync::Mutex<()>,
    cancel: &std::sync::atomic::AtomicBool,
    on_progress: F,
) -> Result<MrpackImportResult, String>
where
    F: Fn(MrpackProgressEvent) + Sync,
{
    import_mrpack_file_to_draft_with_limits(
        mrpack_path,
        data_dir,
        name_override,
        max_draft_blob_bytes,
        MAX_MRPACK_TOTAL_OVERRIDE_BYTES,
        draft_quota_lock,
        cancel,
        on_progress,
    )
}

fn import_mrpack_file_to_draft_with_limits<F>(
    mrpack_path: &Path,
    data_dir: &Path,
    name_override: Option<&str>,
    max_draft_blob_bytes: u64,
    max_total_override_bytes: u64,
    draft_quota_lock: &std::sync::Mutex<()>,
    cancel: &std::sync::atomic::AtomicBool,
    on_progress: F,
) -> Result<MrpackImportResult, String>
where
    F: Fn(MrpackProgressEvent) + Sync,
{
    if cancel.load(std::sync::atomic::Ordering::Acquire) {
        return Err("import cancelled by client disconnect".into());
    }
    on_progress(MrpackProgressEvent::Stage {
        stage: "parsing".into(),
        message: "Reading modrinth.index.json…".into(),
    });
    let f = File::open(mrpack_path).map_err(|e| format!("open .mrpack: {e}"))?;
    let mut z = zip::ZipArchive::new(f).map_err(|e| format!("invalid .mrpack zip: {e}"))?;
    if z.len() > MAX_MRPACK_ENTRIES {
        return Err(format!(
            ".mrpack has too many zip entries ({} > {MAX_MRPACK_ENTRIES})",
            z.len()
        ));
    }

    // 1. Read and parse modrinth.index.json (bounded)
    let index_val: Value = {
        let entry = z
            .by_name("modrinth.index.json")
            .map_err(|_| "archive is missing modrinth.index.json (not a valid .mrpack)".to_string())?;
        let mut raw = Vec::new();
        entry
            .take(MAX_MRPACK_INDEX_BYTES + 1)
            .read_to_end(&mut raw)
            .map_err(|e| format!("read modrinth.index.json: {e}"))?;
        if raw.len() as u64 > MAX_MRPACK_INDEX_BYTES {
            return Err(format!(
                "modrinth.index.json exceeds limit ({MAX_MRPACK_INDEX_BYTES} bytes)"
            ));
        }
        serde_json::from_slice(&raw)
            .map_err(|e| format!("parse modrinth.index.json: {e}"))?
    };

    if index_val.get("formatVersion").and_then(Value::as_u64) != Some(1) {
        return Err("unsupported .mrpack formatVersion (expected 1)".into());
    }
    if let Some(game) = index_val.get("game").and_then(Value::as_str)
        && game != "minecraft"
    {
        return Err(format!("unsupported .mrpack game '{game}' (expected 'minecraft')"));
    }

    let raw_name = name_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| index_val.get("name").and_then(Value::as_str))
        .unwrap_or("imported-pack");
    let pack_name = sanitize_pack_name(raw_name);
    let description = index_val
        .get("summary")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let deps = index_val.get("dependencies").and_then(Value::as_object);
    let minecraft = deps
        .and_then(|d| d.get("minecraft"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let loader = deps.and_then(|d| {
        for (mr_key, ps_key) in [
            ("fabric-loader", "fabric"),
            ("quilt-loader", "quilt"),
            ("neoforge", "neoforge"),
            ("forge", "forge"),
        ] {
            if let Some(ver) = d.get(mr_key).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                return Some(format!("{ps_key} {ver}"));
            }
        }
        None
    });

    let mut warnings: Vec<String> = Vec::new();
    let mut skipped_files = 0usize;

    // 2. Collect Modrinth CDN file jobs from modrinth.index.json
    let mut cdn_jobs: Vec<(String, String, String, Option<u64>, Option<String>)> = Vec::new();
    if let Some(files_arr) = index_val.get("files").and_then(Value::as_array) {
        if files_arr.len() > MAX_MRPACK_FILES {
            return Err(format!(
                ".mrpack declares too many files ({} > {MAX_MRPACK_FILES})",
                files_arr.len()
            ));
        }
        for item in files_arr {
            let Some(rel_raw) = item.get("path").and_then(Value::as_str) else {
                skipped_files += 1;
                continue;
            };
            let rel_path = rel_raw.replace('\\', "/");
            if let Err(e) = check_path(&rel_path) {
                warnings.push(format!("Skipped unsafe/reserved path '{rel_path}': {e}"));
                skipped_files += 1;
                continue;
            }
            let client_env = item.get("env").and_then(|e| e.get("client")).and_then(Value::as_str);
            let server_env = item.get("env").and_then(|e| e.get("server")).and_then(Value::as_str);
            if client_env == Some("unsupported") {
                warnings.push(format!("Skipped server-only mod '{rel_path}'"));
                skipped_files += 1;
                continue;
            }
            let env_tag = match (client_env, server_env) {
                (Some("required" | "optional"), Some("unsupported")) => Some("client".to_string()),
                (Some(_), Some(_)) => Some("*".to_string()),
                _ => None,
            };
            let sha512 = item
                .get("hashes")
                .and_then(|h| h.get("sha512"))
                .and_then(Value::as_str)
                .map(ToString::to_string);
            let Some(expected_sha512) = sha512 else {
                warnings.push(format!("Skipped '{rel_path}': missing sha512 in modrinth.index.json"));
                skipped_files += 1;
                continue;
            };
            let cdn_url = item
                .get("downloads")
                .and_then(Value::as_array)
                .and_then(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .find(|u| is_modrinth_cdn_url(u))
                })
                .map(ToString::to_string);
            let Some(url) = cdn_url else {
                warnings.push(format!(
                    "Skipped '{rel_path}': no https://cdn.modrinth.com/ download URL (upload manually if needed)"
                ));
                skipped_files += 1;
                continue;
            };
            let expected_size = item.get("fileSize").and_then(Value::as_u64);
            cdn_jobs.push((rel_path, url, expected_sha512, expected_size, env_tag));
        }
    }

    // Stream & verify all Modrinth CDN files concurrently (bounded 8-thread pool)
    let mut files_map: BTreeMap<String, DraftFile> = BTreeMap::new();
    let mut modrinth_files = 0usize;
    if !cdn_jobs.is_empty() {
        let total_cdn = cdn_jobs.len();
        let done_cdn = std::sync::atomic::AtomicUsize::new(0);
        on_progress(MrpackProgressEvent::Progress {
            stage: "modrinth".into(),
            done: 0,
            total: total_cdn,
            item: format!("Starting {total_cdn} Modrinth CDN verifications…"),
        });
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(8)
            .build()
            .map_err(|e| format!("create mrpack resolver pool: {e}"))?;
        let results: Vec<(String, Result<DraftFile, String>)> = pool.install(|| {
            cdn_jobs
                .into_par_iter()
                .map(|(path, url, sha512, sz, env)| {
                    if cancel.load(std::sync::atomic::Ordering::Acquire) {
                        return (path, Err("import cancelled by client disconnect".into()));
                    }
                    let p_clone = path.clone();
                    let res = resolve_mrpack_cdn_file(path, url, sha512, sz, env, cancel);
                    let done = done_cdn.fetch_add(1, std::sync::atomic::Ordering::AcqRel) + 1;
                    on_progress(MrpackProgressEvent::Progress {
                        stage: "modrinth".into(),
                        done,
                        total: total_cdn,
                        item: p_clone.clone(),
                    });
                    (p_clone, res)
                })
                .collect()
        });
        if cancel.load(std::sync::atomic::Ordering::Acquire) {
            return Err("import cancelled by client disconnect".into());
        }
        for (path, res) in results {
            match res {
                Ok(df) => {
                    files_map.insert(df.path.to_ascii_lowercase(), df);
                    modrinth_files += 1;
                }
                Err(e) => {
                    warnings.push(format!("Failed to resolve '{path}': {e}"));
                    skipped_files += 1;
                }
            }
        }
    }

    // 3. Stage overrides/ then client-overrides/ privately into data/draft-blobs/
    let blobs_dir = data_dir.join("blobs");
    let draft_blobs_dir = data_dir.join(DRAFT_BLOBS_DIR);
    let tmp_dir = data_dir.join("tmp");
    ensure_private_dir(&draft_blobs_dir).map_err(|e| format!("mkdir draft-blobs: {e}"))?;
    fs::create_dir_all(&tmp_dir).map_err(|e| format!("mkdir tmp: {e}"))?;

    let mut override_entries: Vec<(u8, String, usize)> = Vec::new();
    for i in 0..z.len() {
        let entry = z.by_index(i).map_err(|e| format!("read zip entry {i}: {e}"))?;
        if entry.is_dir() {
            continue;
        }
        let name = entry.name().replace('\\', "/");
        if let Some(rel) = name.strip_prefix("overrides/") {
            if !rel.is_empty() {
                override_entries.push((0, rel.to_string(), i));
            }
        } else if let Some(rel) = name.strip_prefix("client-overrides/") {
            if !rel.is_empty() {
                override_entries.push((1, rel.to_string(), i));
            }
        }
    }
    // Apply overrides/ (priority 0) before client-overrides/ (priority 1)
    override_entries.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));

    let total_overrides = override_entries.len();
    if total_overrides > 0 {
        on_progress(MrpackProgressEvent::Progress {
            stage: "overrides".into(),
            done: 0,
            total: total_overrides,
            item: format!("Staging {total_overrides} override file(s)…"),
        });
    }
    let mut override_files = 0usize;
    let mut total_override_uncompressed = 0u64;
    for (ov_idx, (_, rel_path, zip_idx)) in override_entries.into_iter().enumerate() {
        if cancel.load(std::sync::atomic::Ordering::Acquire) {
            return Err("import cancelled by client disconnect".into());
        }
        if rel_path.eq_ignore_ascii_case("packsync.jar")
            || rel_path.eq_ignore_ascii_case("PACKSYNC-README.txt")
            || rel_path.to_ascii_lowercase().starts_with(".packsync/")
        {
            warnings.push(format!("Skipped packsync launcher file '{rel_path}'"));
            skipped_files += 1;
            continue;
        }
        if let Err(e) = check_path(&rel_path) {
            warnings.push(format!("Skipped unsafe override path '{rel_path}': {e}"));
            skipped_files += 1;
            continue;
        }
        let mut entry = z
            .by_index(zip_idx)
            .map_err(|e| format!("open override '{rel_path}': {e}"))?;
        let mut tmp = tempfile::Builder::new()
            .prefix(".mrpack-ov-")
            .tempfile_in(&tmp_dir)
            .map_err(|e| format!("create temp override: {e}"))?;
        let mut h = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut size = 0u64;
        loop {
            if cancel.load(std::sync::atomic::Ordering::Acquire) {
                return Err("import cancelled by client disconnect".into());
            }
            let n = entry
                .read(&mut buf)
                .map_err(|e| format!("read override '{rel_path}': {e}"))?;
            if n == 0 {
                break;
            }
            size = size.saturating_add(n as u64);
            if size > MAX_MRPACK_OVERRIDE_ENTRY_BYTES {
                return Err(format!(
                    "override '{rel_path}' exceeds maximum file size ({MAX_MRPACK_OVERRIDE_ENTRY_BYTES} bytes)"
                ));
            }
            total_override_uncompressed = total_override_uncompressed
                .checked_add(n as u64)
                .ok_or_else(|| ".mrpack override uncompressed size overflow".to_string())?;
            if total_override_uncompressed > max_total_override_bytes {
                return Err(format!(
                    ".mrpack overrides exceed maximum total decompressed size ({max_total_override_bytes} bytes)"
                ));
            }
            h.update(&buf[..n]);
            tmp.write_all(&buf[..n])
                .map_err(|e| format!("write temp override '{rel_path}': {e}"))?;
        }
        tmp.as_file()
            .sync_all()
            .map_err(|e| format!("fsync temp override '{rel_path}': {e}"))?;
        let sha256 = hex::encode(h.finalize());

        {
            let _ql = draft_quota_lock
                .lock()
                .map_err(|_| "quota lock poisoned".to_string())?;
            let pub_exists = blobs_dir.join(&sha256).is_file();
            let draft_exists = draft_blobs_dir.join(&sha256).is_file();
            if !pub_exists
                && !draft_exists
                && crate::storage::dir_total_bytes(&draft_blobs_dir).saturating_add(size)
                    > max_draft_blob_bytes
            {
                return Err(format!(
                    "Staging storage quota exceeded ({max_draft_blob_bytes} bytes) while importing overrides; run GC to free space"
                ));
            }
            let tmp_path = tmp.path().to_path_buf();
            let df = ingest_custom_draft_file_from_path(data_dir, &rel_path, &tmp_path, sha256, size)?;
            files_map.insert(df.path.to_ascii_lowercase(), df);
            override_files += 1;
        }
        on_progress(MrpackProgressEvent::Progress {
            stage: "overrides".into(),
            done: ov_idx + 1,
            total: total_overrides,
            item: rel_path,
        });
    }
    on_progress(MrpackProgressEvent::Stage {
        stage: "saving".into(),
        message: "Saving draft to database…".into(),
    });

    let mut variants = BTreeMap::new();
    variants.insert("full".to_string(), DraftVariant::default());

    let old_index = read_existing_index(&data_dir.join("packs/index.json"));
    let (_, existing_min_client_revision) =
        crate::publish::pack_live_pins_from_disk(data_dir, old_index.as_ref(), &pack_name);

    let draft = DraftPack {
        name: pack_name,
        minecraft,
        loader,
        description,
        clean: vec!["mods".to_string()],
        expires_days: None,
        min_client_revision: existing_min_client_revision,
        files: files_map.into_values().collect(),
        variants,
    };

    Ok(MrpackImportResult {
        draft,
        stats: MrpackImportStats {
            modrinth_files,
            override_files,
            skipped_files,
        },
        warnings,
    })
}

// =============================================================================
// Modrinth Integration (Search, Versions, Verified CDN SHA-256 Resolve)
// =============================================================================

const MAX_MODRINTH_DEPS: usize = 25;

fn is_valid_modrinth_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn modrinth_agent() -> ureq::Agent {
    let cfg = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(60)))
        .max_redirects(0)
        .build();
    ureq::Agent::new_with_config(cfg)
}

/// Performs a GET request following at most `max_hops` redirects, validating every redirect target
/// with `validate_target` BEFORE connecting to it.
fn get_with_validated_redirects<F>(
    agent: &ureq::Agent,
    initial_url: &str,
    max_hops: usize,
    validate_target: F,
) -> Result<(ureq::http::Response<ureq::Body>, String), String>
where
    F: Fn(&str) -> Result<(), String>,
{
    let mut current = initial_url.to_string();
    validate_target(&current)?;
    for hop in 0..=max_hops {
        let resp = agent
            .get(&current)
            .header("User-Agent", USER_AGENT)
            .call()
            .map_err(|e| format!("request {current}: {e}"))?;
        let status = resp.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if hop == max_hops {
                return Err(format!("too many redirects fetching {initial_url}"));
            }
            let loc = resp
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| format!("redirect ({status}) without Location header from {current}"))?;
            let base = url::Url::parse(&current).map_err(|e| format!("parse URL {current}: {e}"))?;
            let next = base
                .join(loc)
                .map_err(|e| format!("invalid redirect Location '{loc}': {e}"))?
                .to_string();
            validate_target(&next)?;
            current = next;
            continue;
        }
        return Ok((resp, current));
    }
    Err(format!("too many redirects fetching {initial_url}"))
}

fn loader_slug(loader: Option<&str>) -> Option<String> {
    let first = loader?.split_whitespace().next()?.to_ascii_lowercase();
    match first.as_str() {
        "fabric" | "quilt" | "forge" | "neoforge" => Some(first),
        _ => None,
    }
}

pub fn modrinth_search(
    query: &str,
    minecraft: Option<&str>,
    loader: Option<&str>,
    limit: usize,
) -> Result<Value, String> {
    let mut facets = vec![vec!["project_type:mod".to_string()]];
    if let Some(mc) = minecraft.map(str::trim).filter(|s| !s.is_empty()) {
        facets.push(vec![format!("versions:{mc}")]);
    }
    if let Some(ld) = loader_slug(loader) {
        facets.push(vec![format!("categories:{ld}")]);
    }
    let facets_json = serde_json::to_string(&facets).unwrap();
    let mut u = url::Url::parse(&format!("{MODRINTH_API}/search")).unwrap();
    u.query_pairs_mut()
        .append_pair("query", query)
        .append_pair("limit", &limit.clamp(1, 25).to_string())
        .append_pair("facets", &facets_json);

    let mut resp = modrinth_agent()
        .get(u.as_str())
        .header("User-Agent", USER_AGENT)
        .call()
        .map_err(|e| format!("Modrinth search failed: {e}"))?;
    let val: Value = resp
        .body_mut()
        .read_json()
        .map_err(|e| format!("parse Modrinth search: {e}"))?;
    Ok(val)
}


pub fn modrinth_project(project_id: &str) -> Result<Value, String> {
    if !is_valid_modrinth_id(project_id) {
        return Err("Invalid Modrinth project ID".into());
    }
    let url = format!("{MODRINTH_API}/project/{project_id}");
    let mut resp = modrinth_agent()
        .get(&url)
        .header("User-Agent", USER_AGENT)
        .call()
        .map_err(|e| format!("Modrinth project lookup failed: {e}"))?;
    resp.body_mut()
        .read_json::<Value>()
        .map_err(|e| format!("parse Modrinth project: {e}"))
}

pub fn modrinth_versions(
    project_id: &str,
    minecraft: Option<&str>,
    loader: Option<&str>,
) -> Result<Value, String> {
    if !is_valid_modrinth_id(project_id) {
        return Err("Invalid Modrinth project ID".into());
    }
    let mut u = url::Url::parse(&format!("{MODRINTH_API}/project/{project_id}/version")).unwrap();
    if let Some(mc) = minecraft.map(str::trim).filter(|s| !s.is_empty()) {
        u.query_pairs_mut()
            .append_pair("game_versions", &serde_json::to_string(&[mc]).unwrap());
    }
    if let Some(ld) = loader_slug(loader) {
        u.query_pairs_mut()
            .append_pair("loaders", &serde_json::to_string(&[ld]).unwrap());
    }
    let mut resp = modrinth_agent()
        .get(u.as_str())
        .header("User-Agent", USER_AGENT)
        .call()
        .map_err(|e| format!("Modrinth versions failed: {e}"))?;
    let val: Value = resp
        .body_mut()
        .read_json()
        .map_err(|e| format!("parse Modrinth versions: {e}"))?;
    Ok(val)
}

/// Resolves a specific Modrinth version's primary file: streams from Modrinth CDN, verifies Modrinth's
/// declared SHA-512, computes exact SHA-256 + byte size, and returns a `DraftFile`.

#[derive(Debug, Clone, Serialize)]
pub struct ResolvedDependency {
    pub project_id: String,
    pub title: String,
    pub slug: Option<String>,
    pub icon_url: Option<String>,
    pub client_side: Option<String>,
    pub server_side: Option<String>,
    pub version_id: Option<String>,
    pub version_number: Option<String>,
    pub already_present: bool,
}

/// Resolves required Modrinth dependencies for `version_id`, picking the best compatible version
/// for `(minecraft, loader)` when the dependency only specifies a `project_id`.
pub fn modrinth_required_deps(
    version_id: &str,
    minecraft: Option<&str>,
    loader: Option<&str>,
    existing_project_ids: &[String],
    existing_paths: &[String],
) -> Result<Vec<ResolvedDependency>, String> {
    if !is_valid_modrinth_id(version_id) {
        return Err("Invalid Modrinth version ID".into());
    }
    let agent = modrinth_agent();
    let vurl = format!("{MODRINTH_API}/version/{version_id}");
    let mut resp = agent
        .get(&vurl)
        .header("User-Agent", USER_AGENT)
        .call()
        .map_err(|e| format!("fetch Modrinth version {version_id}: {e}"))?;
    let v: Value = resp
        .body_mut()
        .read_json()
        .map_err(|e| format!("parse Modrinth version {version_id}: {e}"))?;

    let existing_pids: HashSet<String> = existing_project_ids.iter().cloned().collect();
    let existing_paths_lower: Vec<String> = existing_paths
        .iter()
        .map(|p| p.to_ascii_lowercase())
        .collect();

    let deps = v
        .get("dependencies")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let mut seen_pids = HashSet::new();
    let mut out = Vec::new();
    for dep in deps {
        if out.len() >= MAX_MODRINTH_DEPS || std::time::Instant::now() >= deadline {
            break;
        }
        if dep.get("dependency_type").and_then(Value::as_str) != Some("required") {
            continue;
        }
        let dep_vid = dep.get("version_id").and_then(Value::as_str).map(ToString::to_string);
        let mut dep_pid = dep.get("project_id").and_then(Value::as_str).map(ToString::to_string);

        let mut picked_ver_id = dep_vid.clone();
        let mut picked_ver_num: Option<String> = None;

        // If only version_id was given, validate its characters before fetching
        if let Some(ref vid) = dep_vid
            && is_valid_modrinth_id(vid)
            && let Ok(mut vr) = agent
                .get(&format!("{MODRINTH_API}/version/{vid}"))
                .header("User-Agent", USER_AGENT)
                .call()
            && let Ok(vv) = vr.body_mut().read_json::<Value>()
        {
            if dep_pid.is_none() {
                dep_pid = vv.get("project_id").and_then(Value::as_str).map(ToString::to_string);
            }
            picked_ver_num = vv.get("version_number").and_then(Value::as_str).map(ToString::to_string);
        }

        let Some(pid) = dep_pid else {
            continue;
        };
        if !seen_pids.insert(pid.clone()) {
            continue;
        }

        let proj = modrinth_project(&pid).ok();
        let title = proj
            .as_ref()
            .and_then(|p| p.get("title").and_then(Value::as_str))
            .unwrap_or(&pid)
            .to_string();
        let slug = proj
            .as_ref()
            .and_then(|p| p.get("slug").and_then(Value::as_str))
            .map(ToString::to_string);
        let icon_url = proj
            .as_ref()
            .and_then(|p| p.get("icon_url").and_then(Value::as_str))
            .map(ToString::to_string);
        let client_side = proj
            .as_ref()
            .and_then(|p| p.get("client_side").and_then(Value::as_str))
            .map(ToString::to_string);
        let server_side = proj
            .as_ref()
            .and_then(|p| p.get("server_side").and_then(Value::as_str))
            .map(ToString::to_string);

        // Check if already in pack (by project_id OR by filename containing slug)
        let mut already_present = existing_pids.contains(&pid);
        if !already_present && let Some(ref sl) = slug {
            let sl_l = sl.to_ascii_lowercase();
            let sl_u = sl_l.replace('-', "_");
            already_present = existing_paths_lower.iter().any(|p| {
                let fname = p.rsplit('/').next().unwrap_or(p);
                fname.starts_with(&format!("{sl_l}-"))
                    || fname.starts_with(&format!("{sl_l}_"))
                    || fname.starts_with(&format!("{sl_u}-"))
                    || fname.starts_with(&format!("{sl_u}_"))
            });
        }

        // If no pinned version_id, pick latest compatible version for (minecraft, loader)
        if picked_ver_id.is_none()
            && let Ok(vers) = modrinth_versions(&pid, minecraft, loader)
            && let Some(first) = vers.as_array().and_then(|a| a.first())
        {
            picked_ver_id = first.get("id").and_then(Value::as_str).map(ToString::to_string);
            picked_ver_num = first
                .get("version_number")
                .and_then(Value::as_str)
                .map(ToString::to_string);
        }

        out.push(ResolvedDependency {
            project_id: pid,
            title,
            slug,
            icon_url,
            client_side,
            server_side,
            version_id: picked_ver_id,
            version_number: picked_ver_num,
            already_present,
        });
    }
    Ok(out)
}

pub fn modrinth_resolve_version(
    version_id: &str,
    title: Option<String>,
    client_side: Option<String>,
    server_side: Option<String>,
) -> Result<DraftFile, String> {
    if !is_valid_modrinth_id(version_id) {
        return Err("Invalid Modrinth version ID".into());
    }
    let agent = modrinth_agent();
    let vurl = format!("{MODRINTH_API}/version/{version_id}");
    let mut resp = agent
        .get(&vurl)
        .header("User-Agent", USER_AGENT)
        .call()
        .map_err(|e| format!("fetch Modrinth version {version_id}: {e}"))?;
    let v: Value = resp
        .body_mut()
        .read_json()
        .map_err(|e| format!("parse Modrinth version {version_id}: {e}"))?;

    let project_id = v.get("project_id").and_then(Value::as_str).map(ToString::to_string);
    let files = v
        .get("files")
        .and_then(Value::as_array)
        .ok_or_else(|| "Modrinth version has no files".to_string())?;
    let primary = files
        .iter()
        .find(|f| f.get("primary").and_then(Value::as_bool).unwrap_or(false))
        .or_else(|| files.first())
        .ok_or_else(|| "Modrinth version has empty files array".to_string())?;

    let filename = primary
        .get("filename")
        .and_then(Value::as_str)
        .ok_or_else(|| "Modrinth file missing filename".to_string())?;
    let cdn_url = primary
        .get("url")
        .and_then(Value::as_str)
        .ok_or_else(|| "Modrinth file missing url".to_string())?;
    if !is_modrinth_cdn_url(cdn_url) {
        return Err(format!("Unexpected non-Modrinth CDN URL: {cdn_url}"));
    }
    let expected_sha512 = primary
        .get("hashes")
        .and_then(|h| h.get("sha512"))
        .and_then(Value::as_str)
        .ok_or_else(|| "Modrinth file missing sha512".to_string())?;

    let rel_path = format!("mods/{filename}");
    check_path(&rel_path).map_err(|e| format!("Modrinth filename '{filename}' invalid: {e}"))?;

    // Stream from Modrinth CDN, validating every redirect BEFORE following, verify SHA-512, enforce size cap
    const MAX_MODRINTH_FILE_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB cap
    let (mut dl, _final_uri) = get_with_validated_redirects(&agent, cdn_url, 3, |u| {
        if is_modrinth_cdn_url(u) {
            Ok(())
        } else {
            Err(format!("Refusing unexpected non-Modrinth CDN redirect URL: {u}"))
        }
    })
    .map_err(|e| format!("download {cdn_url}: {e}"))?;
    let mut reader = dl.body_mut().as_reader();
    let mut h256 = Sha256::new();
    let mut h512 = Sha512::new();
    let mut buf = [0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("read {cdn_url}: {e}"))?;
        if n == 0 {
            break;
        }
        size += n as u64;
        if size > MAX_MODRINTH_FILE_BYTES {
            return Err(format!(
                "Modrinth file {filename} exceeds maximum size ({MAX_MODRINTH_FILE_BYTES} bytes)"
            ));
        }
        h256.update(&buf[..n]);
        h512.update(&buf[..n]);
    }
    let got_sha512 = hex::encode(h512.finalize());
    if !got_sha512.eq_ignore_ascii_case(expected_sha512) {
        return Err(format!(
            "Modrinth CDN SHA-512 mismatch for {filename} (expected {expected_sha512}, got {got_sha512})"
        ));
    }
    let sha256 = hex::encode(h256.finalize());

    let env_tag = match (client_side.as_deref(), server_side.as_deref()) {
        (Some("required" | "optional"), Some("unsupported")) => Some("client".to_string()),
        (Some("unsupported"), Some("required" | "optional")) => Some("server".to_string()),
        (Some(_), Some(_)) => Some("*".to_string()),
        _ => None,
    };

    Ok(DraftFile {
        path: rel_path,
        sha256,
        size,
        url: Some(cdn_url.to_string()),
        source: "modrinth".to_string(),
        title,
        modrinth_project_id: project_id,
        modrinth_version_id: Some(version_id.to_string()),
        environment: env_tag,
        disabled: false,
    })
}

/// Stores an uploaded custom file privately in `data/draft-blobs/<sha256>` (unless already public
/// in `data/blobs/<sha256>`), so draft files are never exposed at `/files/<sha256>` until published.
pub fn ingest_custom_draft_file(
    data_dir: &Path,
    rel_path: &str,
    bytes: &[u8],
) -> Result<DraftFile, String> {
    check_path(rel_path).map_err(|e| format!("Invalid path '{rel_path}': {e}"))?;
    let blobs_dir = data_dir.join("blobs");
    let draft_blobs_dir = data_dir.join(DRAFT_BLOBS_DIR);
    let tmp_dir = data_dir.join("tmp");
    ensure_private_dir(&draft_blobs_dir).map_err(|e| format!("mkdir draft-blobs: {e}"))?;
    fs::create_dir_all(&tmp_dir).map_err(|e| format!("mkdir tmp: {e}"))?;

    let sha256 = hex::encode(Sha256::digest(bytes));
    let pub_dest = blobs_dir.join(&sha256);
    let draft_dest = draft_blobs_dir.join(&sha256);
    let inspect_path = if pub_dest.is_file() {
        pub_dest
    } else {
        if !draft_dest.is_file() {
            let mut tmp = tempfile::Builder::new()
                .prefix(".draft-")
                .tempfile_in(&tmp_dir)
                .map_err(|e| format!("create tmp blob: {e}"))?;
            tmp.write_all(bytes)
                .and_then(|_| tmp.as_file().sync_all())
                .map_err(|e| format!("write tmp blob: {e}"))?;
            match tmp.persist_noclobber(&draft_dest) {
                Ok(_) => {
                    let _ = fsync_dir(&draft_blobs_dir);
                }
                Err(e) if e.error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(format!("rename draft blob: {}", e.error)),
            }
        }
        draft_dest
    };

    let env = if rel_path.to_ascii_lowercase().ends_with(".jar") {
        crate::mods::read_mod_metadata(&inspect_path).map(|m| m.environment)
    } else {
        None
    };

    Ok(DraftFile {
        path: rel_path.to_string(),
        sha256,
        size: bytes.len() as u64,
        url: None,
        source: "blob".to_string(),
        title: None,
        modrinth_project_id: None,
        modrinth_version_id: None,
        environment: env,
        disabled: false,
    })
}

/// Finalizes a streamed temp file privately into `data/draft-blobs/<sha256>` (unless already
/// public in `data/blobs/<sha256>`) without buffering it in RAM.
pub fn ingest_custom_draft_file_from_path(
    data_dir: &Path,
    rel_path: &str,
    tmp_path: &Path,
    sha256: String,
    size: u64,
) -> Result<DraftFile, String> {
    check_path(rel_path).map_err(|e| format!("Invalid path '{rel_path}': {e}"))?;
    if !SHA256_RE.is_match(&sha256) {
        return Err("Invalid sha256".into());
    }
    let blobs_dir = data_dir.join("blobs");
    let draft_blobs_dir = data_dir.join(DRAFT_BLOBS_DIR);
    ensure_private_dir(&draft_blobs_dir).map_err(|e| format!("mkdir draft-blobs: {e}"))?;

    let pub_dest = blobs_dir.join(&sha256);
    let draft_dest = draft_blobs_dir.join(&sha256);
    let inspect_path = if pub_dest.is_file() {
        let _ = fs::remove_file(tmp_path);
        pub_dest
    } else {
        if draft_dest.exists() {
            let _ = fs::remove_file(tmp_path);
        } else {
            match fs::hard_link(tmp_path, &draft_dest) {
                Ok(()) => {
                    let _ = fs::remove_file(tmp_path);
                    let _ = fsync_dir(&draft_blobs_dir);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    let _ = fs::remove_file(tmp_path);
                }
                Err(_) => {
                    if draft_dest.exists() {
                        let _ = fs::remove_file(tmp_path);
                    } else {
                        fs::rename(tmp_path, &draft_dest)
                            .map_err(|e| format!("rename draft blob: {e}"))?;
                        let _ = fsync_dir(&draft_blobs_dir);
                    }
                }
            }
        }
        draft_dest
    };

    let env = if rel_path.to_ascii_lowercase().ends_with(".jar") {
        crate::mods::read_mod_metadata(&inspect_path).map(|m| m.environment)
    } else {
        None
    };

    Ok(DraftFile {
        path: rel_path.to_string(),
        sha256,
        size,
        url: None,
        source: "blob".to_string(),
        title: None,
        modrinth_project_id: None,
        modrinth_version_id: None,
        environment: env,
        disabled: false,
    })
}

// =============================================================================
// Export Unsigned Proposal (.psunsigned) from Draft
// =============================================================================

pub fn export_unsigned_from_draft(
    draft: &DraftPack,
    data_dir: &Path,
    public_base_url: &str,
    actor_user: &str,
) -> Result<ExportUnsignedResponse, String> {
    export_unsigned_from_draft_with_mode(draft, data_dir, public_base_url, actor_user, false)
}

pub fn export_unsigned_from_draft_with_mode(
    draft: &DraftPack,
    data_dir: &Path,
    public_base_url: &str,
    actor_user: &str,
    insecure_dev: bool,
) -> Result<ExportUnsignedResponse, String> {
    validate_draft_basic(draft, insecure_dev)?;
    let base_url = public_base_url.trim_end_matches('/').to_string();
    let blobs_dir = data_dir.join("blobs");
    let draft_blobs_dir = data_dir.join(DRAFT_BLOBS_DIR);
    let packs_dir = data_dir.join("packs");

    // Resolve variant extends DAG (detect cycles & unknown parents)
    let resolved_variants = resolve_draft_variants(draft)?;

    let old_index = read_existing_index(&packs_dir.join("index.json"));
    let old_pack_live = old_index
        .as_ref()
        .and_then(|oi| oi.packs.iter().find(|p| p.name == draft.name));
    let old_pack_same_env =
        old_pack_live.filter(|op| op.minecraft == draft.minecraft && op.loader == draft.loader);
    let (pack_live_min_keys_rev, pack_live_min_client_rev) =
        crate::publish::pack_live_pins_from_disk(data_dir, old_index.as_ref(), &draft.name);

    let (generated, expires) = iso_now_plus_days(draft.expires_days)?;
    let mut warnings = Vec::new();
    let mut manifests = Vec::new();
    let mut var_infos = BTreeMap::new();
    let mut local_mod_meta_cache: HashMap<PathBuf, Option<crate::mods::ModMeta>> = HashMap::new();
    let resolve_local_blob = |f: &DraftFile| -> Option<PathBuf> {
        if let Some(u) = f.url.as_deref().filter(|u| !u.is_empty())
            && !crate::publish::is_local_blob_url(u, &f.sha256, Some(&base_url))
        {
            return None;
        }
        let bpath = blobs_dir.join(&f.sha256);
        if bpath.is_file() {
            return Some(bpath);
        }
        let dpath = draft_blobs_dir.join(&f.sha256);
        if dpath.is_file() {
            return Some(dpath);
        }
        None
    };

    let mut built_variants: BTreeMap<String, (BTreeMap<String, (DraftFile, bool)>, Vec<String>)> =
        BTreeMap::new();
    for (vn, rv) in &resolved_variants {
        let mut vw = Vec::new();
        let fmap = build_draft_variant_files(draft, vn, rv, &mut vw)?;
        built_variants.insert(vn.clone(), (fmap, vw));
    }

    let env_for_file =
        |f: &DraftFile, cache: &mut HashMap<PathBuf, Option<crate::mods::ModMeta>>| -> Option<String> {
            if let Some(ref env) = f.environment
                && !env.trim().is_empty()
            {
                return Some(env.clone());
            }
            let disk = resolve_local_blob(f)?;
            cache
                .entry(disk.clone())
                .or_insert_with(|| crate::mods::read_mod_metadata(&disk))
                .as_ref()
                .map(|m| m.environment.clone())
        };

    let base_keys: HashSet<String> = draft
        .files
        .iter()
        .map(|bf| bf.path.to_lowercase())
        .collect();
    // Track the strongest enabled environment across all variants for every JAR path (both base
    // paths overridden by a non-client-only overlay and variant-only overlays) so sibling variants
    // that omit them get the same non-client-only warnings as `mods::check_mods`.
    let mut enabled_jar_env: BTreeMap<String, (String, Option<String>)> = BTreeMap::new();
    for (fmap, _) in built_variants.values() {
        for (k, (f, dis)) in fmap {
            if *dis || !k.ends_with(".jar") {
                continue;
            }
            let env = env_for_file(f, &mut local_mod_meta_cache);
            let is_non_client = env
                .as_deref()
                .is_some_and(|e| !e.eq_ignore_ascii_case("client"));
            match enabled_jar_env.get(k) {
                None => {
                    enabled_jar_env.insert(k.clone(), (f.path.clone(), env));
                }
                Some((_, prev_env)) => {
                    let prev_non_client = prev_env
                        .as_deref()
                        .is_some_and(|e| !e.eq_ignore_ascii_case("client"));
                    if !prev_non_client && is_non_client {
                        enabled_jar_env.insert(k.clone(), (f.path.clone(), env));
                    }
                }
            }
        }
    }

    for (vn, rv) in &resolved_variants {
        let (files_map, exclude_warnings) = built_variants.remove(vn).unwrap();
        warnings.extend(exclude_warnings);

        // Check excluded or disabled-by-default non-client-only JARs after overlays have been applied
        for bf in &draft.files {
            let k = bf.path.to_lowercase();
            if !k.ends_with(".jar") {
                continue;
            }
            let (is_inactive, eff_env, display_path) = match files_map.get(&k) {
                None => {
                    let base_env = env_for_file(bf, &mut local_mod_meta_cache);
                    let base_non_client = base_env
                        .as_deref()
                        .is_some_and(|e| !e.eq_ignore_ascii_case("client"));
                    if !base_non_client
                        && let Some((ov_path, Some(ov_env))) = enabled_jar_env.get(&k)
                        && !ov_env.eq_ignore_ascii_case("client")
                    {
                        (true, Some(ov_env.clone()), ov_path.as_str())
                    } else {
                        (true, base_env, bf.path.as_str())
                    }
                }
                Some((f, true)) => {
                    if f.sha256 == bf.sha256 {
                        let own_env = env_for_file(f, &mut local_mod_meta_cache)
                            .or_else(|| env_for_file(bf, &mut local_mod_meta_cache));
                        let own_non_client = own_env
                            .as_deref()
                            .is_some_and(|e| !e.eq_ignore_ascii_case("client"));
                        if !own_non_client
                            && let Some((_, Some(ov_env))) = enabled_jar_env.get(&k)
                            && !ov_env.eq_ignore_ascii_case("client")
                        {
                            (true, Some(ov_env.clone()), f.path.as_str())
                        } else {
                            (true, own_env, f.path.as_str())
                        }
                    } else {
                        (true, env_for_file(f, &mut local_mod_meta_cache), f.path.as_str())
                    }
                }
                Some((_, false)) => (false, None, bf.path.as_str()),
            };
            if is_inactive
                && let Some(env) = eff_env
                && !env.eq_ignore_ascii_case("client")
            {
                if env.eq_ignore_ascii_case("unknown") {
                    warnings.push(format!(
                        "[{vn}] note: {display_path} is a Forge/NeoForge mod without an explicit client-only flag; verify {vn} players can still join the server"
                    ));
                } else {
                    warnings.push(format!(
                        "[{vn}] {display_path} is not client-only (environment=\"{env}\"): {vn} players may be unable to join the server"
                    ));
                }
            }
        }
        for (k, (display_path, eff_env)) in &enabled_jar_env {
            if !base_keys.contains(k)
                && !files_map.contains_key(k)
                && let Some(env) = eff_env
                && !env.eq_ignore_ascii_case("client")
            {
                if env.eq_ignore_ascii_case("unknown") {
                    warnings.push(format!(
                        "[{vn}] note: {display_path} is a Forge/NeoForge mod without an explicit client-only flag; verify {vn} players can still join the server"
                    ));
                } else {
                    warnings.push(format!(
                        "[{vn}] {display_path} is not client-only (environment=\"{env}\"): {vn} players may be unable to join the server"
                    ));
                }
            }
        }
        for (k, (f, dis)) in &files_map {
            if *dis
                && !base_keys.contains(k)
                && k.ends_with(".jar")
                && let Some(env) = env_for_file(f, &mut local_mod_meta_cache)
                && !env.eq_ignore_ascii_case("client")
            {
                if env.eq_ignore_ascii_case("unknown") {
                    warnings.push(format!(
                        "[{vn}] note: {} is a Forge/NeoForge mod without an explicit client-only flag; verify {vn} players can still join the server",
                        f.path
                    ));
                } else {
                    warnings.push(format!(
                        "[{vn}] {} is not client-only (environment=\"{env}\"): {vn} players may be unable to join the server",
                        f.path
                    ));
                }
            }
        }

        // Check mod dependencies across readable local JAR blobs (warn on disabled-by-default deps,
        // and on missing deps too when every JAR in this variant is available locally).
        let mut local_jar_entries: Vec<(&str, PathBuf, bool)> = Vec::new();
        let mut all_jars_local = true;
        for (f, dis) in files_map.values() {
            if !f.path.to_ascii_lowercase().ends_with(".jar") {
                continue;
            }
            if let Some(disk) = resolve_local_blob(f) {
                local_jar_entries.push((f.path.as_str(), disk, *dis));
            } else {
                all_jars_local = false;
            }
        }
        if !local_jar_entries.is_empty() {
            warnings.extend(crate::mods::check_variant_local_dependencies(
                vn,
                local_jar_entries
                    .iter()
                    .map(|(rp, dp, dis)| (*rp, dp.as_path(), *dis)),
                all_jars_local,
                &mut local_mod_meta_cache,
            ));
        }

        if files_map.is_empty() && !rv.clean.is_empty() {
            return Err(format!(
                "[{vn}] variant has 0 files while \"clean\" is set ({:?})",
                rv.clean
            ));
        }
        crate::validate::check_manifest_entry_paths(
            files_map.values().map(|(f, dis)| (f.path.as_str(), *dis)),
        )
        .map_err(|e| format!("[{vn}] {e}"))?;

        let verify_local_blob_on_disk = |f: &DraftFile| -> Result<(), String> {
            let bpath = blobs_dir.join(&f.sha256);
            let dpath = draft_blobs_dir.join(&f.sha256);
            let meta = fs::metadata(&bpath)
                .ok()
                .filter(|m| m.is_file())
                .or_else(|| fs::metadata(&dpath).ok().filter(|m| m.is_file()))
                .ok_or_else(|| {
                    format!(
                        "[{vn}] local blob {} for '{}' is missing from server storage; re-upload it",
                        f.sha256, f.path
                    )
                })?;
            if meta.len() != f.size {
                return Err(format!(
                    "[{vn}] local blob {} for '{}' size mismatch on disk ({} != draft {})",
                    f.sha256,
                    f.path,
                    meta.len(),
                    f.size
                ));
            }
            Ok(())
        };
        let mut entries = Vec::with_capacity(files_map.len());
        for (f, disabled) in files_map.values() {
            let url = match &f.url {
                Some(u) if !u.is_empty() => {
                    let is_local = crate::publish::check_local_blob_url(
                        u,
                        &f.sha256,
                        Some(&base_url),
                        None,
                    )
                    .map_err(|e| format!("[{vn}] local blob URL for '{}' {e}", f.path))?;
                    if is_local {
                        verify_local_blob_on_disk(f)?;
                    }
                    u.clone()
                }
                _ => {
                    verify_local_blob_on_disk(f)?;
                    format!("{base_url}/files/{}", f.sha256)
                }
            };
            entries.push(ManifestFileEntry {
                path: f.path.clone(),
                sha256: f.sha256.clone(),
                size: f.size,
                url,
                disabled: *disabled,
            });
        }
        entries.sort_by(|a, b| a.path.cmp(&b.path));

        let old_mf = read_existing_manifest(
            &packs_dir.join(&draft.name).join(vn).join("manifest.json"),
        );
        let next_rev = old_mf.as_ref().map(|m| m.revision + 1).unwrap_or(1);
        let total_bytes: u64 = entries.iter().map(|e| e.size).sum();

        let baseline_min_client_rev = match old_mf.as_ref() {
            Some(m) => m.min_client_revision.filter(|&v| v >= 1),
            None => pack_live_min_client_rev,
        };
        let min_client_revision = draft.min_client_revision.filter(|&v| v >= 1);
        if let Some(prev_min) = baseline_min_client_rev
            && min_client_revision.is_none_or(|cur| cur < prev_min)
        {
            let new_disp = min_client_revision
                .map(|v| v.to_string())
                .unwrap_or_else(|| "(none)".to_string());
            warnings.push(format!(
                "[{vn}] min_client_revision is being lowered/removed ({prev_min} -> {new_disp}); older clients may be allowed to sync this variant"
            ));
        }
        if entries.iter().any(|e| e.disabled) && min_client_revision.is_none() {
            warnings.push(format!(
                "[{vn}] variant contains disabled-by-default mods (requires packsync-core v2.3.0+); older clients will install them enabled unless min_client_revision is set or clients self-update first"
            ));
        }
        let payload = ManifestPayload {
            schema: 2,
            pack: draft.name.clone(),
            variant: vn.clone(),
            revision: next_rev,
            generated: generated.clone(),
            expires: expires.clone(),
            files: entries,
            clean: rv.clean.clone(),
            min_keys_revision: old_mf
                .as_ref()
                .and_then(|m| m.min_keys_revision)
                .filter(|&v| v >= 1)
                .or(pack_live_min_keys_rev),
            min_client_revision,
        };

        let payload_bytes = serde_json::to_vec_pretty(&payload)
            .map_err(|e| format!("serialize manifest {}/{vn}: {e}", draft.name))?;
        let manifest_sha256 = hex::encode(Sha256::digest(&payload_bytes));
        let prev_vi = old_pack_same_env.and_then(|op| op.variants.get(vn));
        let (mrpack, mrpack_sha256) = match prev_vi {
            Some(pv)
                if pv.mrpack.is_some()
                    && pv.mrpack_sha256.is_some()
                    && packs_dir.join(&draft.name).join(vn).join("pack.mrpack").is_file() =>
            {
                (pv.mrpack.clone(), pv.mrpack_sha256.clone())
            }
            _ => (None, None),
        };
        let (prism, prism_sha256) = match prev_vi {
            Some(pv)
                if pv.prism.is_some()
                    && pv.prism_sha256.is_some()
                    && packs_dir.join(&draft.name).join(vn).join("prism.zip").is_file() =>
            {
                (pv.prism.clone(), pv.prism_sha256.clone())
            }
            _ => (None, None),
        };
        var_infos.insert(
            vn.clone(),
            IndexVariantInfo {
                url: format!("{base_url}/packs/{}/{vn}/manifest.json", draft.name),
                files: payload.files.len(),
                bytes: total_bytes,
                revision: Some(next_rev),
                manifest_sha256: Some(manifest_sha256),
                mrpack,
                mrpack_sha256,
                prism,
                prism_sha256,
            },
        );
        manifests.push(UnsignedManifestProposal {
            pack: draft.name.clone(),
            variant: vn.clone(),
            payload,
        });
    }

    // Detect removed variants vs currently live pack
    let mut removed_variants = Vec::new();
    if let Some(ref oi) = old_index
        && let Some(op) = oi.packs.iter().find(|p| p.name == draft.name)
    {
        for old_vn in op.variants.keys() {
            if !resolved_variants.contains_key(old_vn) {
                removed_variants.push((draft.name.clone(), old_vn.clone()));
            }
        }
    }

    // Build merged next index_payload
    let mut merged_packs = vec![IndexPackInfo {
        name: draft.name.clone(),
        minecraft: draft.minecraft.clone(),
        loader: draft.loader.clone(),
        description: draft.description.clone(),
        variants: var_infos,
    }];
    if let Some(ref oi) = old_index {
        for p in &oi.packs {
            if p.name != draft.name && packs_dir.join(&p.name).is_dir() {
                merged_packs.push(p.clone());
            }
        }
    }
    merged_packs.sort_by(|a, b| a.name.cmp(&b.name));

    let next_idx_rev = old_index.as_ref().map(|i| i.revision + 1).unwrap_or(1);
    let index_payload = IndexPayload {
        schema: 2,
        revision: next_idx_rev,
        generated: generated.clone(),
        expires: None,
        installer: old_index.as_ref().and_then(|i| i.installer.clone()),
        installer_sha256: old_index.as_ref().and_then(|i| i.installer_sha256.clone()),
        packs: merged_packs,
    };

    let filename = format!("{}-r{next_idx_rev}.psunsigned", draft.name);
    let proposal = UnsignedReleaseProposal {
        format: UNSIGNED_FORMAT.to_string(),
        action: "publish".to_string(),
        base_url,
        created_by: actor_user.to_string(),
        created_at: generated,
        index_payload,
        manifests,
        removed_variants,
        removed_packs: Vec::new(),
    };

    Ok(ExportUnsignedResponse {
        filename,
        warnings,
        proposal,
    })
}

// =============================================================================
// Offline CLI Signer: `packsync-srv sign <file.psunsigned>`
// =============================================================================

pub struct SignProposalOptions<'a> {
    pub input: PathBuf,
    pub out_bundle: Option<PathBuf>,
    pub push: bool,
    pub server_override: Option<String>,
    pub token: Option<String>,
    pub signers: Vec<&'a HybridKeyPair>,
    pub trusted_policy: Option<crate::remote::OwnedTrustPolicy>,
    pub client_jar: Option<PathBuf>,
    pub yes: bool,
    pub allow_index_changes: bool,
    pub insecure_dev: bool,
}

use std::path::PathBuf;

/// Strips terminal control/escape characters (C0, DEL, C1 including 8-bit CSI U+009B) and Unicode
/// BiDi override/isolate characters so untrusted proposal metadata cannot spoof the offline signing prompt.
pub fn sanitize_terminal_str(s: &str) -> String {
    s.chars()
        .map(|c| if crate::validate::is_disallowed_control(c) { '?' } else { c })
        .collect()
}

/// Formats a URL's normalized lowercased host, preserving any non-default port (e.g. `:8443`).
fn format_url_host_label(raw_url: &str) -> Option<String> {
    let u = url::Url::parse(raw_url).ok()?;
    let host = u.host_str()?.to_ascii_lowercase();
    let scheme = u.scheme().to_ascii_lowercase();
    let label = match u.port() {
        Some(p) if !((scheme == "https" && p == 443) || (scheme == "http" && p == 80)) => {
            format!("{host}:{p}")
        }
        _ => host,
    };
    Some(label)
}

/// Classifies manifest file entries into `(modrinth_count, local_blob_count, other_hosts)` using
/// normalized `is_local_blob_url` matching against `base_url`.
fn classify_manifest_file_hosts(
    files: &[ManifestFileEntry],
    base_url: &str,
) -> (usize, usize, BTreeSet<String>) {
    let mut modrinth_cnt = 0usize;
    let mut local_cnt = 0usize;
    let mut other_hosts = BTreeSet::new();
    for f in files {
        if is_modrinth_cdn_url(&f.url) {
            modrinth_cnt += 1;
        } else if crate::publish::is_local_blob_url(&f.url, &f.sha256, Some(base_url)) {
            local_cnt += 1;
        } else if let Some(label) = format_url_host_label(&f.url) {
            other_hosts.insert(sanitize_terminal_str(&label));
        }
    }
    (modrinth_cnt, local_cnt, other_hosts)
}

/// Formats per-file diff lines (`+`, `~`, `-`) for `run_sign_proposal` so each updated file
/// renders on a single line with all applicable tags (disabled state and same-SHA / cross-origin
/// URL changes), and returns any same-SHA size-mismatch security warnings.
fn format_sign_proposal_file_diffs(
    old_mf: Option<&ManifestPayload>,
    new_files: &[ManifestFileEntry],
) -> (Vec<String>, Vec<String>) {
    let mut lines = Vec::new();
    let mut size_warnings = Vec::new();
    let (added, updated, removed) = diff_files(old_mf, new_files);
    let url_changes = crate::publish::compute_preview_url_changes(old_mf, new_files, &updated);
    let by_path: HashMap<&str, &ManifestFileEntry> =
        new_files.iter().map(|f| (f.path.as_str(), f)).collect();
    let old_meta: HashMap<&str, (&str, &str, u64, bool)> = old_mf
        .map(|prev| {
            prev.files
                .iter()
                .map(|f| {
                    (
                        f.path.as_str(),
                        (f.sha256.as_str(), f.url.as_str(), f.size, f.disabled),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    let old_meta_ci: HashMap<String, (&str, u64)> = old_mf
        .map(|prev| {
            prev.files
                .iter()
                .map(|f| (f.path.to_lowercase(), (f.sha256.as_str(), f.size)))
                .collect()
        })
        .unwrap_or_default();

    for p in &added {
        let f = by_path[p.as_str()];
        let host = format_url_host_label(&f.url).unwrap_or_default();
        let mut extra = Vec::new();
        if f.disabled {
            extra.push("disabled by default".to_string());
        }
        if let Some([ou, nu]) = url_changes.get(p.as_str()) {
            extra.push(format!(
                "URL CHANGED: {} -> {}",
                sanitize_terminal_str(ou),
                sanitize_terminal_str(nu),
            ));
        }
        let extra_suffix = if extra.is_empty() {
            String::new()
        } else {
            format!(" | {}", extra.join(" | "))
        };
        lines.push(format!(
            "      + {}  [{} | sha256:{}…{}]",
            sanitize_terminal_str(p),
            sanitize_terminal_str(&host),
            &f.sha256[..12],
            extra_suffix
        ));
    }

    for p in &updated {
        let f = by_path[p.as_str()];
        let host = format_url_host_label(&f.url).unwrap_or_default();
        let prev = old_meta.get(p.as_str()).copied();
        let sha_changed = prev.map(|(old_sha, _, _, _)| old_sha != f.sha256).unwrap_or(true);
        let state_changed = prev.map(|(_, _, _, old_dis)| old_dis != f.disabled).unwrap_or(false);
        let url_change = url_changes.get(p.as_str());
        if sha_changed {
            let mut extra = Vec::new();
            if state_changed {
                let old_dis = prev.unwrap().3;
                extra.push(format!(
                    "DEFAULT STATE CHANGED: {} -> {}",
                    if old_dis { "disabled" } else { "enabled" },
                    if f.disabled { "disabled" } else { "enabled" },
                ));
            } else if f.disabled {
                extra.push("disabled by default".to_string());
            }
            if let Some([ou, nu]) = url_change {
                extra.push(format!(
                    "URL CHANGED: {} -> {}",
                    sanitize_terminal_str(ou),
                    sanitize_terminal_str(nu),
                ));
            }
            let extra_suffix = if extra.is_empty() {
                String::new()
            } else {
                format!(" | {}", extra.join(" | "))
            };
            lines.push(format!(
                "      ~ {}  [{} | sha256:{}…{}]",
                sanitize_terminal_str(p),
                sanitize_terminal_str(&host),
                &f.sha256[..12],
                extra_suffix
            ));
        } else {
            let mut parts = Vec::new();
            if state_changed {
                let old_dis = prev.unwrap().3;
                parts.push(format!(
                    "DEFAULT STATE CHANGED: {} -> {}",
                    if old_dis { "disabled" } else { "enabled" },
                    if f.disabled { "disabled" } else { "enabled" },
                ));
            } else if f.disabled {
                parts.push("disabled by default".to_string());
            }
            if let Some([ou, nu]) = url_change {
                parts.push(format!(
                    "URL CHANGED: {} -> {}",
                    sanitize_terminal_str(ou),
                    sanitize_terminal_str(nu),
                ));
            }
            lines.push(format!(
                "      ~ {}  [{}]",
                sanitize_terminal_str(p),
                parts.join(" | ")
            ));
        }
    }

    if old_mf.is_some() {
        for f in new_files {
            let prev_sha_size = old_meta
                .get(f.path.as_str())
                .map(|&(sha, _, sz, _)| (sha, sz))
                .or_else(|| old_meta_ci.get(&f.path.to_lowercase()).copied());
            if let Some((old_sha, old_size)) = prev_sha_size
                && old_sha == f.sha256
                && old_size != f.size
            {
                size_warnings.push(format!(
                    "{} size changed ({} -> {}) without sha256 change!",
                    sanitize_terminal_str(&f.path),
                    old_size,
                    f.size
                ));
            }
        }
    }

    for p in &removed {
        let was_dis = old_meta.get(p.as_str()).map(|x| x.3).unwrap_or(false);
        let dis_tag = if was_dis { "  [was disabled by default]" } else { "" };
        lines.push(format!("      - {}{}", sanitize_terminal_str(p), dis_tag));
    }

    (lines, size_warnings)
}

pub fn run_sign_proposal(opts: SignProposalOptions<'_>) -> Result<(), String> {
    let raw = fs::read_to_string(&opts.input)
        .map_err(|e| format!("read {}: {e}", opts.input.display()))?;
    let prop: UnsignedReleaseProposal = serde_json::from_str(&raw)
        .map_err(|e| format!("parse {}: {e}", opts.input.display()))?;
    if prop.format != UNSIGNED_FORMAT {
        return Err(format!("unsupported proposal format '{}'", prop.format));
    }
    if prop.action != "publish" && prop.action != "unpublish" {
        return Err(format!("unsupported proposal action '{}'", prop.action));
    }
    let base_url = validate_public_base_url(&prop.base_url, opts.insecure_dev)?;
    let validated_server_override = match opts.server_override.as_deref() {
        Some(srv) => Some(validate_public_base_url(srv, opts.insecure_dev)?),
        None => None,
    };
    let effective_base_url = validated_server_override.as_deref().unwrap_or(&base_url);
    if opts.push && opts.client_jar.is_some() {
        return Err(
            "--client-jar attaches packsync-installer.jar and launcher bundles (.mrpack / prism.zip), which must be packaged into a .psbundle (omit --push, pass -o release.psbundle, and upload in /admin -> Publish Release)"
                .into(),
        );
    }
    if opts.push && validated_server_override.is_none() {
        return Err(
            "--push requires --server <url> explicitly (refusing to send push token to untrusted base_url inside .psunsigned)"
                .into(),
        );
    }
    chrono::DateTime::parse_from_rfc3339(&prop.created_at)
        .map_err(|e| format!("invalid created_at timestamp '{}': {e}", sanitize_terminal_str(&prop.created_at)))?;

    // Validate EVERY entry in BOTH index_payload and manifests before review & signing (never blind-sign!)
    if prop.index_payload.schema != 2 || prop.index_payload.revision < 1 {
        return Err("index_payload has invalid schema or revision".into());
    }
    if let Some(ref exp_str) = prop.index_payload.expires {
        let dt = chrono::DateTime::parse_from_rfc3339(exp_str)
            .map_err(|e| format!("index_payload: invalid expires timestamp '{}': {e}", sanitize_terminal_str(exp_str)))?;
        if Utc::now() > dt.with_timezone(&Utc) {
            return Err(format!("index_payload: expires timestamp '{}' is already in the past", sanitize_terminal_str(exp_str)));
        }
    }
    if let Some(ref inst_url) = prop.index_payload.installer {
        let _ = validate_https_only_url(inst_url, opts.insecure_dev)
            .map_err(|e| format!("index_payload.installer invalid: {e}"))?;
    }
    if let Some(ref sha) = prop.index_payload.installer_sha256
        && !SHA256_RE.is_match(sha)
    {
        return Err(format!("index_payload.installer_sha256 invalid: '{sha}'"));
    }
    let mut index_pack_names = HashSet::new();
    for p in &prop.index_payload.packs {
        if !is_valid_pack_name(&p.name) {
            return Err(format!("index_payload: invalid pack name '{}'", p.name));
        }
        if !index_pack_names.insert(p.name.clone()) {
            return Err(format!("index_payload: duplicate pack '{}'", p.name));
        }
        for (vn, vi) in &p.variants {
            if !is_valid_variant_name(vn) {
                return Err(format!("index_payload: invalid variant '{}/{}'", p.name, vn));
            }
            let parsed_vi = validate_https_only_url(&vi.url, opts.insecure_dev)
                .map_err(|e| format!("index_payload {}/{vn} url invalid: {e}", p.name))?;
            let expected_suffix = format!("/packs/{}/{vn}/manifest.json", p.name);
            if parsed_vi.query().is_some()
                || parsed_vi.fragment().is_some()
                || !parsed_vi.path().ends_with(&expected_suffix)
            {
                return Err(format!(
                    "index_payload {}/{vn} url invalid: must end with '{expected_suffix}' with no query or fragment",
                    p.name
                ));
            }
            if let Some(rev) = vi.revision
                && rev < 1
            {
                return Err(format!("index_payload {}/{vn} invalid revision 0", p.name));
            }
            if let Some(ref sha) = vi.manifest_sha256
                && !SHA256_RE.is_match(sha)
            {
                return Err(format!("index_payload {}/{vn} invalid manifest_sha256", p.name));
            }
            if let Some(ref mr) = vi.mrpack {
                let _ = validate_https_only_url(mr, opts.insecure_dev)
                    .map_err(|e| format!("index_payload {}/{vn} mrpack url invalid: {e}", p.name))?;
            }
            if let Some(ref sha) = vi.mrpack_sha256
                && !SHA256_RE.is_match(sha)
            {
                return Err(format!("index_payload {}/{vn} invalid mrpack_sha256", p.name));
            }
            if let Some(ref pr) = vi.prism {
                let _ = validate_https_only_url(pr, opts.insecure_dev)
                    .map_err(|e| format!("index_payload {}/{vn} prism url invalid: {e}", p.name))?;
            }
            if let Some(ref sha) = vi.prism_sha256
                && !SHA256_RE.is_match(sha)
            {
                return Err(format!("index_payload {}/{vn} invalid prism_sha256", p.name));
            }
        }
    }

    let mut seen_manifest_scopes = HashSet::new();
    for m in &prop.manifests {
        if !is_valid_pack_name(&m.pack) || !is_valid_variant_name(&m.variant) {
            return Err(format!("invalid pack/variant '{}/{}'", m.pack, m.variant));
        }
        if !seen_manifest_scopes.insert((m.pack.clone(), m.variant.clone())) {
            return Err(format!("duplicate manifest entry '{}/{}' in proposal", m.pack, m.variant));
        }
        if m.payload.pack != m.pack || m.payload.variant != m.variant || m.payload.schema != 2 {
            return Err(format!("{}/{}: invalid schema or scope", m.pack, m.variant));
        }
        if m.payload.revision < 1 {
            return Err(format!("{}/{}: revision must be >= 1", m.pack, m.variant));
        }
        if let Some(ref exp_str) = m.payload.expires {
            let dt = chrono::DateTime::parse_from_rfc3339(exp_str)
                .map_err(|e| format!("{}/{}: invalid expires timestamp '{}': {e}", m.pack, m.variant, sanitize_terminal_str(exp_str)))?;
            if Utc::now() > dt.with_timezone(&Utc) {
                return Err(format!("{}/{}: expires timestamp '{}' is already in the past", m.pack, m.variant, sanitize_terminal_str(exp_str)));
            }
        }
        // Verify manifest is consistently listed in index_payload
        let idx_v = prop
            .index_payload
            .packs
            .iter()
            .find(|p| p.name == m.pack)
            .and_then(|p| p.variants.get(&m.variant))
            .ok_or_else(|| {
                format!(
                    "inconsistent proposal: manifest '{}/{}' is not listed in index_payload",
                    m.pack, m.variant
                )
            })?;
        let total_sz: u64 = m.payload.files.iter().map(|f| f.size).sum();
        if idx_v.files != m.payload.files.len() || idx_v.bytes != total_sz {
            return Err(format!(
                "inconsistent proposal: index_payload count/bytes for {}/{} does not match manifest",
                m.pack, m.variant
            ));
        }
        if let Some(exp_rev) = idx_v.revision
            && m.payload.revision != exp_rev
        {
            return Err(format!(
                "inconsistent proposal: index_payload revision ({exp_rev}) for {}/{} does not match manifest ({})",
                m.pack, m.variant, m.payload.revision
            ));
        }
        if let Some(ref exp_sha) = idx_v.manifest_sha256 {
            let mb = serde_json::to_vec_pretty(&m.payload)
                .map_err(|e| format!("serialize {}/{}: {e}", m.pack, m.variant))?;
            let actual_sha = hex::encode(Sha256::digest(&mb));
            if !actual_sha.eq_ignore_ascii_case(exp_sha) {
                return Err(format!(
                    "inconsistent proposal: index_payload manifest_sha256 ({exp_sha}) for {}/{} does not match manifest ({actual_sha})",
                    m.pack, m.variant
                ));
            }
        }
        for f in &m.payload.files {
            check_path(&f.path).map_err(|e| format!("{}/{}: bad path '{}': {e}", m.pack, m.variant, f.path))?;
            if !SHA256_RE.is_match(&f.sha256) {
                return Err(format!("{}/{}: bad sha256 for '{}'", m.pack, m.variant, f.path));
            }
            let _ = validate_https_only_url(&f.url, opts.insecure_dev)
                .map_err(|e| format!("{}/{} file '{}': {e}", m.pack, m.variant, f.path))?;
            crate::publish::check_local_blob_url(&f.url, &f.sha256, Some(effective_base_url), None)
                .map_err(|e| format!("{}/{}: local blob URL for '{}' {e}", m.pack, m.variant, f.path))?;
            if effective_base_url != base_url {
                crate::publish::check_local_blob_url(&f.url, &f.sha256, Some(&base_url), None)
                    .map_err(|e| format!("{}/{}: local blob URL for '{}' {e}", m.pack, m.variant, f.path))?;
            }
        }
        crate::publish::validate_min_revisions(
            m.payload.min_keys_revision,
            m.payload.min_client_revision,
        )
        .map_err(|e| format!("{}/{}: {e}", m.pack, m.variant))?;
        crate::validate::check_manifest_entry_paths(
            m.payload.files.iter().map(|f| (f.path.as_str(), f.disabled)),
        )
        .map_err(|e| format!("{}/{}: {e}", m.pack, m.variant))?;
        if m.payload.files.is_empty() && !m.payload.clean.is_empty() {
            return Err(format!(
                "{}/{}: empty files list with non-empty clean",
                m.pack, m.variant
            ));
        }
        for c in &m.payload.clean {
            check_path(c).map_err(|e| format!("{}/{}: bad clean folder '{c}': {e}", m.pack, m.variant))?;
        }
    }
    for (p, v) in &prop.removed_variants {
        if !is_valid_pack_name(p) || !is_valid_variant_name(v) {
            return Err(format!("invalid removed_variant '{p}/{v}'"));
        }
        if prop.index_payload.packs.iter().find(|ip| &ip.name == p).and_then(|ip| ip.variants.get(v)).is_some() {
            return Err(format!("inconsistent proposal: removed_variant '{p}/{v}' is still in index_payload"));
        }
    }
    for p in &prop.removed_packs {
        if !is_valid_pack_name(p) {
            return Err(format!("invalid removed_pack '{p}'"));
        }
        if prop.index_payload.packs.iter().any(|ip| &ip.name == p) {
            return Err(format!("inconsistent proposal: removed_pack '{p}' is still in index_payload"));
        }
    }

    // Build fallback verification keys (used only when no dynamic VerifiedKeyset or --pub policy was loaded)
    let mut fallback_verify_keys: Vec<HybridPublicKey> = Vec::new();
    for s in &opts.signers {
        if let Ok(pk) = s.to_public()
            && !fallback_verify_keys.iter().any(|k| k.key_id == pk.key_id)
        {
            fallback_verify_keys.push(pk);
        }
    }
    let verify_live_index = |env: &crate::crypto::SignedEnvelope| -> Result<(Vec<u8>, String), String> {
        if let Some(ref policy) = opts.trusted_policy {
            policy.verify_index(env)
        } else {
            verify_envelope(env, CTX_INDEX, &fallback_verify_keys)
        }
    };
    let verify_live_manifest = |env: &crate::crypto::SignedEnvelope, pack_name: &str| -> Result<(Vec<u8>, String), String> {
        if let Some(ref policy) = opts.trusted_policy {
            policy.verify_manifest(env, pack_name)
        } else {
            verify_envelope(env, CTX_MANIFEST, &fallback_verify_keys)
        }
    };

    // Only contact an explicitly user-provided --server (never auto-beacon to untrusted prop.base_url!)
    let agent = ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(10)))
            .http_status_as_error(false)
            .max_redirects(0)
            .build(),
    );

    // Fetch & cryptographically verify live packs/index.json when --server is provided so a
    // compromised server cannot sneak installer/launcher-bundle/other-pack tampering into index_payload.
    let mut sensitive_index_change = false;
    let mut index_diff_warnings: Vec<String> = Vec::new();
    let mut live_index_404 = false;
    let live_index: Option<IndexPayload> = if let Some(srv) = validated_server_override.as_deref() {
        let idx_url = format!("{}/packs/index.json", srv.trim_end_matches('/'));
        match agent.get(&idx_url).call() {
            Ok(mut r) if r.status().as_u16() == 200 => {
                match r.body_mut().read_json::<crate::crypto::SignedEnvelope>() {
                    Ok(env) => match verify_live_index(&env) {
                        Ok((bytes, _kid)) => match serde_json::from_slice::<IndexPayload>(&bytes) {
                            Ok(parsed) => match check_known_index_revision(srv, parsed.revision) {
                                Ok(()) => {
                                    let active_scopes: HashSet<String> = parsed
                                        .packs
                                        .iter()
                                        .flat_map(|p| p.variants.keys().map(move |vn| format!("{}/{vn}", p.name)))
                                        .collect();
                                    record_known_index_state(srv, parsed.revision, &active_scopes);
                                    Some(parsed)
                                }
                                Err(rb_err) => {
                                    sensitive_index_change = true;
                                    index_diff_warnings.push(format!("LIVE INDEX ROLLBACK: {rb_err}"));
                                    None
                                }
                            },
                            Err(e) => {
                                sensitive_index_change = true;
                                index_diff_warnings.push(format!(
                                    "live packs/index.json JSON parse failed ({e}); cannot verify untouched index entries"
                                ));
                                None
                            }
                        },
                        Err(e) => {
                            sensitive_index_change = true;
                            index_diff_warnings.push(format!(
                                "live packs/index.json signature NOT verified ({e}); run `packsync-srv trust init --server <url> --root-keys packsync-root.json` (or pass --root-keys) to verify"
                            ));
                            None
                        }
                    },
                    Err(e) => {
                        sensitive_index_change = true;
                        index_diff_warnings.push(format!(
                            "live packs/index.json envelope parse failed ({e})"
                        ));
                        None
                    }
                }
            }
            Ok(r) if r.status().as_u16() == 404 => {
                live_index_404 = true;
                None
            }
            Ok(r) => {
                sensitive_index_change = true;
                index_diff_warnings.push(format!(
                    "live packs/index.json returned HTTP {}; cannot verify untouched index entries",
                    r.status().as_u16()
                ));
                None
            }
            Err(e) => {
                sensitive_index_change = true;
                index_diff_warnings.push(format!(
                    "could not fetch live packs/index.json ({e}); cannot verify untouched index entries"
                ));
                None
            }
        }
    } else {
        None
    };

    let url_origin = |raw: &str| -> Option<(String, String, Option<u16>)> {
        let u = url::Url::parse(raw).ok()?;
        Some((
            u.scheme().to_ascii_lowercase(),
            u.host_str()?.to_ascii_lowercase(),
            u.port_or_known_default(),
        ))
    };
    let expected_origin = url_origin(validated_server_override.as_deref().unwrap_or(&base_url));
    let mut check_index_url_origin = |label: &str, raw: &str| {
        if let (Some(exp), Some(got)) = (&expected_origin, url_origin(raw))
            && got != *exp
        {
            sensitive_index_change = true;
            index_diff_warnings.push(format!(
                "INDEX URL ORIGIN MISMATCH ({label}): {} does not match expected server origin",
                sanitize_terminal_str(raw)
            ));
        }
    };
    if let Some(ref inst) = prop.index_payload.installer {
        check_index_url_origin("installer", inst);
    }
    for p in &prop.index_payload.packs {
        for (vn, vi) in &p.variants {
            check_index_url_origin(&format!("{}/{vn} manifest", p.name), &vi.url);
            if let Some(ref mr) = vi.mrpack {
                check_index_url_origin(&format!("{}/{vn} mrpack", p.name), mr);
            }
            if let Some(ref pr) = vi.prism {
                check_index_url_origin(&format!("{}/{vn} prism", p.name), pr);
            }
        }
    }

    let touched_packs: HashSet<&str> = prop.manifests.iter().map(|m| m.pack.as_str()).collect();
    let removed_packs: HashSet<&str> = prop.removed_packs.iter().map(String::as_str).collect();

    if let Some(ref live) = live_index {
        if prop.index_payload.revision != live.revision + 1 {
            sensitive_index_change = true;
            index_diff_warnings.push(format!(
                "INDEX REVISION MISMATCH: live index is rev {}, but proposal claims rev {} (expected {})",
                live.revision,
                prop.index_payload.revision,
                live.revision + 1,
            ));
        }
        if prop.index_payload.installer != live.installer
            || prop.index_payload.installer_sha256 != live.installer_sha256
        {
            sensitive_index_change = true;
            index_diff_warnings.push(format!(
                "INSTALLER CHANGED: live={} (sha256={}) -> proposal={} (sha256={})",
                sanitize_terminal_str(live.installer.as_deref().unwrap_or("(none)")),
                sanitize_terminal_str(live.installer_sha256.as_deref().unwrap_or("(none)")),
                sanitize_terminal_str(prop.index_payload.installer.as_deref().unwrap_or("(none)")),
                sanitize_terminal_str(prop.index_payload.installer_sha256.as_deref().unwrap_or("(none)")),
            ));
        }

        let live_by_name: HashMap<&str, &IndexPackInfo> =
            live.packs.iter().map(|p| (p.name.as_str(), p)).collect();
        let prop_by_name: HashMap<&str, &IndexPackInfo> = prop
            .index_payload
            .packs
            .iter()
            .map(|p| (p.name.as_str(), p))
            .collect();

        for (pname, live_p) in &live_by_name {
            match prop_by_name.get(pname) {
                None => {
                    if !removed_packs.contains(pname) {
                        sensitive_index_change = true;
                        index_diff_warnings.push(format!(
                            "UNLISTED PACK DROPPED FROM INDEX: '{}' was in live index.json but omitted from proposal without being in removed_packs",
                            sanitize_terminal_str(pname)
                        ));
                    }
                }
                Some(prop_p) => {
                    if !touched_packs.contains(pname) {
                        let live_val = serde_json::to_value(live_p).ok();
                        let prop_val = serde_json::to_value(prop_p).ok();
                        if live_val != prop_val {
                            sensitive_index_change = true;
                            index_diff_warnings.push(format!(
                                "UNTOUCHED PACK MODIFIED IN INDEX: '{}' has no manifest in this proposal, yet its index.json entry changed!",
                                sanitize_terminal_str(pname)
                            ));
                        }
                    } else {
                        for (vn, prop_vi) in &prop_p.variants {
                            let live_vi = live_p.variants.get(vn);
                            if live_vi.and_then(|v| v.mrpack.as_ref()) != prop_vi.mrpack.as_ref()
                                || live_vi.and_then(|v| v.mrpack_sha256.as_ref())
                                    != prop_vi.mrpack_sha256.as_ref()
                            {
                                if prop_vi.mrpack.is_some() || prop_vi.mrpack_sha256.is_some() {
                                    sensitive_index_change = true;
                                }
                                index_diff_warnings.push(format!(
                                    "LAUNCHER BUNDLE CHANGED ({}/{} mrpack): url={} sha256={}",
                                    sanitize_terminal_str(pname),
                                    sanitize_terminal_str(vn),
                                    sanitize_terminal_str(prop_vi.mrpack.as_deref().unwrap_or("(none)")),
                                    sanitize_terminal_str(prop_vi.mrpack_sha256.as_deref().unwrap_or("(none)")),
                                ));
                            }
                            if live_vi.and_then(|v| v.prism.as_ref()) != prop_vi.prism.as_ref()
                                || live_vi.and_then(|v| v.prism_sha256.as_ref())
                                    != prop_vi.prism_sha256.as_ref()
                            {
                                if prop_vi.prism.is_some() || prop_vi.prism_sha256.is_some() {
                                    sensitive_index_change = true;
                                }
                                index_diff_warnings.push(format!(
                                    "LAUNCHER BUNDLE CHANGED ({}/{} prism): url={} sha256={}",
                                    sanitize_terminal_str(pname),
                                    sanitize_terminal_str(vn),
                                    sanitize_terminal_str(prop_vi.prism.as_deref().unwrap_or("(none)")),
                                    sanitize_terminal_str(prop_vi.prism_sha256.as_deref().unwrap_or("(none)")),
                                ));
                            }
                        }
                    }
                }
            }
        }
        for (pname, prop_p) in &prop_by_name {
            if !live_by_name.contains_key(pname) {
                if !touched_packs.contains(pname) {
                    sensitive_index_change = true;
                    index_diff_warnings.push(format!(
                        "UNLISTED PACK ADDED TO INDEX: '{}' is in index_payload without a manifest in this proposal",
                        sanitize_terminal_str(pname)
                    ));
                } else {
                    for (vn, prop_vi) in &prop_p.variants {
                        if prop_vi.mrpack.is_some() || prop_vi.mrpack_sha256.is_some() {
                            sensitive_index_change = true;
                            index_diff_warnings.push(format!(
                                "LAUNCHER BUNDLE CHANGED ({}/{} mrpack): url={} sha256={}",
                                sanitize_terminal_str(pname),
                                sanitize_terminal_str(vn),
                                sanitize_terminal_str(prop_vi.mrpack.as_deref().unwrap_or("(none)")),
                                sanitize_terminal_str(prop_vi.mrpack_sha256.as_deref().unwrap_or("(none)")),
                            ));
                        }
                        if prop_vi.prism.is_some() || prop_vi.prism_sha256.is_some() {
                            sensitive_index_change = true;
                            index_diff_warnings.push(format!(
                                "LAUNCHER BUNDLE CHANGED ({}/{} prism): url={} sha256={}",
                                sanitize_terminal_str(pname),
                                sanitize_terminal_str(vn),
                                sanitize_terminal_str(prop_vi.prism.as_deref().unwrap_or("(none)")),
                                sanitize_terminal_str(prop_vi.prism_sha256.as_deref().unwrap_or("(none)")),
                            ));
                        }
                    }
                }
            }
        }
    } else if live_index_404 {
        if let Some(srv) = validated_server_override.as_deref() {
            let prev_known = known_index_revision(srv);
            if prev_known > 0 {
                sensitive_index_change = true;
                index_diff_warnings.push(format!(
                    "LIVE INDEX MISSING (HTTP 404): server returned 404 for packs/index.json, but this workstation previously verified revision {prev_known} (possible rollback/drop attack)"
                ));
            }
        }
        if prop.index_payload.revision > 1 {
            sensitive_index_change = true;
            index_diff_warnings.push(format!(
                "LIVE INDEX MISSING (HTTP 404): server returned 404 for packs/index.json, but proposal claims revision {} (cannot verify untouched index entries)",
                prop.index_payload.revision
            ));
        }
        if prop.index_payload.installer.is_some() || prop.index_payload.installer_sha256.is_some() {
            sensitive_index_change = true;
            index_diff_warnings.push(format!(
                "INSTALLER SET WITH NO LIVE INDEX: url={} sha256={}",
                sanitize_terminal_str(prop.index_payload.installer.as_deref().unwrap_or("(none)")),
                sanitize_terminal_str(prop.index_payload.installer_sha256.as_deref().unwrap_or("(none)")),
            ));
        }
        for p in &prop.index_payload.packs {
            if !touched_packs.contains(p.name.as_str()) {
                sensitive_index_change = true;
                index_diff_warnings.push(format!(
                    "UNLISTED PACK IN INDEX WITH NO LIVE INDEX: '{}' has no manifest in this proposal",
                    sanitize_terminal_str(&p.name)
                ));
            }
            for (vn, vi) in &p.variants {
                if vi.mrpack.is_some() || vi.mrpack_sha256.is_some() {
                    sensitive_index_change = true;
                    index_diff_warnings.push(format!(
                        "LAUNCHER BUNDLE SET WITH NO LIVE INDEX ({}/{} mrpack): url={} sha256={}",
                        sanitize_terminal_str(&p.name),
                        sanitize_terminal_str(vn),
                        sanitize_terminal_str(vi.mrpack.as_deref().unwrap_or("(none)")),
                        sanitize_terminal_str(vi.mrpack_sha256.as_deref().unwrap_or("(none)")),
                    ));
                }
                if vi.prism.is_some() || vi.prism_sha256.is_some() {
                    sensitive_index_change = true;
                    index_diff_warnings.push(format!(
                        "LAUNCHER BUNDLE SET WITH NO LIVE INDEX ({}/{} prism): url={} sha256={}",
                        sanitize_terminal_str(&p.name),
                        sanitize_terminal_str(vn),
                        sanitize_terminal_str(vi.prism.as_deref().unwrap_or("(none)")),
                        sanitize_terminal_str(vi.prism_sha256.as_deref().unwrap_or("(none)")),
                    ));
                }
            }
        }
    }

    // Print transparent human-readable review (sanitized against terminal escape & BiDi injection!)
    println!("============================================================");
    println!("UNSIGNED RELEASE REVIEW ({})", sanitize_terminal_str(&opts.input.display().to_string()));
    println!("  Action:      {}", sanitize_terminal_str(&prop.action));
    println!(
        "  Created by:  {} at {}",
        sanitize_terminal_str(&prop.created_by),
        sanitize_terminal_str(&prop.created_at)
    );
    println!("  Base URL:    {}", sanitize_terminal_str(&base_url));
    if let Some(ref srv) = validated_server_override {
        println!("  Push Server: {}", sanitize_terminal_str(srv));
        let same_base = match (
            url::Url::parse(srv.trim_end_matches('/')),
            url::Url::parse(base_url.trim_end_matches('/')),
        ) {
            (Ok(a), Ok(b)) => a == b,
            _ => srv.trim_end_matches('/') == base_url.trim_end_matches('/'),
        };
        if !same_base {
            sensitive_index_change = true;
            index_diff_warnings.push(format!(
                "PROPOSAL BASE URL MISMATCH: proposal base_url '{}' differs from --server '{}'",
                sanitize_terminal_str(&base_url),
                sanitize_terminal_str(srv),
            ));
        }
    } else {
        println!("  Live diff:   (pass --server <url> to verify & diff against live index.json and manifests)");
    }
    println!(
        "  Index rev:   {}{}",
        prop.index_payload.revision,
        live_index
            .as_ref()
            .map(|l| format!(" (live rev {})", l.revision))
            .unwrap_or_default()
    );
    if let Some(ref exp) = prop.index_payload.expires {
        println!("  Index exp:   {}", sanitize_terminal_str(exp));
    }
    println!(
        "  Installer:   {}",
        sanitize_terminal_str(
            prop.index_payload
                .installer
                .as_deref()
                .unwrap_or("(none)")
        )
    );
    if let Some(ref isha) = prop.index_payload.installer_sha256 {
        println!("  Inst SHA256: {isha}");
    }
    if let Some(ref jar) = opts.client_jar {
        println!(
            "  Client JAR:  {} (will build & sign packsync-installer.jar + .mrpack / prism.zip into .psbundle)",
            sanitize_terminal_str(&jar.display().to_string())
        );
    }
    if prop.index_payload.packs.is_empty() {
        println!("  Index packs: (none)");
    } else {
        println!("  Index packs ({}):", prop.index_payload.packs.len());
        for p in &prop.index_payload.packs {
            println!(
                "    * {} (mc: {}, loader: {})",
                sanitize_terminal_str(&p.name),
                sanitize_terminal_str(p.minecraft.as_deref().unwrap_or("-")),
                sanitize_terminal_str(p.loader.as_deref().unwrap_or("-")),
            );
            if let Some(ref desc) = p.description
                && !desc.trim().is_empty()
            {
                println!("        desc: {}", sanitize_terminal_str(desc));
            }
            for (vn, vi) in &p.variants {
                println!(
                    "        - {} ({} files, {} bytes) -> {}",
                    sanitize_terminal_str(vn),
                    vi.files,
                    vi.bytes,
                    sanitize_terminal_str(&vi.url),
                );
                if let Some(ref mr) = vi.mrpack {
                    println!(
                        "            mrpack: {} (sha256:{})",
                        sanitize_terminal_str(mr),
                        sanitize_terminal_str(vi.mrpack_sha256.as_deref().unwrap_or("none")),
                    );
                }
                if let Some(ref pr) = vi.prism {
                    println!(
                        "            prism:  {} (sha256:{})",
                        sanitize_terminal_str(pr),
                        sanitize_terminal_str(vi.prism_sha256.as_deref().unwrap_or("none")),
                    );
                }
            }
        }
    }
    for w in &index_diff_warnings {
        eprintln!("  WARNING: {w}");
    }
    println!(
        "  Signing key: {}",
        opts.signers
            .iter()
            .map(|s| format!(
                "{} ({})",
                sanitize_terminal_str(s.label.as_deref().unwrap_or("unlabeled")),
                &s.key_id[..12]
            ))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("------------------------------------------------------------");

    let mut live_mf_cache: HashMap<(String, String), Option<ManifestPayload>> = HashMap::new();
    let mut pack_live_pins_cache: HashMap<String, (Option<u64>, Option<u64>, bool)> = HashMap::new();

    for m in &prop.manifests {
        let (modrinth_cnt, local_cnt, other_hosts) =
            classify_manifest_file_hosts(&m.payload.files, effective_base_url);
        // Fetch existing live manifest from explicit --server and VERIFY its Ed25519+ML-DSA-87 signature,
        // workstation anti-rollback high-water mark, and consistency with live packs/index.json before diffing.
        let live_idx_variant = live_index
            .as_ref()
            .and_then(|li| li.packs.iter().find(|p| p.name == m.pack))
            .and_then(|p| p.variants.get(&m.variant));
        let mut mf_warnings: Vec<String> = Vec::new();
        let old_mf: Option<ManifestPayload> = if let Some(srv) = validated_server_override.as_deref() {
            let live_url = format!(
                "{}/packs/{}/{}/manifest.json",
                srv.trim_end_matches('/'),
                m.pack,
                m.variant
            );
            match agent.get(&live_url).call() {
                Ok(mut r) if r.status().as_u16() == 200 => {
                    match r.body_mut().read_json::<crate::crypto::SignedEnvelope>() {
                        Ok(env) => match verify_live_manifest(&env, &m.pack) {
                            Ok((bytes, _kid)) => match serde_json::from_slice::<ManifestPayload>(&bytes) {
                                Ok(parsed) => {
                                    if parsed.pack != m.pack || parsed.variant != m.variant {
                                        sensitive_index_change = true;
                                        mf_warnings.push("live manifest scope mismatch — showing ALL files instead of diff".into());
                                        None
                                    } else if let Err(rb_err) = check_known_manifest_revision(srv, &m.pack, &m.variant, parsed.revision) {
                                        sensitive_index_change = true;
                                        mf_warnings.push(format!("LIVE MANIFEST ROLLBACK: {rb_err} — showing ALL files instead of diff"));
                                        None
                                    } else {
                                        let live_bytes: u64 = parsed.files.iter().map(|f| f.size).sum();
                                        let live_sha = hex::encode(Sha256::digest(&bytes));
                                        let idx_mismatch = live_idx_variant.map(|vi| {
                                            vi.files != parsed.files.len()
                                                || vi.bytes != live_bytes
                                                || vi.revision.map(|r| r != parsed.revision).unwrap_or(false)
                                                || vi.manifest_sha256.as_deref().map(|s| !s.eq_ignore_ascii_case(&live_sha)).unwrap_or(false)
                                        }).unwrap_or(false);
                                        if idx_mismatch {
                                            sensitive_index_change = true;
                                            let vi = live_idx_variant.unwrap();
                                            mf_warnings.push(format!(
                                                "LIVE MANIFEST INCONSISTENT WITH LIVE INDEX: live manifest rev {} has {} files / {} bytes,                                                  but live index.json declares {} files / {} bytes — possible diff-hiding rollback; showing ALL files",
                                                parsed.revision, parsed.files.len(), live_bytes, vi.files, vi.bytes
                                            ));
                                            None
                                        } else {
                                            record_known_manifest_revision(srv, &m.pack, &m.variant, parsed.revision);
                                            if m.payload.revision != parsed.revision + 1 {
                                                sensitive_index_change = true;
                                                mf_warnings.push(format!(
                                                    "MANIFEST REVISION MISMATCH: live manifest is rev {}, but proposal claims rev {} (expected {})",
                                                    parsed.revision, m.payload.revision, parsed.revision + 1
                                                ));
                                            }
                                            Some(parsed)
                                        }
                                    }
                                }
                                Err(e) => {
                                    sensitive_index_change = true;
                                    mf_warnings.push(format!("live manifest JSON parse failed ({e}) — showing ALL files"));
                                    None
                                }
                            },
                            Err(e) => {
                                sensitive_index_change = true;
                                mf_warnings.push(format!("live manifest signature NOT verified ({e}); pass --pub to verify — showing ALL files"));
                                None
                            }
                        },
                        Err(e) => {
                            sensitive_index_change = true;
                            mf_warnings.push(format!("live manifest envelope parse failed ({e}) — showing ALL files"));
                            None
                        }
                    }
                }
                Ok(r) if r.status().as_u16() == 404 => {
                    let prev_known_mf = known_manifest_revision(srv, &m.pack, &m.variant);
                    if live_idx_variant.is_some() {
                        sensitive_index_change = true;
                        mf_warnings.push(format!(
                            "LIVE MANIFEST MISSING (HTTP 404): {}/{} is listed in live index.json but returned 404 — showing ALL files",
                            sanitize_terminal_str(&m.pack), sanitize_terminal_str(&m.variant)
                        ));
                    } else if prev_known_mf > 0 {
                        sensitive_index_change = true;
                        mf_warnings.push(format!(
                            "LIVE MANIFEST MISSING (HTTP 404): {}/{} returned 404, but this workstation previously verified revision {prev_known_mf} — showing ALL files",
                            sanitize_terminal_str(&m.pack), sanitize_terminal_str(&m.variant)
                        ));
                    } else if m.payload.revision > 1 {
                        sensitive_index_change = true;
                        mf_warnings.push(format!(
                            "MANIFEST REVISION MISMATCH: new variant {}/{} returned 404 but proposal claims rev {} (expected 1)",
                            sanitize_terminal_str(&m.pack), sanitize_terminal_str(&m.variant), m.payload.revision
                        ));
                    }
                    None
                }
                Ok(r) => {
                    let prev_known_mf = known_manifest_revision(srv, &m.pack, &m.variant);
                    if live_idx_variant.is_some() || prev_known_mf > 0 || m.payload.revision > 1 {
                        sensitive_index_change = true;
                        mf_warnings.push(format!(
                            "live manifest returned HTTP {} — showing ALL files",
                            r.status().as_u16()
                        ));
                    }
                    None
                }
                Err(e) => {
                    let prev_known_mf = known_manifest_revision(srv, &m.pack, &m.variant);
                    if live_idx_variant.is_some() || prev_known_mf > 0 || m.payload.revision > 1 {
                        sensitive_index_change = true;
                        mf_warnings.push(format!("could not fetch live manifest ({e}) — showing ALL files"));
                    }
                    None
                }
            }
        } else {
            None
        };
        if validated_server_override.is_some() {
            live_mf_cache.insert((m.pack.clone(), m.variant.clone()), old_mf.clone());
        }

        let rev_label = match old_mf.as_ref() {
            Some(prev) => format!("rev {} -> rev {}", prev.revision, m.payload.revision),
            None => format!("-> rev {}", m.payload.revision),
        };
        println!(
            "  {}/{} {} ({} files: {} Modrinth CDN, {} server blobs{})",
            sanitize_terminal_str(&m.pack),
            sanitize_terminal_str(&m.variant),
            rev_label,
            m.payload.files.len(),
            modrinth_cnt,
            local_cnt,
            if other_hosts.is_empty() {
                String::new()
            } else {
                format!(", OTHER HOSTS: {:?}", other_hosts)
            }
        );
        let clean_display: Vec<String> = m.payload.clean.iter().map(|c| sanitize_terminal_str(c)).collect();
        let mut pin_bits = Vec::new();
        if let Some(mk) = m.payload.min_keys_revision {
            pin_bits.push(format!("Min Keys Rev: {mk}"));
        }
        if let Some(mc) = m.payload.min_client_revision {
            pin_bits.push(format!("Min Client Rev: {mc}"));
        }
        let pin_suffix = if pin_bits.is_empty() {
            String::new()
        } else {
            format!(" | {}", pin_bits.join(" | "))
        };
        println!(
            "    Clean: [{}] | Expires: {}{}",
            clean_display.join(", "),
            sanitize_terminal_str(m.payload.expires.as_deref().unwrap_or("(none)")),
            pin_suffix
        );
        if let Some(ref prev) = old_mf {
            if prev.clean != m.payload.clean {
                let old_clean: Vec<String> = prev.clean.iter().map(|c| sanitize_terminal_str(c)).collect();
                println!(
                    "    CLEAN FOLDERS CHANGED: [{}] -> [{}]",
                    old_clean.join(", "),
                    clean_display.join(", ")
                );
            }
            if prev.min_keys_revision != m.payload.min_keys_revision {
                let old_disp = prev.min_keys_revision.map_or_else(|| "(none)".to_string(), |v| v.to_string());
                let new_disp = m.payload.min_keys_revision.map_or_else(|| "(none)".to_string(), |v| v.to_string());
                println!("    MIN KEYS REVISION CHANGED: {old_disp} -> {new_disp}");
                if let Some(old_v) = prev.min_keys_revision
                    && m.payload.min_keys_revision.is_none_or(|new_v| new_v < old_v)
                {
                    sensitive_index_change = true;
                    mf_warnings.push(format!(
                        "MIN KEYS REVISION LOWERED/REMOVED ({old_v} -> {new_disp}) — freeze-defense pin weakened!"
                    ));
                }
            }
            if prev.min_client_revision != m.payload.min_client_revision {
                let old_disp = prev.min_client_revision.map_or_else(|| "(none)".to_string(), |v| v.to_string());
                let new_disp = m.payload.min_client_revision.map_or_else(|| "(none)".to_string(), |v| v.to_string());
                println!("    MIN CLIENT REVISION CHANGED: {old_disp} -> {new_disp}");
                if let Some(old_v) = prev.min_client_revision
                    && m.payload.min_client_revision.is_none_or(|new_v| new_v < old_v)
                {
                    sensitive_index_change = true;
                    mf_warnings.push(format!(
                        "MIN CLIENT REVISION LOWERED/REMOVED ({old_v} -> {new_disp}) — freeze-defense pin weakened!"
                    ));
                }
            }
        } else if let (Some(srv), Some(li)) = (validated_server_override.as_deref(), live_index.as_ref())
            && let Some(live_p) = li.packs.iter().find(|p| p.name == m.pack)
            && !live_p.variants.is_empty()
        {
            let (pack_keys, pack_client, any_unverified) =
                if let Some(&cached) = pack_live_pins_cache.get(&m.pack) {
                    cached
                } else {
                    let mut max_keys: Option<u64> = None;
                    let mut max_client: Option<u64> = None;
                    let mut unverified = false;
                    for (existing_vn, existing_vi) in &live_p.variants {
                        let fetched = if let Some(cached_mf) =
                            live_mf_cache.get(&(m.pack.clone(), existing_vn.clone()))
                        {
                            cached_mf.clone()
                        } else {
                            let url = format!(
                                "{}/packs/{}/{}/manifest.json",
                                srv.trim_end_matches('/'),
                                m.pack,
                                existing_vn
                            );
                            let res_mf = match agent.get(&url).call() {
                                Ok(mut r) if r.status().as_u16() == 200 => {
                                    match r.body_mut().read_json::<crate::crypto::SignedEnvelope>() {
                                        Ok(env) => match verify_live_manifest(&env, &m.pack) {
                                            Ok((bytes, _)) => match serde_json::from_slice::<ManifestPayload>(&bytes) {
                                                Ok(parsed)
                                                    if parsed.pack == m.pack
                                                        && parsed.variant == *existing_vn =>
                                                {
                                                    let live_bytes: u64 = parsed.files.iter().map(|f| f.size).sum();
                                                    let live_sha = hex::encode(Sha256::digest(&bytes));
                                                    let idx_mismatch = existing_vi.files != parsed.files.len()
                                                        || existing_vi.bytes != live_bytes
                                                        || existing_vi.revision.map(|r| r != parsed.revision).unwrap_or(false)
                                                        || existing_vi
                                                            .manifest_sha256
                                                            .as_deref()
                                                            .map(|s| !s.eq_ignore_ascii_case(&live_sha))
                                                            .unwrap_or(false);
                                                    if check_known_manifest_revision(
                                                        srv,
                                                        &m.pack,
                                                        existing_vn,
                                                        parsed.revision,
                                                    )
                                                    .is_err()
                                                        || idx_mismatch
                                                    {
                                                        unverified = true;
                                                        None
                                                    } else {
                                                        record_known_manifest_revision(
                                                            srv,
                                                            &m.pack,
                                                            existing_vn,
                                                            parsed.revision,
                                                        );
                                                        Some(parsed)
                                                    }
                                                }
                                                _ => {
                                                    unverified = true;
                                                    None
                                                }
                                            },
                                            Err(_) => {
                                                unverified = true;
                                                None
                                            }
                                        },
                                        Err(_) => {
                                            unverified = true;
                                            None
                                        }
                                    }
                                }
                                _ => {
                                    unverified = true;
                                    None
                                }
                            };
                            live_mf_cache.insert((m.pack.clone(), existing_vn.clone()), res_mf.clone());
                            res_mf
                        };
                        if let Some(parsed) = fetched {
                            if let Some(rk) = parsed.min_keys_revision.filter(|&v| v >= 1) {
                                max_keys = Some(max_keys.map_or(rk, |cur| cur.max(rk)));
                            }
                            if let Some(rc) = parsed.min_client_revision.filter(|&v| v >= 1) {
                                max_client = Some(max_client.map_or(rc, |cur| cur.max(rc)));
                            }
                        } else {
                            unverified = true;
                        }
                    }
                    let tup = (max_keys, max_client, unverified);
                    pack_live_pins_cache.insert(m.pack.clone(), tup);
                    tup
                };
            if any_unverified {
                sensitive_index_change = true;
                mf_warnings.push(format!(
                    "could not verify all existing live variants of '{}' to confirm pack-wide freeze-defense pins",
                    sanitize_terminal_str(&m.pack)
                ));
            }
            if let Some(old_v) = pack_keys
                && m.payload.min_keys_revision.is_none_or(|new_v| new_v < old_v)
            {
                let new_disp = m.payload.min_keys_revision.map_or_else(|| "(none)".to_string(), |v| v.to_string());
                println!("    MIN KEYS REVISION CHANGED (vs pack live pin): {old_v} -> {new_disp}");
                sensitive_index_change = true;
                mf_warnings.push(format!(
                    "MIN KEYS REVISION LOWERED/REMOVED ({old_v} -> {new_disp}) — freeze-defense pin weakened!"
                ));
            }
            if let Some(old_v) = pack_client
                && m.payload.min_client_revision.is_none_or(|new_v| new_v < old_v)
            {
                let new_disp = m.payload.min_client_revision.map_or_else(|| "(none)".to_string(), |v| v.to_string());
                println!("    MIN CLIENT REVISION CHANGED (vs pack live pin): {old_v} -> {new_disp}");
                sensitive_index_change = true;
                mf_warnings.push(format!(
                    "MIN CLIENT REVISION LOWERED/REMOVED ({old_v} -> {new_disp}) — freeze-defense pin weakened!"
                ));
            }
        }
        if m.payload.files.iter().any(|f| f.disabled) && m.payload.min_client_revision.is_none() {
            mf_warnings.push(
                "manifest contains disabled-by-default mods (requires packsync-core v2.3.0+); older clients will install them enabled unless min_client_revision is set or clients self-update first"
                    .to_string(),
            );
        }
        for w in &mf_warnings {
            eprintln!("    WARNING: {w}");
        }
        let (diff_lines, size_tamper_warnings) =
            format_sign_proposal_file_diffs(old_mf.as_ref(), &m.payload.files);
        for line in &diff_lines {
            println!("{line}");
        }
        for w in &size_tamper_warnings {
            sensitive_index_change = true;
            eprintln!("    WARNING: {w}");
        }
    }
    if !prop.removed_variants.is_empty() {
        let rv: Vec<String> = prop
            .removed_variants
            .iter()
            .map(|(p, v)| format!("{}/{}", sanitize_terminal_str(p), sanitize_terminal_str(v)))
            .collect();
        println!("  Removed variants: {}", rv.join(", "));
    }
    if !prop.removed_packs.is_empty() {
        let rp: Vec<String> = prop
            .removed_packs
            .iter()
            .map(|p| sanitize_terminal_str(p))
            .collect();
        println!("  Removed packs: {}", rp.join(", "));
    }
    println!("============================================================");

    if opts.yes && validated_server_override.is_none() && !opts.allow_index_changes {
        return Err(
            "refusing to auto-sign (--yes) without --server <url> to verify untouched packs/index.json entries; pass --server <url> --pub <keys>, run interactively, or pass --allow-index-changes"
                .into(),
        );
    }
    if sensitive_index_change && opts.yes && !opts.allow_index_changes {
        return Err(
            "refusing to auto-sign (--yes) because sensitive/unlisted packs/index.json changes were detected; review warnings above and re-run interactively or pass --allow-index-changes"
                .into(),
        );
    }

    if !opts.yes {
        print!("Sign this release with Ed25519 + ML-DSA-87? [y/N]: ");
        io::stdout().flush().ok();
        let mut ans = String::new();
        io::stdin()
            .read_line(&mut ans)
            .map_err(|e| format!("read confirmation: {e}"))?;
        let a = ans.trim().to_ascii_lowercase();
        if a != "y" && a != "yes" {
            return Err("Signing cancelled by user".into());
        }
    }

    // If --client-jar was passed, generate packsync-installer.jar + per-variant .mrpack / prism.zip
    // and embed their SHA-256 hashes into index_payload BEFORE signing!
    let mut index_payload_final = prop.index_payload;
    let aux_tmp = if opts.client_jar.is_some() {
        Some(tempfile::tempdir().map_err(|e| format!("tempdir: {e}"))?)
    } else {
        None
    };
    let mut aux_files: Vec<(String, PathBuf)> = Vec::new();
    if let (Some(jar), Some(tdir)) = (&opts.client_jar, &aux_tmp) {
        let inst_path = tdir.path().join("packsync-installer.jar");
        crate::packages::write_installer_jar(&inst_path, jar, &base_url)?;
        let (inst_sha, _) = crate::storage::sha256_file(&inst_path)?;
        index_payload_final.installer = Some(format!("{base_url}/packsync-installer.jar"));
        index_payload_final.installer_sha256 = Some(inst_sha);
        aux_files.push(("packsync-installer.jar".to_string(), inst_path));

        for m in &prop.manifests {
            if let Some(pinfo) = index_payload_final.packs.iter_mut().find(|p| p.name == m.pack) {
                let pack_cfg = crate::validate::PackConfig {
                    name: pinfo.name.clone(),
                    minecraft: pinfo.minecraft.clone(),
                    loader: pinfo.loader.clone(),
                    description: pinfo.description.clone(),
                    include: vec![],
                    clean: None,
                    variants: None,
                    modrinth: false,
                    urls: BTreeMap::new(),
                    expires_days: None,
                    min_keys_revision: None,
                    min_client_revision: None,
                };
                let (deps_opt, deps_warn) = crate::packages::mrpack_dependencies(&pack_cfg);
                if let Some(w) = deps_warn {
                    eprintln!("  WARNING ({}/{}): {w}", m.pack, m.variant);
                }
                if let (Some(deps), Some(vi)) = (deps_opt, pinfo.variants.get_mut(&m.variant)) {
                    let murl = vi.url.clone();
                    let mr = tdir.path().join(format!("{}-{}.mrpack", m.pack, m.variant));
                    crate::packages::write_mrpack(
                        &mr,
                        &m.pack,
                        &m.variant,
                        &deps,
                        jar,
                        &murl,
                        &format!("{}-r{}", m.variant, m.payload.revision),
                    )?;
                    let (mr_sha, _) = crate::storage::sha256_file(&mr)?;
                    vi.mrpack = Some(format!("{base_url}/packs/{}/{}/pack.mrpack", m.pack, m.variant));
                    vi.mrpack_sha256 = Some(mr_sha);
                    aux_files.push((format!("packs/{}/{}/pack.mrpack", m.pack, m.variant), mr));

                    let pr = tdir.path().join(format!("{}-{}-prism.zip", m.pack, m.variant));
                    crate::packages::write_prism_zip(&pr, &m.pack, &m.variant, &deps, jar, &murl)?;
                    let (pr_sha, _) = crate::storage::sha256_file(&pr)?;
                    vi.prism = Some(format!("{base_url}/packs/{}/{}/prism.zip", m.pack, m.variant));
                    vi.prism_sha256 = Some(pr_sha);
                    aux_files.push((format!("packs/{}/{}/prism.zip", m.pack, m.variant), pr));
                }
            }
        }
    }

    // Sign index & every manifest offline!
    let idx_bytes = serde_json::to_vec_pretty(&index_payload_final)
        .map_err(|e| format!("serialize index: {e}"))?;
    let idx_env = sign_envelope(&idx_bytes, CTX_INDEX, &opts.signers)?;

    let mut signed_manifests = Vec::with_capacity(prop.manifests.len());
    for m in &prop.manifests {
        let mb = serde_json::to_vec_pretty(&m.payload)
            .map_err(|e| format!("serialize {}/{}: {e}", m.pack, m.variant))?;
        let env = sign_envelope(&mb, CTX_MANIFEST, &opts.signers)?;
        signed_manifests.push((m.pack.clone(), m.variant.clone(), env));
    }

    if opts.push {
        let tok = opts
            .token
            .as_deref()
            .ok_or_else(|| "--push requires --token or --token-env".to_string())?;
        let commit = PublishCommitRequest {
            action: prop.action.clone(),
            index_envelope: idx_env,
            manifests: signed_manifests
                .into_iter()
                .map(|(pack, variant, envelope)| SignedManifestCommit {
                    pack,
                    variant,
                    envelope,
                })
                .collect(),
            removed_variants: prop.removed_variants,
            removed_packs: prop.removed_packs,
        };
        let target_server = validated_server_override
            .as_deref()
            .ok_or_else(|| "--push requires --server <url> explicitly".to_string())?;
        let commit_url = format!("{}/api/admin/publish", target_server.trim_end_matches('/'));
        let mut resp = agent
            .post(&commit_url)
            .header("Authorization", &format!("Bearer {tok}"))
            .send_json(&commit)
            .map_err(|e| format!("POST {commit_url}: {e}"))?;
        let status = resp.status().as_u16();
        let body = resp.body_mut().read_to_string().unwrap_or_default();
        if status != 200 {
            return Err(format!("push failed (HTTP {status}): {body}"));
        }
        println!("SIGNED & PUBLISHED OK: {body}");
        return Ok(());
    }

    let out_path = opts.out_bundle.unwrap_or_else(|| {
        let stem = opts
            .input
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("release");
        opts.input.with_file_name(format!("{stem}.psbundle"))
    });
    let meta = BundleMeta {
        format: BUNDLE_FORMAT.to_string(),
        action: prop.action,
        base_url,
        created_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        removed_variants: prop.removed_variants,
        removed_packs: prop.removed_packs,
    };
    let mut zw = ZipWriter::new(
        File::create(&out_path).map_err(|e| format!("create {}: {e}", out_path.display()))?,
    );
    let deflated = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    zw.start_file("bundle.json", deflated).map_err(|e| e.to_string())?;
    zw.write_all((serde_json::to_string_pretty(&meta).unwrap() + "\n").as_bytes())
        .map_err(|e| e.to_string())?;
    zw.start_file("packs/index.json", deflated).map_err(|e| e.to_string())?;
    zw.write_all((serde_json::to_string_pretty(&idx_env).unwrap() + "\n").as_bytes())
        .map_err(|e| e.to_string())?;
    for (pack, variant, env) in signed_manifests {
        zw.start_file(format!("packs/{pack}/{variant}/manifest.json"), deflated)
            .map_err(|e| e.to_string())?;
        zw.write_all((serde_json::to_string_pretty(&env).unwrap() + "\n").as_bytes())
            .map_err(|e| e.to_string())?;
    }
    let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    for (zip_name, path) in &aux_files {
        let bytes = fs::read(path).map_err(|e| format!("read aux {}: {e}", path.display()))?;
        zw.start_file(zip_name, stored).map_err(|e| e.to_string())?;
        zw.write_all(&bytes).map_err(|e| e.to_string())?;
    }
    zw.finish().map_err(|e| e.to_string())?;
    println!(
        "Signed release bundle written to {} — drop it into /admin -> Publish Release!",
        out_path.display()
    );
    Ok(())
}

/// Builds an unsigned unpublish proposal (`.psunsigned`) that removes a live pack.
pub fn export_unsigned_unpublish(
    pack_name: &str,
    data_dir: &Path,
    public_base_url: &str,
    actor_user: &str,
) -> Result<ExportUnsignedResponse, String> {
    if !is_valid_pack_name(pack_name) {
        return Err(format!("Invalid pack name '{pack_name}'"));
    }
    let packs_dir = data_dir.join("packs");
    let mut idx = read_existing_index(&packs_dir.join("index.json"))
        .ok_or_else(|| "No published packs/index.json found".to_string())?;
    let before = idx.packs.len();
    idx.packs.retain(|p| p.name != pack_name);
    if idx.packs.len() == before {
        return Err(format!("Pack '{pack_name}' is not currently published"));
    }
    let now = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    idx.revision += 1;
    idx.generated = now.clone();
    let filename = format!("unpublish-{pack_name}-r{}.psunsigned", idx.revision);
    let proposal = UnsignedReleaseProposal {
        format: UNSIGNED_FORMAT.to_string(),
        action: "unpublish".to_string(),
        base_url: public_base_url.trim_end_matches('/').to_string(),
        created_by: actor_user.to_string(),
        created_at: now,
        index_payload: idx,
        manifests: Vec::new(),
        removed_variants: Vec::new(),
        removed_packs: vec![pack_name.to_string()],
    };
    Ok(ExportUnsignedResponse {
        filename,
        warnings: Vec::new(),
        proposal,
    })
}

// =============================================================================
// Structured Minecraft & Mod Loader Versions (Mojang, Fabric, Quilt, NeoForge, Forge)
// =============================================================================

pub const ALLOWED_LOADERS: &[&str] = &["fabric", "neoforge", "forge", "quilt", "vanilla"];

const FALLBACK_MC_VERSIONS: &[&str] = &[
    "26.4.1", "26.4", "26.3", "26.2", "26.1.2", "26.1.1", "26.1",
    "1.21.11", "1.21.10", "1.21.9", "1.21.8", "1.21.7", "1.21.6", "1.21.5", "1.21.4", "1.21.3", "1.21.1", "1.21",
    "1.20.6", "1.20.4", "1.20.2", "1.20.1", "1.20",
    "1.19.4", "1.19.3", "1.19.2", "1.19",
    "1.18.2", "1.18.1", "1.18",
    "1.16.5", "1.12.2",
];

fn meta_agent() -> ureq::Agent {
    let cfg = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(20)))
        .max_redirects(0)
        .build();
    ureq::Agent::new_with_config(cfg)
}

/// Parses a version string into `(is_stable, numeric_parts, prerelease_parts)` for accurate sorting.
/// Stable versions sort ahead of prereleases (`-beta`, `-alpha`, `-rc`, etc.), and higher numeric tuples sort first.
fn version_sort_key(v: &str) -> (bool, Vec<u64>, Vec<u64>, String) {
    let (core, pre_opt) = match v.split_once('-') {
        Some((c, pre)) => (c, Some(pre)),
        None => (v, None),
    };
    let is_stable = pre_opt.is_none();
    let nums: Vec<u64> = core
        .split('.')
        .map(|part| part.parse::<u64>().unwrap_or(0))
        .collect();
    let pre_nums: Vec<u64> = pre_opt
        .map(|pre| {
            pre.split(|c: char| !c.is_ascii_digit())
                .filter(|s| !s.is_empty())
                .filter_map(|s| s.parse::<u64>().ok())
                .collect()
        })
        .unwrap_or_default();
    (is_stable, nums, pre_nums, v.to_string())
}

fn sort_versions_newest_first(list: &mut Vec<String>) {
    let mut seen = HashSet::new();
    list.retain(|v| seen.insert(v.clone()));
    list.sort_by(|a, b| version_sort_key(b).cmp(&version_sort_key(a)));
}

/// Computes the NeoForge `net/neoforged/neoforge` version prefix for a Minecraft version:
/// - MC `1.21.1` -> `21.1.`, MC `1.21` -> `21.0.`, MC `1.20.4` -> `20.4.`
/// - MC `26.4.1` -> `26.4.1.`, MC `26.4` -> `26.4.0.`
fn neoforge_prefix_for_mc(mc: &str) -> Option<String> {
    let parts: Vec<&str> = mc.split('.').collect();
    if parts.len() < 2 {
        return None;
    }
    if parts[0] == "1" {
        let minor = parts[1];
        let patch = parts.get(2).copied().unwrap_or("0");
        Some(format!("{minor}.{patch}."))
    } else if parts[0].chars().all(|c| c.is_ascii_digit()) {
        let major = parts[0];
        let minor = parts[1];
        let patch = parts.get(2).copied().unwrap_or("0");
        Some(format!("{major}.{minor}.{patch}."))
    } else {
        None
    }
}

fn extract_maven_xml_versions(xml: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<version>") {
        let after = &rest[start + "<version>".len()..];
        let Some(end) = after.find("</version>") else {
            break;
        };
        let ver = after[..end].trim();
        if !ver.is_empty() {
            out.push(ver.to_string());
        }
        rest = &after[end + "</version>".len()..];
    }
    out
}

/// Fetches all official Minecraft release versions (newest first) from Mojang, with offline fallback.
pub fn fetch_minecraft_versions(include_snapshots: bool) -> Vec<String> {
    let url = "https://piston-meta.mojang.com/mc/game/version_manifest_v2.json";
    if let Ok(mut resp) = meta_agent().get(url).header("User-Agent", USER_AGENT).call()
        && let Ok(val) = resp.body_mut().read_json::<Value>()
        && let Some(arr) = val.get("versions").and_then(Value::as_array)
    {
        let list: Vec<String> = arr
            .iter()
            .filter(|v| {
                let ty = v.get("type").and_then(Value::as_str).unwrap_or("");
                ty == "release" || (include_snapshots && ty == "snapshot")
            })
            .filter_map(|v| v.get("id").and_then(Value::as_str).map(ToString::to_string))
            .collect();
        if !list.is_empty() {
            return list;
        }
    }
    FALLBACK_MC_VERSIONS.iter().map(|s| (*s).to_string()).collect()
}

/// Fetches available loader versions for a fixed loader (`fabric`, `quilt`, `neoforge`, `forge`, `vanilla`).
pub fn fetch_loader_versions(loader: &str, minecraft: Option<&str>) -> Result<Vec<String>, String> {
    let kind = loader.trim().to_ascii_lowercase();
    if !ALLOWED_LOADERS.contains(&kind.as_str()) {
        return Err(format!(
            "Unsupported loader '{loader}': expected one of {}",
            ALLOWED_LOADERS.join(", ")
        ));
    }
    if kind == "vanilla" {
        return Ok(Vec::new());
    }
    let agent = meta_agent();
    let mc = minecraft.map(str::trim).filter(|s| !s.is_empty());
    if let Some(v) = mc
        && (v.len() > 32
            || !v
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))
            || v.contains(".."))
    {
        return Err(format!("Invalid Minecraft version '{v}'"));
    }

    match kind.as_str() {
        "fabric" => {
            let url = match mc {
                Some(v) => format!("https://meta.fabricmc.net/v2/versions/loader/{v}"),
                None => "https://meta.fabricmc.net/v2/versions/loader".to_string(),
            };
            let mut resp = agent
                .get(&url)
                .header("User-Agent", USER_AGENT)
                .call()
                .map_err(|e| format!("Fabric meta lookup failed: {e}"))?;
            let arr: Vec<Value> = resp
                .body_mut()
                .read_json()
                .map_err(|e| format!("parse Fabric versions: {e}"))?;
            let mut out = Vec::new();
            for item in arr {
                let ver = item
                    .get("loader")
                    .and_then(|l| l.get("version"))
                    .and_then(Value::as_str)
                    .or_else(|| item.get("version").and_then(Value::as_str));
                if let Some(s) = ver {
                    out.push(s.to_string());
                }
            }
            sort_versions_newest_first(&mut out);
            Ok(out)
        }
        "quilt" => {
            let url = match mc {
                Some(v) => format!("https://meta.quiltmc.org/v3/versions/loader/{v}"),
                None => "https://meta.quiltmc.org/v3/versions/loader".to_string(),
            };
            let mut resp = agent
                .get(&url)
                .header("User-Agent", USER_AGENT)
                .call()
                .map_err(|e| format!("Quilt meta lookup failed: {e}"))?;
            let arr: Vec<Value> = resp
                .body_mut()
                .read_json()
                .map_err(|e| format!("parse Quilt versions: {e}"))?;
            let mut out = Vec::new();
            for item in arr {
                let ver = item
                    .get("loader")
                    .and_then(|l| l.get("version"))
                    .and_then(Value::as_str)
                    .or_else(|| item.get("version").and_then(Value::as_str));
                if let Some(s) = ver {
                    out.push(s.to_string());
                }
            }
            sort_versions_newest_first(&mut out);
            Ok(out)
        }
        "neoforge" => {
            // NeoForge for MC 1.20.1 lives under the legacy net/neoforged/forge artifact
            if mc == Some("1.20.1") {
                let url = "https://maven.neoforged.net/api/maven/versions/releases/net/neoforged/forge";
                let mut resp = agent
                    .get(url)
                    .header("User-Agent", USER_AGENT)
                    .call()
                    .map_err(|e| format!("NeoForge 1.20.1 versions lookup failed: {e}"))?;
                let val: Value = resp
                    .body_mut()
                    .read_json()
                    .map_err(|e| format!("parse NeoForge 1.20.1 versions: {e}"))?;
                let mut out: Vec<String> = val
                    .get("versions")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .filter_map(|s| s.strip_prefix("1.20.1-"))
                            .map(ToString::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                sort_versions_newest_first(&mut out);
                return Ok(out);
            }
            let url = "https://maven.neoforged.net/api/maven/versions/releases/net/neoforged/neoforge";
            let mut resp = agent
                .get(url)
                .header("User-Agent", USER_AGENT)
                .call()
                .map_err(|e| format!("NeoForge versions lookup failed: {e}"))?;
            let val: Value = resp
                .body_mut()
                .read_json()
                .map_err(|e| format!("parse NeoForge versions: {e}"))?;
            let mut all: Vec<String> = val
                .get("versions")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).map(ToString::to_string).collect())
                .unwrap_or_default();
            if let Some(v) = mc {
                let Some(prefix) = neoforge_prefix_for_mc(v) else {
                    return Ok(Vec::new());
                };
                let mut filtered: Vec<String> = all
                    .into_iter()
                    .filter(|ver| ver.starts_with(&prefix))
                    .collect();
                sort_versions_newest_first(&mut filtered);
                return Ok(filtered);
            }
            sort_versions_newest_first(&mut all);
            all.truncate(100);
            Ok(all)
        }
        "forge" => {
            // Query full Forge Maven catalog (maven-metadata.xml) + promotions_slim.json for recommended default
            let mut out = Vec::new();
            let mut recommended: Option<String> = None;

            let promo_url = "https://files.minecraftforge.net/net/minecraftforge/forge/promotions_slim.json";
            if let Ok(mut resp) = agent.get(promo_url).header("User-Agent", USER_AGENT).call()
                && let Ok(val) = resp.body_mut().read_json::<Value>()
                && let Some(promos) = val.get("promos").and_then(Value::as_object)
                && let Some(v) = mc
            {
                if let Some(rec) = promos.get(&format!("{v}-recommended")).and_then(Value::as_str) {
                    recommended = Some(rec.to_string());
                }
                for suffix in ["recommended", "latest"] {
                    if let Some(fv) = promos.get(&format!("{v}-{suffix}")).and_then(Value::as_str) {
                        out.push(fv.to_string());
                    }
                }
            }

            let meta_url = "https://maven.minecraftforge.net/net/minecraftforge/forge/maven-metadata.xml";
            if let Ok(mut resp) = agent.get(meta_url).header("User-Agent", USER_AGENT).call()
                && let Ok(xml) = resp.body_mut().read_to_string()
            {
                let all_maven = extract_maven_xml_versions(&xml);
                if let Some(v) = mc {
                    let prefix = format!("{v}-");
                    for full in all_maven {
                        if let Some(fv) = full.strip_prefix(&prefix)
                            && !fv.is_empty()
                        {
                            out.push(fv.to_string());
                        }
                    }
                } else {
                    out.extend(all_maven);
                }
            }

            sort_versions_newest_first(&mut out);
            // If Forge publishes an official recommended build for this MC version, pin it first
            if let Some(rec) = recommended
                && let Some(pos) = out.iter().position(|x| x == &rec)
            {
                let item = out.remove(pos);
                out.insert(0, item);
            }
            if mc.is_none() {
                out.truncate(100);
            }
            Ok(out)
        }
        _ => Ok(Vec::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fetch_loader_versions_rejects_traversal() {
        assert!(fetch_loader_versions("fabric", Some("../../etc/passwd")).is_err());
        assert!(fetch_loader_versions("quilt", Some("1.21.1?foo=bar")).is_err());
        assert!(fetch_loader_versions("fabric", Some("1.21.1/extra")).is_err());
    }

    #[test]
    fn sanitize_terminal_strips_ansi_c1_and_bidi() {
        let clean = sanitize_terminal_str("alice\x1b[2J\x1b[H\r\u{009b}31m\u{202e}spoofed");
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\r'));
        assert!(!clean.contains('\u{009b}'));
        assert!(!clean.contains('\u{202e}'));
        assert!(clean.contains("alice"));
    }

    #[test]
    fn loader_version_sorting_and_prefixes() {
        assert_eq!(neoforge_prefix_for_mc("1.21.1").as_deref(), Some("21.1."));
        assert_eq!(neoforge_prefix_for_mc("1.21").as_deref(), Some("21.0."));
        assert_eq!(neoforge_prefix_for_mc("26.4").as_deref(), Some("26.4.0."));
        assert_eq!(neoforge_prefix_for_mc("26.4.1").as_deref(), Some("26.4.1."));

        let mut vers = vec![
            "52.0.1".into(),
            "52.1.22".into(),
            "52.1.3".into(),
            "52.2.0-beta.1".into(),
            "52.1.22".into(),
        ];
        sort_versions_newest_first(&mut vers);
        assert_eq!(vers, vec!["52.1.22", "52.1.3", "52.0.1", "52.2.0-beta.1"]);

        let xml = "<metadata><versioning><versions><version>1.21.1-52.1.1</version><version>1.21.1-52.1.22</version></versions></versioning></metadata>";
        assert_eq!(extract_maven_xml_versions(xml), vec!["1.21.1-52.1.1", "1.21.1-52.1.22"]);
    }

    #[test]
    fn mrpack_import_extracts_metadata_and_stages_overrides() {
        let dir = tempfile::tempdir().unwrap();
        let mr_path = dir.path().join("sample.mrpack");
        let data_dir = dir.path().join("data");
        let idx = serde_json::json!({
            "formatVersion": 1,
            "game": "minecraft",
            "versionId": "1.0.0",
            "name": "Val di Foggia!",
            "summary": "Test pack",
            "dependencies": {
                "minecraft": "1.20.1",
                "forge": "47.4.28"
            },
            "files": [
                {
                    "path": "mods/server-only.jar",
                    "hashes": {"sha512": "00"},
                    "env": {"client": "unsupported", "server": "required"},
                    "downloads": ["https://cdn.modrinth.com/data/abc/versions/1/s.jar"],
                    "fileSize": 10
                }
            ]
        });
        {
            let f = File::create(&mr_path).unwrap();
            let mut zw = ZipWriter::new(f);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            zw.start_file("modrinth.index.json", opts).unwrap();
            zw.write_all(serde_json::to_string(&idx).unwrap().as_bytes()).unwrap();
            zw.start_file("overrides/config/test.json", opts).unwrap();
            zw.write_all(br#"{"a":1}"#).unwrap();
            zw.start_file("overrides/packsync.jar", opts).unwrap();
            zw.write_all(b"skip-me").unwrap();
            zw.finish().unwrap();
        }
        let ql = std::sync::Mutex::new(());
        let res = import_mrpack_file_to_draft(&mr_path, &data_dir, None, 10 * 1024 * 1024, &ql).unwrap();
        assert_eq!(res.draft.name, "val-di-foggia");
        assert_eq!(res.draft.minecraft.as_deref(), Some("1.20.1"));
        assert_eq!(res.draft.loader.as_deref(), Some("forge 47.4.28"));
        assert_eq!(res.stats.override_files, 1);
        assert_eq!(res.stats.skipped_files, 2);
        assert_eq!(res.draft.files.len(), 1);
        assert_eq!(res.draft.files[0].path, "config/test.json");
        assert!(data_dir.join(DRAFT_BLOBS_DIR).join(&res.draft.files[0].sha256).is_file());
    }

    #[test]
    fn mrpack_import_rejects_cumulative_override_zip_bomb() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let mr_path = dir.path().join("bomb.mrpack");
        let idx = serde_json::json!({
            "formatVersion": 1,
            "game": "minecraft",
            "name": "ZipBombTest",
            "dependencies": { "minecraft": "1.20.1", "forge": "47.4.28" },
            "files": []
        });
        let chunk = vec![0u8; 64 * 1024]; // 64 KiB identical zeros (deduplicates in draft-blobs/)
        {
            let f = File::create(&mr_path).unwrap();
            let mut zw = ZipWriter::new(f);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            zw.start_file("modrinth.index.json", opts).unwrap();
            zw.write_all(serde_json::to_string(&idx).unwrap().as_bytes()).unwrap();
            for i in 0..20 {
                zw.start_file(format!("overrides/config/dup-{i}.bin"), opts).unwrap();
                zw.write_all(&chunk).unwrap();
            }
            zw.finish().unwrap();
        }
        let ql = std::sync::Mutex::new(());
        // 20 * 64 KiB = 1280 KiB > 512 KiB cumulative cap, even though unique blob size is only 64 KiB
        let cancel = std::sync::atomic::AtomicBool::new(false);
        let err = import_mrpack_file_to_draft_with_limits(
            &mr_path,
            &data_dir,
            None,
            10 * 1024 * 1024,
            512 * 1024,
            &ql,
            &cancel,
            |_| {},
        )
        .unwrap_err();
        assert!(err.contains("total decompressed size"), "got: {err}");
    }

    #[test]
    fn mrpack_import_honors_cancel_flag() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let mr_path = dir.path().join("cancel.mrpack");
        let idx = serde_json::json!({
            "formatVersion": 1,
            "game": "minecraft",
            "name": "CancelTest",
            "dependencies": { "minecraft": "1.20.1", "forge": "47.4.28" },
            "files": []
        });
        {
            let f = File::create(&mr_path).unwrap();
            let mut zw = ZipWriter::new(f);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            zw.start_file("modrinth.index.json", opts).unwrap();
            zw.write_all(serde_json::to_string(&idx).unwrap().as_bytes()).unwrap();
            zw.start_file("overrides/config/a.txt", opts).unwrap();
            zw.write_all(b"hello").unwrap();
            zw.finish().unwrap();
        }
        let ql = std::sync::Mutex::new(());
        let cancel = std::sync::atomic::AtomicBool::new(true);
        let err = import_mrpack_file_to_draft_with_progress_and_cancel(
            &mr_path,
            &data_dir,
            None,
            10 * 1024 * 1024,
            &ql,
            &cancel,
            |_| {},
        )
        .unwrap_err();
        assert!(err.contains("cancelled"), "got: {err}");
    }

    #[test]
    fn draft_rejects_file_folder_prefix_collision() {
        let mut variants = BTreeMap::new();
        variants.insert("full".to_string(), DraftVariant::default());
        let draft = DraftPack {
            name: "demo".into(),
            minecraft: Some("1.20.1".into()),
            loader: Some("forge 47.4.28".into()),
            description: None,
            clean: vec!["mods".into()],
            expires_days: None,
            min_client_revision: None,
            files: vec![
                DraftFile {
                    path: "config/foo".into(),
                    sha256: "a".repeat(64),
                    size: 5,
                    url: None,
                    source: "custom".into(),
                    title: None,
                    modrinth_project_id: None,
                    modrinth_version_id: None,
                    environment: None,
                    disabled: false,
                },
                DraftFile {
                    path: "CONFIG/FOO/bar.json".into(),
                    sha256: "b".repeat(64),
                    size: 6,
                    url: None,
                    source: "custom".into(),
                    title: None,
                    modrinth_project_id: None,
                    modrinth_version_id: None,
                    environment: None,
                    disabled: false,
                },
            ],
            variants,
        };
        let err = validate_draft_basic(&draft, false).unwrap_err();
        assert!(err.contains("both a file and a parent folder"), "got: {err}");
    }

    #[test]
    fn draft_export_disable_excluded_mods_emits_disabled_entries_and_warns() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path();
        let blobs_dir = data_dir.join("blobs");
        fs::create_dir_all(&blobs_dir).unwrap();

        let mk_blob = |name: &str, content: &[u8]| -> (String, u64) {
            let sha = hex::encode(Sha256::digest(content));
            fs::write(blobs_dir.join(&sha), content).unwrap();
            let _ = name;
            (sha, content.len() as u64)
        };
        let (sha_core, sz_core) = mk_blob("core", b"core-mod");
        let (sha_iris, sz_iris) = mk_blob("iris", b"iris-mod");
        let (sha_srv, sz_srv) = mk_blob("srv", b"server-mod");
        let (sha_cfg, sz_cfg) = mk_blob("cfg", b"{}");

        let mut variants = BTreeMap::new();
        variants.insert("full".into(), DraftVariant::default());
        variants.insert(
            "lite".into(),
            DraftVariant {
                extends: None,
                exclude: vec![
                    "mods/iris-1.8.jar".into(),
                    "mods/server-mod.jar".into(),
                    "config/extra.json".into(),
                ],
                overlays: vec![],
                clean: None,
                disable_excluded_mods: true,
            },
        );
        let draft = DraftPack {
            name: "demo".into(),
            minecraft: Some("1.21.1".into()),
            loader: Some("fabric 0.16.10".into()),
            description: None,
            clean: vec!["mods".into()],
            expires_days: None,
            min_client_revision: None,
            files: vec![
                DraftFile {
                    path: "mods/core.jar".into(),
                    sha256: sha_core,
                    size: sz_core,
                    url: None,
                    source: "blob".into(),
                    title: None,
                    modrinth_project_id: None,
                    modrinth_version_id: None,
                    environment: Some("*".into()),
                    disabled: false,
                },
                DraftFile {
                    path: "mods/iris-1.8.jar".into(),
                    sha256: sha_iris,
                    size: sz_iris,
                    url: None,
                    source: "blob".into(),
                    title: None,
                    modrinth_project_id: None,
                    modrinth_version_id: None,
                    environment: Some("client".into()),
                    disabled: false,
                },
                DraftFile {
                    path: "mods/server-mod.jar".into(),
                    sha256: sha_srv,
                    size: sz_srv,
                    url: None,
                    source: "blob".into(),
                    title: None,
                    modrinth_project_id: None,
                    modrinth_version_id: None,
                    environment: Some("*".into()),
                    disabled: false,
                },
                DraftFile {
                    path: "config/extra.json".into(),
                    sha256: sha_cfg,
                    size: sz_cfg,
                    url: None,
                    source: "blob".into(),
                    title: None,
                    modrinth_project_id: None,
                    modrinth_version_id: None,
                    environment: None,
                    disabled: false,
                },
            ],
            variants,
        };
        let res = export_unsigned_from_draft_with_mode(
            &draft,
            data_dir,
            "https://packs.example.com",
            "alice",
            false,
        )
        .unwrap();
        assert!(
            res.warnings.iter().any(|w| w.contains("mods/server-mod.jar") && w.contains("not client-only")),
            "expected non-client-only warning, got: {:?}",
            res.warnings
        );
        let lite = res
            .proposal
            .manifests
            .iter()
            .find(|m| m.variant == "lite")
            .unwrap();
        let by_path: HashMap<&str, bool> = lite
            .payload
            .files
            .iter()
            .map(|f| (f.path.as_str(), f.disabled))
            .collect();
        assert_eq!(by_path.get("mods/core.jar"), Some(&false));
        assert_eq!(by_path.get("mods/iris-1.8.jar"), Some(&true));
        assert_eq!(by_path.get("mods/server-mod.jar"), Some(&true));
        assert!(!by_path.contains_key("config/extra.json"));

        // Verify disabled:false is omitted from JSON while disabled:true is serialized
        let raw_json = serde_json::to_string(&lite.payload).unwrap();
        assert!(raw_json.contains("\"disabled\":true"));
        assert!(!raw_json.contains("\"disabled\":false"));
        // Verify pre-v2.3.0 client compatibility warning when min_client_revision is unset
        assert!(
            res.warnings.iter().any(|w| w.contains("disabled-by-default mods") && w.contains("min_client_revision")),
            "expected min_client_revision warning, got: {:?}",
            res.warnings
        );
    }

    #[test]
    fn import_live_pack_to_draft_losslessly_round_trips_disabled_edge_cases() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path();
        let blobs_dir = data_dir.join("blobs");
        let packs_dir = data_dir.join("packs");
        fs::create_dir_all(&blobs_dir).unwrap();
        fs::create_dir_all(&packs_dir).unwrap();

        let kp = HybridKeyPair::generate(Some("test-signer".into())).unwrap();
        let base_url = "https://packs.example.com";

        let mk_blob = |content: &[u8]| -> (String, u64, String) {
            let sha = hex::encode(Sha256::digest(content));
            fs::write(blobs_dir.join(&sha), content).unwrap();
            let url = format!("{base_url}/files/{sha}");
            (sha, content.len() as u64, url)
        };
        let (sha_core, sz_core, url_core) = mk_blob(b"core-jar");
        let (sha_iris, sz_iris, url_iris) = mk_blob(b"iris-jar");
        let (sha_dh_a, sz_dh_a, url_dh_a) = mk_blob(b"dh-full-jar");
        let (sha_dh_b, sz_dh_b, url_dh_b) = mk_blob(b"dh-alt-jar");
        let (sha_full_only, sz_full_only, url_full_only) = mk_blob(b"full-only-jar");
        let (sha_var_opt, sz_var_opt, url_var_opt) = mk_blob(b"variant-only-opt-jar");
        let (sha_cfg_keep, sz_cfg_keep, url_cfg_keep) = mk_blob(br#"{"keep":true}"#);
        let (sha_cfg_drop, sz_cfg_drop, url_cfg_drop) = mk_blob(br#"{"drop":true}"#);
        let (sha_cfg_dis, sz_cfg_dis, url_cfg_dis) = mk_blob(br#"{"opt":true}"#);

        let mk_entry = |path: &str, sha: &str, sz: u64, url: &str, disabled: bool| ManifestFileEntry {
            path: path.into(),
            sha256: sha.into(),
            size: sz,
            url: url.into(),
            disabled,
        };

        let full_files = vec![
            mk_entry("config/drop.json", &sha_cfg_drop, sz_cfg_drop, &url_cfg_drop, false),
            mk_entry("config/keep.json", &sha_cfg_keep, sz_cfg_keep, &url_cfg_keep, false),
            mk_entry("config/opt.json", &sha_cfg_dis, sz_cfg_dis, &url_cfg_dis, false),
            mk_entry("mods/core.jar", &sha_core, sz_core, &url_core, false),
            mk_entry("mods/dh.jar", &sha_dh_a, sz_dh_a, &url_dh_a, false),
            mk_entry("mods/full-only.jar", &sha_full_only, sz_full_only, &url_full_only, false),
            mk_entry("mods/iris.jar", &sha_iris, sz_iris, &url_iris, false),
        ];

        // Variant `lite`: standard disable_excluded_mods case (no base mod omitted, non-mod omitted)
        let lite_files = vec![
            mk_entry("config/keep.json", &sha_cfg_keep, sz_cfg_keep, &url_cfg_keep, false),
            mk_entry("config/opt.json", &sha_cfg_dis, sz_cfg_dis, &url_cfg_dis, true),
            mk_entry("mods/core.jar", &sha_core, sz_core, &url_core, false),
            mk_entry("mods/dh.jar", &sha_dh_b, sz_dh_b, &url_dh_b, true),
            mk_entry("mods/full-only.jar", &sha_full_only, sz_full_only, &url_full_only, false),
            mk_entry("mods/iris.jar", &sha_iris, sz_iris, &url_iris, true),
            mk_entry("mods/variant-opt.jar", &sha_var_opt, sz_var_opt, &url_var_opt, true),
        ];

        // Variant `mixed`: has BOTH a disabled base mod (`iris`) AND an omitted base mod (`full-only`)
        let mixed_files = vec![
            mk_entry("config/keep.json", &sha_cfg_keep, sz_cfg_keep, &url_cfg_keep, false),
            mk_entry("mods/core.jar", &sha_core, sz_core, &url_core, false),
            mk_entry("mods/dh.jar", &sha_dh_a, sz_dh_a, &url_dh_a, false),
            mk_entry("mods/iris.jar", &sha_iris, sz_iris, &url_iris, true),
        ];

        let mut var_infos = BTreeMap::new();
        for (vn, files) in [("full", &full_files), ("lite", &lite_files), ("mixed", &mixed_files)] {
            let mut sorted = files.clone();
            sorted.sort_by(|a, b| a.path.cmp(&b.path));
            let total_bytes: u64 = sorted.iter().map(|f| f.size).sum();
            let payload = ManifestPayload {
                schema: 2,
                pack: "demo".into(),
                variant: vn.into(),
                revision: 1,
                generated: "2026-01-01T00:00:00Z".into(),
                expires: None,
                files: sorted,
                clean: vec!["mods".into()],
                min_keys_revision: None,
                min_client_revision: Some(2),
            };
            let pbytes = serde_json::to_vec_pretty(&payload).unwrap();
            let env = sign_envelope(&pbytes, CTX_MANIFEST, &[&kp]).unwrap();
            let vdir = packs_dir.join("demo").join(vn);
            fs::create_dir_all(&vdir).unwrap();
            fs::write(vdir.join("manifest.json"), serde_json::to_vec_pretty(&env).unwrap()).unwrap();
            var_infos.insert(
                vn.to_string(),
                IndexVariantInfo {
                    url: format!("{base_url}/packs/demo/{vn}/manifest.json"),
                    files: payload.files.len(),
                    bytes: total_bytes,
                    revision: Some(1),
                    manifest_sha256: Some(hex::encode(Sha256::digest(&pbytes))),
                    mrpack: None,
                    mrpack_sha256: None,
                    prism: None,
                    prism_sha256: None,
                },
            );
        }

        let idx = IndexPayload {
            schema: 2,
            revision: 1,
            generated: "2026-01-01T00:00:00Z".into(),
            expires: None,
            installer: None,
            installer_sha256: None,
            packs: vec![IndexPackInfo {
                name: "demo".into(),
                minecraft: Some("1.21.1".into()),
                loader: Some("fabric 0.16.10".into()),
                description: None,
                variants: var_infos,
            }],
        };
        let ibytes = serde_json::to_vec_pretty(&idx).unwrap();
        let ienv = sign_envelope(&ibytes, CTX_INDEX, &[&kp]).unwrap();
        fs::write(packs_dir.join("index.json"), serde_json::to_vec_pretty(&ienv).unwrap()).unwrap();

        let draft = import_live_pack_to_draft(data_dir, "demo").unwrap();
        assert!(draft.variants["lite"].disable_excluded_mods);
        assert!(
            !draft.variants["mixed"].disable_excluded_mods,
            "mixed variant omits a base mod JAR so disable_excluded_mods must stay false"
        );

        let exported =
            export_unsigned_from_draft_with_mode(&draft, data_dir, base_url, "alice", false)
                .unwrap();
        assert!(
            !exported.warnings.iter().any(|w| w.contains("matches nothing")),
            "unexpected unmatched exclude warning: {:?}",
            exported.warnings
        );

        let to_tuples = |files: &[ManifestFileEntry]| -> Vec<(String, String, bool)> {
            let mut v: Vec<_> = files
                .iter()
                .map(|f| (f.path.clone(), f.sha256.clone(), f.disabled))
                .collect();
            v.sort();
            v
        };

        for (vn, orig) in [("full", &full_files), ("lite", &lite_files), ("mixed", &mixed_files)] {
            let got = exported
                .proposal
                .manifests
                .iter()
                .find(|m| m.variant == vn)
                .unwrap();
            assert_eq!(
                to_tuples(&got.payload.files),
                to_tuples(orig),
                "round-trip mismatch for variant '{vn}'"
            );
        }
    }

    #[test]
    fn run_sign_proposal_rejects_disabled_collisions_and_double_suffix() {
        let dir = tempfile::tempdir().unwrap();
        let kp = HybridKeyPair::generate(Some("offline-signer".into())).unwrap();
        let base_url = "https://packs.example.com";
        let sha_a = "a".repeat(64);
        let sha_b = "b".repeat(64);

        let cases: &[(&str, Vec<ManifestFileEntry>, &str)] = &[
            (
                "double-suffix",
                vec![ManifestFileEntry {
                    path: "mods/iris.jar.disabled".into(),
                    sha256: sha_a.clone(),
                    size: 10,
                    url: format!("{base_url}/files/{sha_a}"),
                    disabled: true,
                }],
                ".disabled",
            ),
            (
                "sibling-collision",
                vec![
                    ManifestFileEntry {
                        path: "mods/iris.jar".into(),
                        sha256: sha_a.clone(),
                        size: 10,
                        url: format!("{base_url}/files/{sha_a}"),
                        disabled: true,
                    },
                    ManifestFileEntry {
                        path: "mods/iris.jar.disabled".into(),
                        sha256: sha_b.clone(),
                        size: 12,
                        url: format!("{base_url}/files/{sha_b}"),
                        disabled: false,
                    },
                ],
                "duplicate",
            ),
            (
                "prefix-collision",
                vec![
                    ManifestFileEntry {
                        path: "mods/iris.jar".into(),
                        sha256: sha_a.clone(),
                        size: 10,
                        url: format!("{base_url}/files/{sha_a}"),
                        disabled: true,
                    },
                    ManifestFileEntry {
                        path: "mods/iris.jar.disabled/nested.txt".into(),
                        sha256: sha_b.clone(),
                        size: 12,
                        url: format!("{base_url}/files/{sha_b}"),
                        disabled: false,
                    },
                ],
                "both a file and a parent folder",
            ),
        ];

        for (label, files, expected_substr) in cases {
            let total_bytes: u64 = files.iter().map(|f| f.size).sum();
            let payload = ManifestPayload {
                schema: 2,
                pack: "demo".into(),
                variant: "lite".into(),
                revision: 1,
                generated: "2026-01-01T00:00:00Z".into(),
                expires: None,
                files: files.clone(),
                clean: vec!["mods".into()],
                min_keys_revision: None,
                min_client_revision: None,
            };
            let pbytes = serde_json::to_vec_pretty(&payload).unwrap();
            let mut variants = BTreeMap::new();
            variants.insert(
                "lite".into(),
                IndexVariantInfo {
                    url: format!("{base_url}/packs/demo/lite/manifest.json"),
                    files: payload.files.len(),
                    bytes: total_bytes,
                    revision: Some(1),
                    manifest_sha256: Some(hex::encode(Sha256::digest(&pbytes))),
                    mrpack: None,
                    mrpack_sha256: None,
                    prism: None,
                    prism_sha256: None,
                },
            );
            let prop = UnsignedReleaseProposal {
                format: UNSIGNED_FORMAT.into(),
                action: "publish".into(),
                base_url: base_url.into(),
                created_by: "attacker".into(),
                created_at: "2026-01-01T00:00:00Z".into(),
                index_payload: IndexPayload {
                    schema: 2,
                    revision: 1,
                    generated: "2026-01-01T00:00:00Z".into(),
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
                },
                manifests: vec![UnsignedManifestProposal {
                    pack: "demo".into(),
                    variant: "lite".into(),
                    payload,
                }],
                removed_variants: vec![],
                removed_packs: vec![],
            };
            let prop_path = dir.path().join(format!("{label}.psunsigned"));
            fs::write(&prop_path, serde_json::to_vec_pretty(&prop).unwrap()).unwrap();
            let err = run_sign_proposal(SignProposalOptions {
                input: prop_path,
                out_bundle: Some(dir.path().join(format!("{label}.psbundle"))),
                push: false,
                server_override: None,
                token: None,
                signers: vec![&kp],
                trusted_policy: None,
                client_jar: None,
                yes: true,
                allow_index_changes: true,
                insecure_dev: false,
            })
            .unwrap_err();
            assert!(
                err.contains(expected_substr) || err.contains("collides"),
                "case '{label}': expected error containing '{expected_substr}', got: {err}"
            );
        }
    }

    #[test]
    fn validate_draft_basic_rejects_disabled_base_files_and_overlay_collisions() {
        let sha_a = "a".repeat(64);
        let sha_b = "b".repeat(64);
        let mk_file = |path: &str, sha: &str, disabled: bool| DraftFile {
            path: path.into(),
            sha256: sha.into(),
            size: 10,
            url: None,
            source: "blob".into(),
            title: None,
            modrinth_project_id: None,
            modrinth_version_id: None,
            environment: None,
            disabled,
        };

        // 1. Base file marked disabled is rejected
        let mut variants = BTreeMap::new();
        variants.insert("full".into(), DraftVariant::default());
        let bad_base = DraftPack {
            name: "demo".into(),
            minecraft: Some("1.21.1".into()),
            loader: Some("fabric 0.16.10".into()),
            description: None,
            clean: vec!["mods".into()],
            expires_days: None,
            min_client_revision: None,
            files: vec![mk_file("mods/iris.jar", &sha_a, true)],
            variants: variants.clone(),
        };
        let err = validate_draft_basic(&bad_base, false).unwrap_err();
        assert!(err.contains("Base file") && err.contains("disabled"), "got: {err}");

        // 2. min_client_revision = Some(0) is rejected
        let bad_min = DraftPack {
            min_client_revision: Some(0),
            files: vec![mk_file("mods/iris.jar", &sha_a, false)],
            ..bad_base.clone()
        };
        let err_min = validate_draft_basic(&bad_min, false).unwrap_err();
        assert!(err_min.contains("min_client_revision"), "got: {err_min}");

        // 3. Disabled overlay colliding with sibling overlay is rejected
        let mut v_sib = BTreeMap::new();
        v_sib.insert(
            "lite".into(),
            DraftVariant {
                overlays: vec![
                    mk_file("mods/iris.jar", &sha_a, true),
                    mk_file("mods/iris.jar.disabled", &sha_b, false),
                ],
                ..Default::default()
            },
        );
        let bad_sib = DraftPack {
            files: vec![mk_file("mods/core.jar", &sha_a, false)],
            variants: v_sib,
            ..bad_base.clone()
        };
        let err_sib = validate_draft_basic(&bad_sib, false).unwrap_err();
        assert!(err_sib.contains("duplicate") || err_sib.contains("collides"), "got: {err_sib}");

        // 4. Disabled overlay prefix-colliding with a base file is rejected
        let mut v_pref = BTreeMap::new();
        v_pref.insert(
            "lite".into(),
            DraftVariant {
                overlays: vec![mk_file("mods/iris.jar", &sha_a, true)],
                ..Default::default()
            },
        );
        let bad_pref = DraftPack {
            files: vec![mk_file("mods/iris.jar.disabled/nested.txt", &sha_b, false)],
            variants: v_pref,
            ..bad_base
        };
        let err_pref = validate_draft_basic(&bad_pref, false).unwrap_err();
        assert!(err_pref.contains("both a file and a parent folder"), "got: {err_pref}");
    }

    #[test]
    fn draft_export_checks_non_client_only_warnings_after_overlays_and_honors_min_client_revision() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path();
        let blobs_dir = data_dir.join("blobs");
        fs::create_dir_all(&blobs_dir).unwrap();

        let mk_blob = |content: &[u8]| -> (String, u64) {
            let sha = hex::encode(Sha256::digest(content));
            fs::write(blobs_dir.join(&sha), content).unwrap();
            (sha, content.len() as u64)
        };
        let (sha_core, sz_core) = mk_blob(b"core");
        let (sha_srv_a, sz_srv_a) = mk_blob(b"srv-a");
        let (sha_srv_b, sz_srv_b) = mk_blob(b"srv-b");
        let (sha_srv_dis, sz_srv_dis) = mk_blob(b"srv-dis");

        let mk_file = |path: &str, sha: &str, size: u64, env: Option<&str>, disabled: bool| DraftFile {
            path: path.into(),
            sha256: sha.into(),
            size,
            url: None,
            source: "blob".into(),
            title: None,
            modrinth_project_id: None,
            modrinth_version_id: None,
            environment: env.map(ToString::to_string),
            disabled,
        };

        let mut variants = BTreeMap::new();
        variants.insert("full".into(), DraftVariant::default());
        variants.insert(
            "lite".into(),
            DraftVariant {
                extends: None,
                exclude: vec!["mods/replaced-srv.jar".into()],
                overlays: vec![
                    // Re-enables excluded non-client-only mod with an enabled lite replacement
                    mk_file("mods/replaced-srv.jar", &sha_srv_b, sz_srv_b, Some("*"), false),
                    // Disables a non-client-only base mod via disabled overlay (mixed-variant style)
                    mk_file("mods/overlay-dis-srv.jar", &sha_srv_dis, sz_srv_dis, None, true),
                ],
                clean: None,
                disable_excluded_mods: true,
            },
        );
        let draft = DraftPack {
            name: "demo".into(),
            minecraft: Some("1.21.1".into()),
            loader: Some("fabric 0.16.10".into()),
            description: None,
            clean: vec!["mods".into()],
            expires_days: None,
            min_client_revision: Some(2),
            files: vec![
                mk_file("mods/core.jar", &sha_core, sz_core, Some("*"), false),
                mk_file("mods/replaced-srv.jar", &sha_srv_a, sz_srv_a, Some("*"), false),
                mk_file("mods/overlay-dis-srv.jar", &sha_srv_dis, sz_srv_dis, Some("*"), false),
            ],
            variants,
        };

        let res = export_unsigned_from_draft_with_mode(
            &draft,
            data_dir,
            "https://packs.example.com",
            "alice",
            false,
        )
        .unwrap();

        assert!(
            !res.warnings.iter().any(|w| w.contains("mods/replaced-srv.jar")),
            "overlay-re-enabled mod should not emit non-client-only warning: {:?}",
            res.warnings
        );
        assert!(
            res.warnings.iter().any(|w| w.contains("mods/overlay-dis-srv.jar") && w.contains("not client-only")),
            "disabled-overlay non-client-only mod should emit warning: {:?}",
            res.warnings
        );
        assert!(
            !res.warnings.iter().any(|w| w.contains("min_client_revision")),
            "setting draft.min_client_revision should suppress pre-v2.3.0 warning: {:?}",
            res.warnings
        );
        let lite = res
            .proposal
            .manifests
            .iter()
            .find(|m| m.variant == "lite")
            .unwrap();
        assert_eq!(lite.payload.min_client_revision, Some(2));
    }

    #[test]
    fn validate_draft_basic_checks_effective_variant_disabled_collisions_accurately() {
        let sha_a = "a".repeat(64);
        let sha_b = "b".repeat(64);
        let mk_file = |path: &str, sha: &str, disabled: bool| DraftFile {
            path: path.into(),
            sha256: sha.into(),
            size: 10,
            url: None,
            source: "blob".into(),
            title: None,
            modrinth_project_id: None,
            modrinth_version_id: None,
            environment: None,
            disabled,
        };

        // 1. Base file `mods/iris.jar.disabled` colliding with disabled overlay `mods/iris.jar` is rejected
        let mut v_base_sib = BTreeMap::new();
        v_base_sib.insert(
            "lite".into(),
            DraftVariant {
                overlays: vec![mk_file("mods/iris.jar", &sha_a, true)],
                ..Default::default()
            },
        );
        let bad_base_sib = DraftPack {
            name: "demo".into(),
            minecraft: Some("1.21.1".into()),
            loader: Some("fabric 0.16.10".into()),
            description: None,
            clean: vec!["mods".into()],
            expires_days: None,
            min_client_revision: None,
            files: vec![mk_file("mods/iris.jar.disabled", &sha_b, false)],
            variants: v_base_sib,
        };
        let err1 = validate_draft_basic(&bad_base_sib, false).unwrap_err();
        assert!(err1.contains("collides"), "expected collision error, got: {err1}");

        // 2. Base files `mods/iris.jar` + `mods/iris.jar.disabled` with disable_excluded_mods=true is rejected
        let mut v_dis_ex = BTreeMap::new();
        v_dis_ex.insert(
            "lite".into(),
            DraftVariant {
                exclude: vec!["mods/iris.jar".into()],
                disable_excluded_mods: true,
                ..Default::default()
            },
        );
        let bad_dis_ex = DraftPack {
            files: vec![
                mk_file("mods/iris.jar", &sha_a, false),
                mk_file("mods/iris.jar.disabled", &sha_b, false),
            ],
            variants: v_dis_ex,
            ..bad_base_sib.clone()
        };
        let err2 = validate_draft_basic(&bad_dis_ex, false).unwrap_err();
        assert!(err2.contains("collides"), "expected collision error, got: {err2}");

        // 3. Base file `mods/iris.jar.disabled/nested.txt` EXCLUDED by variant + disabled overlay `mods/iris.jar` is ACCEPTED
        let mut v_excl_ok = BTreeMap::new();
        v_excl_ok.insert("full".into(), DraftVariant::default());
        v_excl_ok.insert(
            "lite".into(),
            DraftVariant {
                exclude: vec!["mods/iris.jar.disabled/nested.txt".into()],
                overlays: vec![mk_file("mods/iris.jar", &sha_a, true)],
                ..Default::default()
            },
        );
        let good_excl = DraftPack {
            files: vec![
                mk_file("mods/core.jar", &sha_a, false),
                mk_file("mods/iris.jar.disabled/nested.txt", &sha_b, false),
            ],
            variants: v_excl_ok,
            ..bad_base_sib
        };
        validate_draft_basic(&good_excl, false)
            .expect("excluded base prefix should not false-positive against disabled overlay");
    }

    #[test]
    fn run_sign_proposal_rejects_zero_min_revisions() {
        let dir = tempfile::tempdir().unwrap();
        let kp = HybridKeyPair::generate(Some("offline-signer".into())).unwrap();
        let base_url = "https://packs.example.com";
        let sha_a = "a".repeat(64);
        let files = vec![ManifestFileEntry {
            path: "mods/core.jar".into(),
            sha256: sha_a.clone(),
            size: 10,
            url: format!("{base_url}/files/{sha_a}"),
            disabled: false,
        }];
        for (label, min_keys, min_client, expected) in [
            ("zero-min-client", None, Some(0), "min_client_revision"),
            ("zero-min-keys", Some(0), None, "min_keys_revision"),
        ] {
            let payload = ManifestPayload {
                schema: 2,
                pack: "demo".into(),
                variant: "full".into(),
                revision: 1,
                generated: "2026-01-01T00:00:00Z".into(),
                expires: None,
                files: files.clone(),
                clean: vec!["mods".into()],
                min_keys_revision: min_keys,
                min_client_revision: min_client,
            };
            let pbytes = serde_json::to_vec_pretty(&payload).unwrap();
            let mut variants = BTreeMap::new();
            variants.insert(
                "full".into(),
                IndexVariantInfo {
                    url: format!("{base_url}/packs/demo/full/manifest.json"),
                    files: 1,
                    bytes: 10,
                    revision: Some(1),
                    manifest_sha256: Some(hex::encode(Sha256::digest(&pbytes))),
                    mrpack: None,
                    mrpack_sha256: None,
                    prism: None,
                    prism_sha256: None,
                },
            );
            let prop = UnsignedReleaseProposal {
                format: UNSIGNED_FORMAT.into(),
                action: "publish".into(),
                base_url: base_url.into(),
                created_by: "attacker".into(),
                created_at: "2026-01-01T00:00:00Z".into(),
                index_payload: IndexPayload {
                    schema: 2,
                    revision: 1,
                    generated: "2026-01-01T00:00:00Z".into(),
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
                },
                manifests: vec![UnsignedManifestProposal {
                    pack: "demo".into(),
                    variant: "full".into(),
                    payload,
                }],
                removed_variants: vec![],
                removed_packs: vec![],
            };
            let prop_path = dir.path().join(format!("{label}.psunsigned"));
            fs::write(&prop_path, serde_json::to_vec_pretty(&prop).unwrap()).unwrap();
            let err = run_sign_proposal(SignProposalOptions {
                input: prop_path,
                out_bundle: Some(dir.path().join(format!("{label}.psbundle"))),
                push: false,
                server_override: None,
                token: None,
                signers: vec![&kp],
                trusted_policy: None,
                client_jar: None,
                yes: true,
                allow_index_changes: true,
                insecure_dev: false,
            })
            .unwrap_err();
            assert!(err.contains(expected), "case '{label}': expected '{expected}', got: {err}");
        }
    }

    #[test]
    fn draft_export_warns_when_lowering_or_removing_live_min_client_revision() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path();
        let blobs_dir = data_dir.join("blobs");
        let vdir = data_dir.join("packs/demo/full");
        fs::create_dir_all(&blobs_dir).unwrap();
        fs::create_dir_all(&vdir).unwrap();

        let kp = HybridKeyPair::generate(Some("live".into())).unwrap();
        let base_url = "https://packs.example.com";
        let content = b"core-jar";
        let sha = hex::encode(Sha256::digest(content));
        fs::write(blobs_dir.join(&sha), content).unwrap();

        let live_mf = ManifestPayload {
            schema: 2,
            pack: "demo".into(),
            variant: "full".into(),
            revision: 1,
            generated: "2026-01-01T00:00:00Z".into(),
            expires: None,
            files: vec![ManifestFileEntry {
                path: "mods/core.jar".into(),
                sha256: sha.clone(),
                size: content.len() as u64,
                url: format!("{base_url}/files/{sha}"),
                disabled: false,
            }],
            clean: vec!["mods".into()],
            min_keys_revision: None,
            min_client_revision: Some(3),
        };
        let env = sign_envelope(&serde_json::to_vec_pretty(&live_mf).unwrap(), CTX_MANIFEST, &[&kp]).unwrap();
        fs::write(vdir.join("manifest.json"), serde_json::to_vec_pretty(&env).unwrap()).unwrap();

        let mut variants = BTreeMap::new();
        variants.insert("full".into(), DraftVariant::default());
        let draft = DraftPack {
            name: "demo".into(),
            minecraft: Some("1.21.1".into()),
            loader: Some("fabric 0.16.10".into()),
            description: None,
            clean: vec!["mods".into()],
            expires_days: None,
            min_client_revision: None,
            files: vec![DraftFile {
                path: "mods/core.jar".into(),
                sha256: sha,
                size: content.len() as u64,
                url: None,
                source: "blob".into(),
                title: None,
                modrinth_project_id: None,
                modrinth_version_id: None,
                environment: None,
                disabled: false,
            }],
            variants,
        };
        let res = export_unsigned_from_draft_with_mode(&draft, data_dir, base_url, "alice", false).unwrap();
        assert!(
            res.warnings.iter().any(|w| w.contains("min_client_revision is being lowered/removed (3 -> (none))")),
            "expected downgrade warning, got: {:?}",
            res.warnings
        );
    }

    #[test]
    fn import_live_pack_uses_max_min_client_revision_across_variants() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path();
        let kp = HybridKeyPair::generate(Some("live".into())).unwrap();
        let base_url = "https://packs.example.com";
        let sha = hex::encode(Sha256::digest(b"core-jar"));
        fs::create_dir_all(data_dir.join("blobs")).unwrap();
        fs::write(data_dir.join("blobs").join(&sha), b"core-jar").unwrap();

        let mk_mf = |variant: &str, min_client_rev: Option<u64>| ManifestPayload {
            schema: 2,
            pack: "demo".into(),
            variant: variant.into(),
            revision: 1,
            generated: "2026-01-01T00:00:00Z".into(),
            expires: None,
            files: vec![ManifestFileEntry {
                path: "mods/core.jar".into(),
                sha256: sha.clone(),
                size: 8,
                url: format!("{base_url}/files/{sha}"),
                disabled: false,
            }],
            clean: vec!["mods".into()],
            min_keys_revision: None,
            min_client_revision: min_client_rev,
        };

        let mut variants = BTreeMap::new();
        for (vn, min_rev) in [("full", Some(2)), ("lite", Some(5))] {
            let mf = mk_mf(vn, min_rev);
            let bytes = serde_json::to_vec_pretty(&mf).unwrap();
            let env = sign_envelope(&bytes, CTX_MANIFEST, &[&kp]).unwrap();
            let vdir = data_dir.join("packs/demo").join(vn);
            fs::create_dir_all(&vdir).unwrap();
            fs::write(vdir.join("manifest.json"), serde_json::to_vec_pretty(&env).unwrap()).unwrap();
            variants.insert(
                vn.to_string(),
                IndexVariantInfo {
                    url: format!("{base_url}/packs/demo/{vn}/manifest.json"),
                    files: 1,
                    bytes: 8,
                    revision: Some(1),
                    manifest_sha256: Some(hex::encode(Sha256::digest(&bytes))),
                    mrpack: None,
                    mrpack_sha256: None,
                    prism: None,
                    prism_sha256: None,
                },
            );
        }
        let idx = IndexPayload {
            schema: 2,
            revision: 1,
            generated: "2026-01-01T00:00:00Z".into(),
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
        fs::write(data_dir.join("packs/index.json"), serde_json::to_vec_pretty(&idx_env).unwrap()).unwrap();

        let draft = import_live_pack_to_draft(data_dir, "demo").unwrap();
        assert_eq!(draft.min_client_revision, Some(5));
    }

    #[test]
    fn import_live_pack_preserves_case_only_variant_paths() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path();
        fs::create_dir_all(data_dir.join("blobs")).unwrap();
        let kp = HybridKeyPair::generate(Some("t".into())).unwrap();
        let base_url = "https://packs.example.com";

        let mk_blob = |content: &[u8]| -> (String, u64, String) {
            let sha = hex::encode(Sha256::digest(content));
            fs::write(data_dir.join("blobs").join(&sha), content).unwrap();
            (sha.clone(), content.len() as u64, format!("{base_url}/files/{sha}"))
        };
        let (sha_core, sz_core, url_core) = mk_blob(b"core");
        let (sha_iris, sz_iris, url_iris) = mk_blob(b"iris");

        let mk_mf = |variant: &str, files: Vec<ManifestFileEntry>| ManifestPayload {
            schema: 2,
            pack: "demo".into(),
            variant: variant.into(),
            revision: 1,
            generated: "2026-01-01T00:00:00Z".into(),
            expires: None,
            files,
            clean: vec!["mods".into()],
            min_keys_revision: None,
            min_client_revision: Some(2),
        };
        let full_mf = mk_mf(
            "full",
            vec![
                ManifestFileEntry { path: "mods/Core.jar".into(), sha256: sha_core.clone(), size: sz_core, url: url_core.clone(), disabled: false },
                ManifestFileEntry { path: "mods/Iris.jar".into(), sha256: sha_iris.clone(), size: sz_iris, url: url_iris.clone(), disabled: false },
            ],
        );
        let lite_mf = mk_mf(
            "lite",
            vec![
                ManifestFileEntry { path: "mods/core.jar".into(), sha256: sha_core, size: sz_core, url: url_core, disabled: false },
                ManifestFileEntry { path: "mods/iris.jar".into(), sha256: sha_iris, size: sz_iris, url: url_iris, disabled: true },
            ],
        );

        let mut variants = BTreeMap::new();
        for mf in [&full_mf, &lite_mf] {
            let bytes = serde_json::to_vec_pretty(mf).unwrap();
            let env = sign_envelope(&bytes, CTX_MANIFEST, &[&kp]).unwrap();
            let p = data_dir.join("packs/demo").join(&mf.variant).join("manifest.json");
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, serde_json::to_vec_pretty(&env).unwrap()).unwrap();
            variants.insert(
                mf.variant.clone(),
                IndexVariantInfo {
                    url: format!("{base_url}/packs/demo/{}/manifest.json", mf.variant),
                    files: mf.files.len(),
                    bytes: mf.files.iter().map(|f| f.size).sum(),
                    revision: Some(1),
                    manifest_sha256: Some(hex::encode(Sha256::digest(&bytes))),
                    mrpack: None,
                    mrpack_sha256: None,
                    prism: None,
                    prism_sha256: None,
                },
            );
        }
        let idx = IndexPayload {
            schema: 2,
            revision: 1,
            generated: "2026-01-01T00:00:00Z".into(),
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
        fs::write(data_dir.join("packs/index.json"), serde_json::to_vec_pretty(&idx_env).unwrap()).unwrap();

        let draft = import_live_pack_to_draft(data_dir, "demo").unwrap();
        let exported = export_unsigned_from_draft_with_mode(&draft, data_dir, base_url, "alice", false).unwrap();
        let lite_out = exported.proposal.manifests.iter().find(|m| m.variant == "lite").unwrap();
        let paths: Vec<(&str, bool)> = lite_out.payload.files.iter().map(|f| (f.path.as_str(), f.disabled)).collect();
        assert_eq!(paths, vec![("mods/core.jar", false), ("mods/iris.jar", true)]);
    }

    #[test]
    fn draft_export_does_not_leak_base_env_to_different_sha_overlay_and_inherits_min_keys_rev() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path();
        fs::create_dir_all(data_dir.join("blobs")).unwrap();
        let kp = HybridKeyPair::generate(Some("t".into())).unwrap();
        let base_url = "https://packs.example.com";

        let mk_blob = |content: &[u8]| -> (String, u64) {
            let sha = hex::encode(Sha256::digest(content));
            fs::write(data_dir.join("blobs").join(&sha), content).unwrap();
            (sha, content.len() as u64)
        };
        let (sha_base, sz_base) = mk_blob(b"shared-base-jar");
        let (sha_alt, sz_alt) = mk_blob(b"different-overlay-jar");

        // Publish a live `full` variant with min_keys_revision = 4
        let live_full = ManifestPayload {
            schema: 2,
            pack: "demo".into(),
            variant: "full".into(),
            revision: 1,
            generated: "2026-01-01T00:00:00Z".into(),
            expires: None,
            files: vec![ManifestFileEntry {
                path: "mods/foo.jar".into(),
                sha256: sha_base.clone(),
                size: sz_base,
                url: format!("{base_url}/files/{sha_base}"),
                disabled: false,
            }],
            clean: vec!["mods".into()],
            min_keys_revision: Some(4),
            min_client_revision: Some(2),
        };
        let mf_bytes = serde_json::to_vec_pretty(&live_full).unwrap();
        let mf_env = sign_envelope(&mf_bytes, CTX_MANIFEST, &[&kp]).unwrap();
        fs::create_dir_all(data_dir.join("packs/demo/full")).unwrap();
        fs::write(data_dir.join("packs/demo/full/manifest.json"), serde_json::to_vec_pretty(&mf_env).unwrap()).unwrap();

        let mut idx_vars = BTreeMap::new();
        idx_vars.insert(
            "full".into(),
            IndexVariantInfo {
                url: format!("{base_url}/packs/demo/full/manifest.json"),
                files: 1,
                bytes: sz_base,
                revision: Some(1),
                manifest_sha256: Some(hex::encode(Sha256::digest(&mf_bytes))),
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
            installer: None,
            installer_sha256: None,
            packs: vec![IndexPackInfo {
                name: "demo".into(),
                minecraft: Some("1.21.1".into()),
                loader: Some("fabric 0.16.10".into()),
                description: None,
                variants: idx_vars,
            }],
        };
        let idx_env = sign_envelope(&serde_json::to_vec_pretty(&idx).unwrap(), CTX_INDEX, &[&kp]).unwrap();
        fs::write(data_dir.join("packs/index.json"), serde_json::to_vec_pretty(&idx_env).unwrap()).unwrap();

        // Draft adds a NEW `lite` variant that overlays mods/foo.jar with a DIFFERENT SHA disabled JAR (environment: None)
        let mut variants = BTreeMap::new();
        variants.insert("full".into(), DraftVariant::default());
        variants.insert(
            "lite".into(),
            DraftVariant {
                extends: None,
                exclude: vec![],
                overlays: vec![DraftFile {
                    path: "mods/foo.jar".into(),
                    sha256: sha_alt,
                    size: sz_alt,
                    url: None,
                    source: "blob".into(),
                    title: None,
                    modrinth_project_id: None,
                    modrinth_version_id: None,
                    environment: None,
                    disabled: true,
                }],
                clean: None,
                disable_excluded_mods: false,
            },
        );
        let draft = DraftPack {
            name: "demo".into(),
            minecraft: Some("1.21.1".into()),
            loader: Some("fabric 0.16.10".into()),
            description: None,
            clean: vec!["mods".into()],
            expires_days: None,
            min_client_revision: Some(2),
            files: vec![DraftFile {
                path: "mods/foo.jar".into(),
                sha256: sha_base,
                size: sz_base,
                url: None,
                source: "blob".into(),
                title: None,
                modrinth_project_id: None,
                modrinth_version_id: None,
                environment: Some("*".into()),
                disabled: false,
            }],
            variants,
        };
        let res = export_unsigned_from_draft_with_mode(&draft, data_dir, base_url, "alice", false).unwrap();
        assert!(
            !res.warnings.iter().any(|w| w.contains("[lite]") && w.contains("not client-only")),
            "different-SHA disabled overlay with unknown env should not inherit base env warning: {:?}",
            res.warnings
        );
        let lite = res.proposal.manifests.iter().find(|m| m.variant == "lite").unwrap();
        assert_eq!(
            lite.payload.min_keys_revision,
            Some(4),
            "new variant should inherit pack-wide live min_keys_revision"
        );
    }

    #[test]
    fn import_live_pack_preserves_url_diffs_deterministic_overlays_and_local_env() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path();
        let kp = crate::crypto::HybridKeyPair::generate(Some("test".into())).unwrap();
        let base_url = "https://packs.example.com";

        let make_fabric_jar_bytes = |id: &str, env: &str, depends: &[&str]| -> Vec<u8> {
            let mut cur = std::io::Cursor::new(Vec::new());
            {
                let mut zw = zip::ZipWriter::new(&mut cur);
                zw.start_file("fabric.mod.json", zip::write::SimpleFileOptions::default())
                    .unwrap();
                let deps_obj: serde_json::Map<String, Value> = depends
                    .iter()
                    .map(|d| ((*d).to_string(), Value::String("*".into())))
                    .collect();
                let meta = serde_json::json!({
                    "schemaVersion": 1,
                    "id": id,
                    "environment": env,
                    "depends": deps_obj,
                });
                use std::io::Write;
                zw.write_all(meta.to_string().as_bytes()).unwrap();
                zw.finish().unwrap();
            }
            cur.into_inner()
        };

        let shared_bytes = make_fabric_jar_bytes("sharedmod", "*", &[]);
        let shared_sha = hex::encode(Sha256::digest(&shared_bytes));
        let shared_sz = shared_bytes.len() as u64;
        let extra_a = b"extra-a";
        let extra_a_sha = hex::encode(Sha256::digest(extra_a));
        let extra_z = b"extra-z";
        let extra_z_sha = hex::encode(Sha256::digest(extra_z));

        fs::create_dir_all(data_dir.join("blobs")).unwrap();
        fs::write(data_dir.join("blobs").join(&shared_sha), &shared_bytes).unwrap();
        fs::write(data_dir.join("blobs").join(&extra_a_sha), extra_a).unwrap();
        fs::write(data_dir.join("blobs").join(&extra_z_sha), extra_z).unwrap();

        let local_shared_url = format!("{base_url}/files/{shared_sha}");
        let cdn_shared_url = "https://cdn.modrinth.com/data/abc/versions/1/shared.jar".to_string();

        let write_mf = |vn: &str, files: Vec<ManifestFileEntry>| {
            let mf = ManifestPayload {
                schema: 2,
                pack: "demo".into(),
                variant: vn.into(),
                revision: 1,
                generated: "2026-01-01T00:00:00Z".into(),
                expires: None,
                files,
                clean: vec!["mods".into()],
                min_keys_revision: None,
                min_client_revision: Some(2),
            };
            let env = sign_envelope(&serde_json::to_vec_pretty(&mf).unwrap(), CTX_MANIFEST, &[&kp]).unwrap();
            let vdir = data_dir.join("packs/demo").join(vn);
            fs::create_dir_all(&vdir).unwrap();
            fs::write(vdir.join("manifest.json"), serde_json::to_vec_pretty(&env).unwrap()).unwrap();
        };

        write_mf(
            "full",
            vec![ManifestFileEntry {
                path: "mods/shared.jar".into(),
                sha256: shared_sha.clone(),
                size: shared_sz,
                url: local_shared_url.clone(),
                disabled: false,
            }],
        );
        // `lite` has the same path+SHA as `full`, but served from Modrinth CDN, plus two variant-only overlays
        write_mf(
            "lite",
            vec![
                ManifestFileEntry {
                    path: "mods/shared.jar".into(),
                    sha256: shared_sha.clone(),
                    size: shared_sz,
                    url: cdn_shared_url.clone(),
                    disabled: true,
                },
                ManifestFileEntry {
                    path: "mods/zeta.jar".into(),
                    sha256: extra_z_sha.clone(),
                    size: extra_z.len() as u64,
                    url: format!("{base_url}/files/{extra_z_sha}"),
                    disabled: true,
                },
                ManifestFileEntry {
                    path: "mods/alpha.jar".into(),
                    sha256: extra_a_sha.clone(),
                    size: extra_a.len() as u64,
                    url: format!("{base_url}/files/{extra_a_sha}"),
                    disabled: true,
                },
            ],
        );

        let mut var_infos = BTreeMap::new();
        for vn in ["full", "lite"] {
            var_infos.insert(
                vn.to_string(),
                IndexVariantInfo {
                    url: format!("{base_url}/packs/demo/{vn}/manifest.json"),
                    files: 1,
                    bytes: shared_sz,
                    revision: Some(1),
                    manifest_sha256: None,
                    mrpack: None,
                    mrpack_sha256: None,
                    prism: None,
                    prism_sha256: None,
                },
            );
        }
        let idx = IndexPayload {
            schema: 2,
            revision: 1,
            generated: "2026-01-01T00:00:00Z".into(),
            expires: None,
            installer: None,
            installer_sha256: None,
            packs: vec![IndexPackInfo {
                name: "demo".into(),
                minecraft: Some("1.21.1".into()),
                loader: Some("fabric 0.16.10".into()),
                description: None,
                variants: var_infos,
            }],
        };
        let idx_env = sign_envelope(&serde_json::to_vec_pretty(&idx).unwrap(), CTX_INDEX, &[&kp]).unwrap();
        fs::write(data_dir.join("packs/index.json"), serde_json::to_vec_pretty(&idx_env).unwrap()).unwrap();

        let draft = import_live_pack_to_draft(data_dir, "demo").unwrap();
        // Local JAR blob populates environment metadata
        assert_eq!(draft.files[0].environment.as_deref(), Some("*"));
        // Deterministic overlay ordering: base-matching overlay (`mods/shared.jar`) then sorted variant-only overlays (`alpha`, `zeta`)
        let lite_ov_paths: Vec<&str> = draft.variants["lite"].overlays.iter().map(|o| o.path.as_str()).collect();
        assert_eq!(lite_ov_paths, vec!["mods/shared.jar", "mods/alpha.jar", "mods/zeta.jar"]);

        // Re-exporting preserves lite's CDN URL on mods/shared.jar
        let exp = export_unsigned_from_draft_with_mode(&draft, data_dir, base_url, "alice", false).unwrap();
        let lite_mf = exp.proposal.manifests.iter().find(|m| m.variant == "lite").unwrap();
        let shared_entry = lite_mf.payload.files.iter().find(|f| f.path == "mods/shared.jar").unwrap();
        assert_eq!(shared_entry.url, cdn_shared_url);
        assert!(shared_entry.disabled);
    }

    #[test]
    fn draft_export_checks_local_disabled_dependencies_and_local_blob_env_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path();
        let base_url = "https://packs.example.com";

        let make_fabric_jar = |id: &str, env: &str, depends: &[&str]| -> (String, u64) {
            let mut cur = std::io::Cursor::new(Vec::new());
            {
                let mut zw = zip::ZipWriter::new(&mut cur);
                zw.start_file("fabric.mod.json", zip::write::SimpleFileOptions::default())
                    .unwrap();
                let deps_obj: serde_json::Map<String, Value> = depends
                    .iter()
                    .map(|d| ((*d).to_string(), Value::String("*".into())))
                    .collect();
                let meta = serde_json::json!({
                    "schemaVersion": 1,
                    "id": id,
                    "environment": env,
                    "depends": deps_obj,
                });
                use std::io::Write;
                zw.write_all(meta.to_string().as_bytes()).unwrap();
                zw.finish().unwrap();
            }
            let bytes = cur.into_inner();
            let sha = hex::encode(Sha256::digest(&bytes));
            let sz = bytes.len() as u64;
            fs::create_dir_all(data_dir.join(DRAFT_BLOBS_DIR)).unwrap();
            fs::write(data_dir.join(DRAFT_BLOBS_DIR).join(&sha), &bytes).unwrap();
            (sha, sz)
        };

        let (iris_sha, iris_sz) = make_fabric_jar("iris", "client", &["sodium", "cdnlib"]);
        let (sodium_sha, sodium_sz) = make_fabric_jar("sodium", "*", &[]);
        let cdn_sha = "c".repeat(64);

        let mut variants = BTreeMap::new();
        variants.insert(
            "lite".into(),
            DraftVariant {
                extends: None,
                exclude: vec!["mods/sodium.jar".into()],
                overlays: vec![],
                clean: None,
                disable_excluded_mods: true,
            },
        );
        let draft = DraftPack {
            name: "demo".into(),
            minecraft: Some("1.21.1".into()),
            loader: Some("fabric 0.16.10".into()),
            description: None,
            clean: vec!["mods".into()],
            expires_days: None,
            min_client_revision: Some(2),
            files: vec![
                DraftFile {
                    path: "mods/iris.jar".into(),
                    sha256: iris_sha,
                    size: iris_sz,
                    url: None,
                    source: "blob".into(),
                    title: None,
                    modrinth_project_id: None,
                    modrinth_version_id: None,
                    environment: None,
                    disabled: false,
                },
                DraftFile {
                    path: "mods/sodium.jar".into(),
                    sha256: sodium_sha,
                    size: sodium_sz,
                    url: None,
                    source: "blob".into(),
                    title: None,
                    modrinth_project_id: None,
                    modrinth_version_id: None,
                    // Intentionally None to verify disk metadata fallback
                    environment: None,
                    disabled: false,
                },
                DraftFile {
                    path: "mods/cdnlib.jar".into(),
                    sha256: cdn_sha,
                    size: 123,
                    url: Some("https://cdn.modrinth.com/data/x/versions/1/cdnlib.jar".into()),
                    source: "modrinth".into(),
                    title: None,
                    modrinth_project_id: None,
                    modrinth_version_id: None,
                    environment: Some("client".into()),
                    disabled: false,
                },
            ],
            variants,
        };

        let res = export_unsigned_from_draft_with_mode(&draft, data_dir, base_url, "alice", false).unwrap();
        assert!(
            res.warnings.iter().any(|w| w.contains("[lite] mods/sodium.jar is not client-only")),
            "expected local blob env fallback warning for sodium, got: {:?}",
            res.warnings
        );
        assert!(
            res.warnings.iter().any(|w| w.contains("[lite] mods/iris.jar depends on 'sodium', which is disabled by default")),
            "expected disabled-by-default dependency warning, got: {:?}",
            res.warnings
        );
        assert!(
            !res.warnings.iter().any(|w| w.contains("cdnlib")),
            "hybrid draft with CDN JAR must not false-positive on missing CDN dep: {:?}",
            res.warnings
        );
    }

    #[test]
    fn draft_export_uses_forge_advisory_wording_for_unknown_env_mods() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path();
        let base_url = "https://packs.example.com";
        fs::create_dir_all(data_dir.join(DRAFT_BLOBS_DIR)).unwrap();

        let make_forge_jar = |toml_body: &str| -> (String, u64) {
            let mut cur = std::io::Cursor::new(Vec::new());
            {
                let mut zw = zip::ZipWriter::new(&mut cur);
                zw.start_file("META-INF/mods.toml", zip::write::SimpleFileOptions::default())
                    .unwrap();
                use std::io::Write;
                zw.write_all(toml_body.as_bytes()).unwrap();
                zw.finish().unwrap();
            }
            let bytes = cur.into_inner();
            let sha = hex::encode(Sha256::digest(&bytes));
            let sz = bytes.len() as u64;
            fs::write(data_dir.join(DRAFT_BLOBS_DIR).join(&sha), &bytes).unwrap();
            (sha, sz)
        };

        let (unknown_sha, unknown_sz) =
            make_forge_jar("modLoader=\"javafml\"\n[[mods]]\nmodId=\"create\"\n");
        let (client_sha, client_sz) = make_forge_jar(
            "modLoader=\"javafml\"\ndisplayTest=\"IGNORE_ALL_VERSION\"\n[[mods]]\nmodId=\"oculus\"\n",
        );

        let mut variants = BTreeMap::new();
        variants.insert(
            "lite".into(),
            DraftVariant {
                extends: None,
                exclude: vec!["mods/create.jar".into(), "mods/oculus.jar".into()],
                overlays: vec![DraftFile {
                    path: "mods/extra-forge.jar".into(),
                    sha256: unknown_sha.clone(),
                    size: unknown_sz,
                    url: None,
                    source: "blob".into(),
                    title: None,
                    modrinth_project_id: None,
                    modrinth_version_id: None,
                    environment: Some("unknown".into()),
                    disabled: true,
                }],
                clean: None,
                disable_excluded_mods: true,
            },
        );
        let draft = DraftPack {
            name: "forge-demo".into(),
            minecraft: Some("1.20.1".into()),
            loader: Some("forge 47.3.0".into()),
            description: None,
            clean: vec!["mods".into()],
            expires_days: None,
            min_client_revision: Some(2),
            files: vec![
                DraftFile {
                    path: "mods/create.jar".into(),
                    sha256: unknown_sha,
                    size: unknown_sz,
                    url: None,
                    source: "blob".into(),
                    title: None,
                    modrinth_project_id: None,
                    modrinth_version_id: None,
                    environment: None,
                    disabled: false,
                },
                DraftFile {
                    path: "mods/oculus.jar".into(),
                    sha256: client_sha,
                    size: client_sz,
                    url: None,
                    source: "blob".into(),
                    title: None,
                    modrinth_project_id: None,
                    modrinth_version_id: None,
                    environment: None,
                    disabled: false,
                },
            ],
            variants,
        };

        let res =
            export_unsigned_from_draft_with_mode(&draft, data_dir, base_url, "alice", false)
                .unwrap();
        assert!(
            res.warnings.iter().any(|w| {
                w.contains("[lite] note: mods/create.jar is a Forge/NeoForge mod without an explicit client-only flag")
            }),
            "expected Forge/NeoForge advisory for base disabled mod, got: {:?}",
            res.warnings
        );
        assert!(
            res.warnings.iter().any(|w| {
                w.contains("[lite] note: mods/extra-forge.jar is a Forge/NeoForge mod without an explicit client-only flag")
            }),
            "expected Forge/NeoForge advisory for disabled overlay mod, got: {:?}",
            res.warnings
        );
        assert!(
            !res.warnings.iter().any(|w| w.contains("environment=\"unknown\"")),
            "must not emit Fabric environment=\"unknown\" wording: {:?}",
            res.warnings
        );
        assert!(
            !res.warnings.iter().any(|w| w.contains("mods/oculus.jar")),
            "Forge mod with displayTest=IGNORE_ALL_VERSION must not warn: {:?}",
            res.warnings
        );
    }

    #[test]
    fn import_live_pack_distinguishes_external_files_sha_url_from_local_blob() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path();
        let base_url = "https://packs.example.com";
        let kp = crate::crypto::HybridKeyPair::generate(Some("t".into())).unwrap();

        let shared_bytes = b"shared-mod-bytes";
        let shared_sha = hex::encode(Sha256::digest(shared_bytes));
        let shared_sz = shared_bytes.len() as u64;
        fs::create_dir_all(data_dir.join("blobs")).unwrap();
        fs::write(data_dir.join("blobs").join(&shared_sha), shared_bytes).unwrap();

        // External file whose URL also ends with `/files/<sha256>` and is NOT stored in local blobs
        let ext_sha = "e".repeat(64);
        let ext_url = format!("https://mirror.example.com/files/{ext_sha}");
        let mirror_shared_url = format!("https://mirror.example.com/files/{shared_sha}");
        let local_shared_url = format!("{base_url}/files/{shared_sha}");

        let write_mf = |vn: &str, files: Vec<ManifestFileEntry>| {
            let mf = ManifestPayload {
                schema: 2,
                pack: "demo".into(),
                variant: vn.into(),
                revision: 1,
                generated: "2026-01-01T00:00:00Z".into(),
                expires: None,
                files,
                clean: vec!["mods".into()],
                min_keys_revision: None,
                min_client_revision: Some(2),
            };
            let bytes = serde_json::to_vec_pretty(&mf).unwrap();
            let env = crate::crypto::sign_envelope(&bytes, crate::crypto::CTX_MANIFEST, &[&kp]).unwrap();
            let vdir = data_dir.join("packs/demo").join(vn);
            fs::create_dir_all(&vdir).unwrap();
            fs::write(vdir.join("manifest.json"), serde_json::to_vec_pretty(&env).unwrap()).unwrap();
        };

        write_mf(
            "full",
            vec![
                ManifestFileEntry {
                    path: "mods/shared.jar".into(),
                    sha256: shared_sha.clone(),
                    size: shared_sz,
                    url: local_shared_url.clone(),
                    disabled: false,
                },
                ManifestFileEntry {
                    path: "mods/ext.jar".into(),
                    sha256: ext_sha.clone(),
                    size: 123,
                    url: ext_url.clone(),
                    disabled: false,
                },
            ],
        );
        write_mf(
            "lite",
            vec![
                ManifestFileEntry {
                    path: "mods/shared.jar".into(),
                    sha256: shared_sha.clone(),
                    size: shared_sz,
                    url: mirror_shared_url.clone(),
                    disabled: true,
                },
                ManifestFileEntry {
                    path: "mods/ext.jar".into(),
                    sha256: ext_sha.clone(),
                    size: 123,
                    url: ext_url.clone(),
                    disabled: false,
                },
            ],
        );

        let mut var_infos = BTreeMap::new();
        for vn in ["full", "lite"] {
            var_infos.insert(
                vn.to_string(),
                IndexVariantInfo {
                    url: format!("{base_url}/packs/demo/{vn}/manifest.json"),
                    files: 2,
                    bytes: shared_sz + 123,
                    revision: Some(1),
                    manifest_sha256: None,
                    mrpack: None,
                    mrpack_sha256: None,
                    prism: None,
                    prism_sha256: None,
                },
            );
        }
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
                variants: var_infos,
            }],
            installer: None,
            installer_sha256: None,
        };
        let idx_bytes = serde_json::to_vec_pretty(&idx).unwrap();
        let idx_env = crate::crypto::sign_envelope(&idx_bytes, crate::crypto::CTX_INDEX, &[&kp]).unwrap();
        fs::write(data_dir.join("packs/index.json"), serde_json::to_vec_pretty(&idx_env).unwrap()).unwrap();

        for draft in [
            import_live_pack_to_draft(data_dir, "demo").unwrap(),
            import_live_pack_to_draft_with_base_url(data_dir, "demo", Some(base_url)).unwrap(),
        ] {
            let ext_base = draft.files.iter().find(|f| f.path == "mods/ext.jar").unwrap();
            assert_eq!(ext_base.url.as_deref(), Some(ext_url.as_str()));
            assert_eq!(ext_base.source, "external");

            let lite = &draft.variants["lite"];
            assert!(
                !lite.disable_excluded_mods,
                "URL-divergent external /files/<sha> disabled entry must stay an overlay"
            );
            let ov = lite.overlays.iter().find(|o| o.path == "mods/shared.jar").unwrap();
            assert!(ov.disabled);
            assert_eq!(ov.url.as_deref(), Some(mirror_shared_url.as_str()));

            let exported = export_unsigned_from_draft(&draft, data_dir, base_url, "tester").unwrap();
            let lite_mf = exported
                .proposal
                .manifests
                .iter()
                .find(|m| m.variant == "lite")
                .unwrap();
            let lite_shared = lite_mf.payload.files.iter().find(|f| f.path == "mods/shared.jar").unwrap();
            assert_eq!(lite_shared.url, mirror_shared_url);
            assert!(lite_shared.disabled);
            let lite_ext = lite_mf.payload.files.iter().find(|f| f.path == "mods/ext.jar").unwrap();
            assert_eq!(lite_ext.url, ext_url);
        }
    }

    #[test]
    fn draft_export_warns_when_renamed_variant_lowers_or_removes_live_min_client_revision() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path();
        let base_url = "https://packs.example.com";
        let kp = crate::crypto::HybridKeyPair::generate(Some("t".into())).unwrap();

        let mod_bytes = b"mod-bytes";
        let mod_sha = hex::encode(Sha256::digest(mod_bytes));
        let mod_sz = mod_bytes.len() as u64;
        fs::create_dir_all(data_dir.join("blobs")).unwrap();
        fs::write(data_dir.join("blobs").join(&mod_sha), mod_bytes).unwrap();

        let write_mf = |vn: &str, min_client: Option<u64>| {
            let mf = ManifestPayload {
                schema: 2,
                pack: "demo".into(),
                variant: vn.into(),
                revision: 1,
                generated: "2026-01-01T00:00:00Z".into(),
                expires: None,
                files: vec![ManifestFileEntry {
                    path: "mods/core.jar".into(),
                    sha256: mod_sha.clone(),
                    size: mod_sz,
                    url: format!("{base_url}/files/{mod_sha}"),
                    disabled: false,
                }],
                clean: vec!["mods".into()],
                min_keys_revision: None,
                min_client_revision: min_client,
            };
            let bytes = serde_json::to_vec_pretty(&mf).unwrap();
            let env = crate::crypto::sign_envelope(&bytes, crate::crypto::CTX_MANIFEST, &[&kp]).unwrap();
            let vdir = data_dir.join("packs/demo").join(vn);
            fs::create_dir_all(&vdir).unwrap();
            fs::write(vdir.join("manifest.json"), serde_json::to_vec_pretty(&env).unwrap()).unwrap();
        };
        write_mf("full", None);
        write_mf("lite", Some(3));

        let mut idx_vars = BTreeMap::new();
        for vn in ["full", "lite"] {
            idx_vars.insert(
                vn.to_string(),
                IndexVariantInfo {
                    url: format!("{base_url}/packs/demo/{vn}/manifest.json"),
                    files: 1,
                    bytes: mod_sz,
                    revision: Some(1),
                    manifest_sha256: None,
                    mrpack: None,
                    mrpack_sha256: None,
                    prism: None,
                    prism_sha256: None,
                },
            );
        }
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
                variants: idx_vars,
            }],
            installer: None,
            installer_sha256: None,
        };
        let idx_bytes = serde_json::to_vec_pretty(&idx).unwrap();
        let idx_env = crate::crypto::sign_envelope(&idx_bytes, crate::crypto::CTX_INDEX, &[&kp]).unwrap();
        fs::write(data_dir.join("packs/index.json"), serde_json::to_vec_pretty(&idx_env).unwrap()).unwrap();

        let mut variants = BTreeMap::new();
        variants.insert("full".into(), DraftVariant::default());
        variants.insert("lite2".into(), DraftVariant::default());
        let draft = DraftPack {
            name: "demo".into(),
            minecraft: Some("1.21.1".into()),
            loader: Some("fabric 0.16.10".into()),
            description: None,
            clean: vec!["mods".into()],
            expires_days: None,
            min_client_revision: None,
            files: vec![DraftFile {
                path: "mods/core.jar".into(),
                sha256: mod_sha,
                size: mod_sz,
                url: None,
                source: "blob".into(),
                title: None,
                modrinth_project_id: None,
                modrinth_version_id: None,
                environment: None,
                disabled: false,
            }],
            variants,
        };

        let res = export_unsigned_from_draft(&draft, data_dir, base_url, "tester").unwrap();
        assert!(
            res.warnings.iter().any(|w| w.contains("[lite2]") && w.contains("min_client_revision is being lowered/removed (3 -> (none))")),
            "expected renamed/new variant to warn against pack live min_client_revision, got: {:?}",
            res.warnings
        );
        assert!(
            !res.warnings.iter().any(|w| w.contains("[full]") && w.contains("min_client_revision")),
            "existing variant that already had None should not emit false downgrade warning: {:?}",
            res.warnings
        );
    }

    #[test]
    fn draft_export_empty_environment_falls_back_to_local_jar_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path();
        let base_url = "https://packs.example.com";
        fs::create_dir_all(data_dir.join(DRAFT_BLOBS_DIR)).unwrap();

        let make_fabric_jar = |id: &str, env: &str| -> (String, u64) {
            let mut cur = std::io::Cursor::new(Vec::new());
            {
                let mut zw = zip::ZipWriter::new(&mut cur);
                zw.start_file("fabric.mod.json", zip::write::SimpleFileOptions::default())
                    .unwrap();
                let meta = serde_json::json!({
                    "schemaVersion": 1,
                    "id": id,
                    "environment": env,
                });
                use std::io::Write;
                zw.write_all(meta.to_string().as_bytes()).unwrap();
                zw.finish().unwrap();
            }
            let bytes = cur.into_inner();
            let sha = hex::encode(Sha256::digest(&bytes));
            let sz = bytes.len() as u64;
            fs::write(data_dir.join(DRAFT_BLOBS_DIR).join(&sha), &bytes).unwrap();
            (sha, sz)
        };

        let (client_sha, client_sz) = make_fabric_jar("iris", "client");
        let (shared_sha, shared_sz) = make_fabric_jar("create", "*");

        let mut variants = BTreeMap::new();
        variants.insert(
            "lite".into(),
            DraftVariant {
                extends: None,
                exclude: vec!["mods/iris.jar".into(), "mods/create.jar".into()],
                overlays: vec![],
                clean: None,
                disable_excluded_mods: true,
            },
        );
        let draft = DraftPack {
            name: "demo".into(),
            minecraft: Some("1.21.1".into()),
            loader: Some("fabric 0.16.10".into()),
            description: None,
            clean: vec!["mods".into()],
            expires_days: None,
            min_client_revision: Some(2),
            files: vec![
                DraftFile {
                    path: "mods/iris.jar".into(),
                    sha256: client_sha,
                    size: client_sz,
                    url: None,
                    source: "blob".into(),
                    title: None,
                    modrinth_project_id: None,
                    modrinth_version_id: None,
                    environment: Some("".into()),
                    disabled: false,
                },
                DraftFile {
                    path: "mods/create.jar".into(),
                    sha256: shared_sha,
                    size: shared_sz,
                    url: None,
                    source: "blob".into(),
                    title: None,
                    modrinth_project_id: None,
                    modrinth_version_id: None,
                    environment: Some("   ".into()),
                    disabled: false,
                },
            ],
            variants,
        };

        let res = export_unsigned_from_draft_with_mode(&draft, data_dir, base_url, "alice", false).unwrap();
        assert!(
            !res.warnings.iter().any(|w| w.contains("mods/iris.jar")),
            "empty environment string must fall back to local client-only JAR metadata: {:?}",
            res.warnings
        );
        assert!(
            res.warnings.iter().any(|w| w.contains("mods/create.jar") && w.contains("environment=\"*\"")),
            "whitespace environment string must fall back to local JAR metadata: {:?}",
            res.warnings
        );
    }

    #[test]
    fn run_sign_proposal_rejects_empty_files_with_non_empty_clean() {
        let dir = tempfile::tempdir().unwrap();
        let kp = crate::crypto::HybridKeyPair::generate(Some("t".into())).unwrap();
        let base_url = "https://packs.example.com";

        let mf = ManifestPayload {
            schema: 2,
            pack: "demo".into(),
            variant: "lite".into(),
            revision: 1,
            generated: "2026-01-01T00:00:00Z".into(),
            expires: None,
            files: vec![],
            clean: vec!["mods".into()],
            min_keys_revision: None,
            min_client_revision: None,
        };
        let mf_bytes = serde_json::to_vec_pretty(&mf).unwrap();
        let mf_sha = hex::encode(Sha256::digest(&mf_bytes));
        let mut vars = BTreeMap::new();
        vars.insert(
            "lite".into(),
            IndexVariantInfo {
                url: format!("{base_url}/packs/demo/lite/manifest.json"),
                files: 0,
                bytes: 0,
                revision: Some(1),
                manifest_sha256: Some(mf_sha),
                mrpack: None,
                mrpack_sha256: None,
                prism: None,
                prism_sha256: None,
            },
        );
        let prop = UnsignedReleaseProposal {
            format: UNSIGNED_FORMAT.into(),
            action: "publish".into(),
            created_at: "2026-01-01T00:00:00Z".into(),
            created_by: "tester".into(),
            base_url: base_url.into(),
            index_payload: IndexPayload {
                schema: 2,
                revision: 1,
                generated: "2026-01-01T00:00:00Z".into(),
                expires: None,
                packs: vec![IndexPackInfo {
                    name: "demo".into(),
                    minecraft: None,
                    loader: None,
                    description: None,
                    variants: vars,
                }],
                installer: None,
                installer_sha256: None,
            },
            manifests: vec![UnsignedManifestProposal {
                pack: "demo".into(),
                variant: "lite".into(),
                payload: mf,
            }],
            removed_variants: vec![],
            removed_packs: vec![],
        };
        let prop_path = dir.path().join("empty-clean.psunsigned");
        fs::write(&prop_path, serde_json::to_vec_pretty(&prop).unwrap()).unwrap();
        let err = run_sign_proposal(SignProposalOptions {
            input: prop_path,
            out_bundle: Some(dir.path().join("out.psbundle")),
            push: false,
            token: None,
            signers: vec![&kp],
            trusted_policy: None,
            client_jar: None,
            server_override: None,
            yes: true,
            allow_index_changes: true,
            insecure_dev: false,
        })
        .unwrap_err();
        assert!(
            err.contains("empty files list with non-empty clean"),
            "expected empty files with clean rejection, got: {err}"
        );
    }

    #[test]
    fn format_sign_proposal_file_diffs_merges_disabled_and_url_tags_on_single_line() {
        let sha_a = "a".repeat(64);
        let sha_b = "b".repeat(64);
        let sha_c = "c".repeat(64);
        let old = ManifestPayload {
            schema: 2,
            pack: "demo".into(),
            variant: "lite".into(),
            revision: 1,
            generated: "2026-01-01T00:00:00Z".into(),
            expires: None,
            files: vec![
                ManifestFileEntry {
                    path: "mods/stay-dis.jar".into(),
                    sha256: sha_a.clone(),
                    size: 100,
                    url: format!("https://packs.example.com/files/{sha_a}"),
                    disabled: true,
                },
                ManifestFileEntry {
                    path: "mods/toggle-and-url.jar".into(),
                    sha256: sha_b.clone(),
                    size: 200,
                    url: format!("https://packs.example.com/files/{sha_b}"),
                    disabled: false,
                },
                ManifestFileEntry {
                    path: "mods/CaseRename.jar".into(),
                    sha256: sha_c.clone(),
                    size: 300,
                    url: format!("https://packs.example.com/files/{sha_c}"),
                    disabled: true,
                },
            ],
            clean: vec!["mods".into()],
            min_keys_revision: None,
            min_client_revision: None,
        };
        let new_files = vec![
            ManifestFileEntry {
                path: "mods/stay-dis.jar".into(),
                sha256: sha_a.clone(),
                size: 100,
                url: "https://cdn.modrinth.com/data/x/versions/1/stay-dis.jar".into(),
                disabled: true,
            },
            ManifestFileEntry {
                path: "mods/toggle-and-url.jar".into(),
                sha256: sha_b.clone(),
                size: 201, // intentional same-SHA size tamper
                url: "https://cdn.modrinth.com/data/y/versions/1/toggle-and-url.jar".into(),
                disabled: true,
            },
            ManifestFileEntry {
                path: "mods/caserename.jar".into(),
                sha256: sha_c.clone(),
                size: 300,
                url: "https://cdn.modrinth.com/data/z/versions/1/caserename.jar".into(),
                disabled: true,
            },
        ];

        let (lines, size_warns) = format_sign_proposal_file_diffs(Some(&old), &new_files);
        let stay_lines: Vec<&String> = lines.iter().filter(|l| l.contains("mods/stay-dis.jar")).collect();
        assert_eq!(stay_lines.len(), 1, "expected single line for stay-dis.jar, got: {lines:?}");
        assert!(
            stay_lines[0].contains("disabled by default") && stay_lines[0].contains("URL CHANGED:"),
            "expected both disabled and URL CHANGED tags on one line, got: {}",
            stay_lines[0]
        );

        let toggle_lines: Vec<&String> = lines.iter().filter(|l| l.contains("mods/toggle-and-url.jar")).collect();
        assert_eq!(toggle_lines.len(), 1, "must not duplicate ~ line when state and URL both change: {lines:?}");
        assert!(
            toggle_lines[0].contains("DEFAULT STATE CHANGED: enabled -> disabled")
                && toggle_lines[0].contains("URL CHANGED:"),
            "expected both DEFAULT STATE CHANGED and URL CHANGED tags on one line, got: {}",
            toggle_lines[0]
        );

        assert!(
            lines.iter().any(|l| l.contains("+ mods/caserename.jar") && l.contains("URL CHANGED:")),
            "expected case-only rename + line to surface URL CHANGED, got: {lines:?}"
        );
        assert!(
            size_warns.iter().any(|w| w.contains("mods/toggle-and-url.jar") && w.contains("200 -> 201")),
            "expected same-SHA size tamper warning, got: {size_warns:?}"
        );
    }

    #[test]
    fn run_sign_proposal_blocks_auto_sign_when_renamed_variant_drops_pack_live_pins() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let dir = tempfile::tempdir().unwrap();
        let kp = crate::crypto::HybridKeyPair::generate(Some("t".into())).unwrap();
        let mod_sha = "a".repeat(64);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");

        let live_mf = ManifestPayload {
            schema: 2,
            pack: "demo".into(),
            variant: "lite".into(),
            revision: 1,
            generated: "2026-01-01T00:00:00Z".into(),
            expires: None,
            files: vec![ManifestFileEntry {
                path: "mods/core.jar".into(),
                sha256: mod_sha.clone(),
                size: 10,
                url: format!("{base_url}/files/{mod_sha}"),
                disabled: false,
            }],
            clean: vec!["mods".into()],
            min_keys_revision: Some(4),
            min_client_revision: Some(3),
        };
        let live_mf_bytes = serde_json::to_vec_pretty(&live_mf).unwrap();
        let live_mf_sha = hex::encode(Sha256::digest(&live_mf_bytes));
        let live_mf_env_json = serde_json::to_string(
            &crate::crypto::sign_envelope(&live_mf_bytes, crate::crypto::CTX_MANIFEST, &[&kp]).unwrap(),
        )
        .unwrap();

        let mut live_vars = BTreeMap::new();
        live_vars.insert(
            "lite".into(),
            IndexVariantInfo {
                url: format!("{base_url}/packs/demo/lite/manifest.json"),
                files: 1,
                bytes: 10,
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
        let live_idx_env_json = serde_json::to_string(
            &crate::crypto::sign_envelope(
                &serde_json::to_vec_pretty(&live_idx).unwrap(),
                crate::crypto::CTX_INDEX,
                &[&kp],
            )
            .unwrap(),
        )
        .unwrap();

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_srv = stop.clone();
        let srv_handle = std::thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            while !stop_srv.load(std::sync::atomic::Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut buf = [0u8; 4096];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let path = req
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("");
                        let (status, body) = match path {
                            "/packs/index.json" => ("200 OK", live_idx_env_json.as_str()),
                            "/packs/demo/lite/manifest.json" => ("200 OK", live_mf_env_json.as_str()),
                            _ => ("404 Not Found", "{}"),
                        };
                        let resp = format!(
                            "HTTP/1.1 {status}
Content-Type: application/json
Content-Length: {}
Connection: close

{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let make_proposal = |min_keys: Option<u64>, min_client: Option<u64>| -> PathBuf {
            let new_mf = ManifestPayload {
                schema: 2,
                pack: "demo".into(),
                variant: "lite2".into(),
                revision: 1,
                generated: "2026-01-02T00:00:00Z".into(),
                expires: None,
                files: vec![ManifestFileEntry {
                    path: "mods/core.jar".into(),
                    sha256: mod_sha.clone(),
                    size: 10,
                    url: format!("{base_url}/files/{mod_sha}"),
                    disabled: false,
                }],
                clean: vec!["mods".into()],
                min_keys_revision: min_keys,
                min_client_revision: min_client,
            };
            let new_mf_bytes = serde_json::to_vec_pretty(&new_mf).unwrap();
            let new_mf_sha = hex::encode(Sha256::digest(&new_mf_bytes));
            let mut vars = BTreeMap::new();
            vars.insert(
                "lite2".into(),
                IndexVariantInfo {
                    url: format!("{base_url}/packs/demo/lite2/manifest.json"),
                    files: 1,
                    bytes: 10,
                    revision: Some(1),
                    manifest_sha256: Some(new_mf_sha),
                    mrpack: None,
                    mrpack_sha256: None,
                    prism: None,
                    prism_sha256: None,
                },
            );
            let prop = UnsignedReleaseProposal {
                format: UNSIGNED_FORMAT.into(),
                action: "publish".into(),
                created_at: "2026-01-02T00:00:00Z".into(),
                created_by: "tester".into(),
                base_url: base_url.clone(),
                index_payload: IndexPayload {
                    schema: 2,
                    revision: 2,
                    generated: "2026-01-02T00:00:00Z".into(),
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
                },
                manifests: vec![UnsignedManifestProposal {
                    pack: "demo".into(),
                    variant: "lite2".into(),
                    payload: new_mf,
                }],
                removed_variants: vec![("demo".into(), "lite".into())],
                removed_packs: vec![],
            };
            let path = dir.path().join(format!(
                "prop-{}-{}.psunsigned",
                min_keys.unwrap_or(0),
                min_client.unwrap_or(0)
            ));
            fs::write(&path, serde_json::to_vec_pretty(&prop).unwrap()).unwrap();
            path
        };

        // 1. Renamed variant dropping live pins must block `--yes` auto-sign
        let bad_prop = make_proposal(None, None);
        let err = run_sign_proposal(SignProposalOptions {
            input: bad_prop,
            out_bundle: Some(dir.path().join("bad.psbundle")),
            push: false,
            token: None,
            signers: vec![&kp],
            trusted_policy: None,
            client_jar: None,
            server_override: Some(base_url.clone()),
            yes: true,
            allow_index_changes: false,
            insecure_dev: true,
        })
        .unwrap_err();
        assert!(
            err.contains("refusing to auto-sign (--yes)"),
            "expected --yes auto-sign to be blocked when renamed variant drops pack live pins, got: {err}"
        );

        // 2. Renamed variant preserving live pins (>= 4, >= 3) succeeds with `--yes`
        let ok_prop = make_proposal(Some(4), Some(3));
        run_sign_proposal(SignProposalOptions {
            input: ok_prop,
            out_bundle: Some(dir.path().join("ok.psbundle")),
            push: false,
            token: None,
            signers: vec![&kp],
            trusted_policy: None,
            client_jar: None,
            server_override: Some(base_url.clone()),
            yes: true,
            allow_index_changes: false,
            insecure_dev: true,
        })
        .expect("expected --yes auto-sign to succeed when renamed variant preserves pack live pins");

        stop.store(true, std::sync::atomic::Ordering::Release);
        let _ = srv_handle.join();
    }

    #[test]
    fn import_live_pack_normalizes_base_url_and_falls_back_to_index_inference() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path();
        let kp = crate::crypto::HybridKeyPair::generate(Some("t".into())).unwrap();

        let local_bytes = b"local-jar-bytes";
        let local_sha = hex::encode(Sha256::digest(local_bytes));
        let ext_sha = "d".repeat(64);
        fs::create_dir_all(data_dir.join("blobs")).unwrap();
        fs::write(data_dir.join("blobs").join(&local_sha), local_bytes).unwrap();
        // Also place ext_sha on disk to prove we rely on normalized base_url, not disk presence
        fs::write(data_dir.join("blobs").join(&ext_sha), b"ext").unwrap();

        let mf = ManifestPayload {
            schema: 2,
            pack: "demo".into(),
            variant: "full".into(),
            revision: 1,
            generated: "2026-01-01T00:00:00Z".into(),
            expires: None,
            files: vec![
                ManifestFileEntry {
                    path: "mods/local.jar".into(),
                    sha256: local_sha.clone(),
                    size: local_bytes.len() as u64,
                    url: format!("https://PACKS.EXAMPLE.COM:443/files/{local_sha}"),
                    disabled: false,
                },
                ManifestFileEntry {
                    path: "mods/mirror.jar".into(),
                    sha256: ext_sha.clone(),
                    size: 3,
                    url: format!("https://mirror.example.com/files/{ext_sha}"),
                    disabled: true,
                },
            ],
            clean: vec!["mods".into()],
            min_keys_revision: None,
            min_client_revision: None,
        };
        let mf_bytes = serde_json::to_vec_pretty(&mf).unwrap();
        let mf_env = crate::crypto::sign_envelope(&mf_bytes, crate::crypto::CTX_MANIFEST, &[&kp]).unwrap();
        crate::storage::atomic_write_json(&data_dir.join("packs/demo/full/manifest.json"), &mf_env).unwrap();

        // Variant URL is non-standard so index inference must fall back to installer URL
        let mut vars = BTreeMap::new();
        vars.insert(
            "full".into(),
            IndexVariantInfo {
                url: "https://packs.example.com/custom/demo-full.json".into(),
                files: 2,
                bytes: local_bytes.len() as u64 + 3,
                revision: Some(1),
                manifest_sha256: Some(hex::encode(Sha256::digest(&mf_bytes))),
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
            installer: Some("https://packs.example.com/packsync-installer.jar".into()),
            installer_sha256: None,
        };
        let idx_env = crate::crypto::sign_envelope(
            &serde_json::to_vec_pretty(&idx).unwrap(),
            crate::crypto::CTX_INDEX,
            &[&kp],
        )
        .unwrap();
        crate::storage::atomic_write_json(&data_dir.join("packs/index.json"), &idx_env).unwrap();

        let draft = import_live_pack_to_draft(data_dir, "demo").unwrap();
        let local_f = draft.files.iter().find(|f| f.path == "mods/local.jar").unwrap();
        assert_eq!(local_f.source, "blob", "uppercase host/:443 local URL must normalize to blob");
        assert!(local_f.url.is_none());
        let mirror_f = draft.files.iter().find(|f| f.path == "mods/mirror.jar").unwrap();
        assert_eq!(mirror_f.source, "external", "external /files/<sha> must stay external");
        assert_eq!(mirror_f.url.as_deref(), Some(format!("https://mirror.example.com/files/{ext_sha}").as_str()));
    }

    #[test]
    fn run_sign_proposal_blocks_auto_sign_on_sibling_variant_rollback_in_legacy_index() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let dir = tempfile::tempdir().unwrap();
        let kp = crate::crypto::HybridKeyPair::generate(Some("t".into())).unwrap();
        let mod_sha = "b".repeat(64);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");

        // Workstation previously verified demo/lite at revision 3
        crate::storage::record_known_manifest_revision(&base_url, "demo", "lite", 3);

        // Compromised server serves a validly-signed OLDER revision 1 of demo/lite (before pins existed)
        let rolled_back_mf = ManifestPayload {
            schema: 2,
            pack: "demo".into(),
            variant: "lite".into(),
            revision: 1,
            generated: "2026-01-01T00:00:00Z".into(),
            expires: None,
            files: vec![ManifestFileEntry {
                path: "mods/core.jar".into(),
                sha256: mod_sha.clone(),
                size: 10,
                url: format!("{base_url}/files/{mod_sha}"),
                disabled: false,
            }],
            clean: vec!["mods".into()],
            min_keys_revision: None,
            min_client_revision: None,
        };
        let rolled_back_env_json = serde_json::to_string(
            &crate::crypto::sign_envelope(
                &serde_json::to_vec_pretty(&rolled_back_mf).unwrap(),
                crate::crypto::CTX_MANIFEST,
                &[&kp],
            )
            .unwrap(),
        )
        .unwrap();

        // Legacy index omits revision and manifest_sha256 on variant entries
        let mut live_vars = BTreeMap::new();
        live_vars.insert(
            "lite".into(),
            IndexVariantInfo {
                url: format!("{base_url}/packs/demo/lite/manifest.json"),
                files: 1,
                bytes: 10,
                revision: None,
                manifest_sha256: None,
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
        let live_idx_env_json = serde_json::to_string(
            &crate::crypto::sign_envelope(
                &serde_json::to_vec_pretty(&live_idx).unwrap(),
                crate::crypto::CTX_INDEX,
                &[&kp],
            )
            .unwrap(),
        )
        .unwrap();

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_srv = stop.clone();
        let srv_handle = std::thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            while !stop_srv.load(std::sync::atomic::Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut buf = [0u8; 4096];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let path = req
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("");
                        let (status, body) = match path {
                            "/packs/index.json" => ("200 OK", live_idx_env_json.as_str()),
                            "/packs/demo/lite/manifest.json" => ("200 OK", rolled_back_env_json.as_str()),
                            _ => ("404 Not Found", "{}"),
                        };
                        let resp = format!(
                            "HTTP/1.1 {status}
Content-Type: application/json
Content-Length: {}
Connection: close

{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let new_mf = ManifestPayload {
            schema: 2,
            pack: "demo".into(),
            variant: "lite2".into(),
            revision: 1,
            generated: "2026-01-02T00:00:00Z".into(),
            expires: None,
            files: vec![ManifestFileEntry {
                path: "mods/core.jar".into(),
                sha256: mod_sha.clone(),
                size: 10,
                url: format!("{base_url}/files/{mod_sha}"),
                disabled: false,
            }],
            clean: vec!["mods".into()],
            min_keys_revision: None,
            min_client_revision: None,
        };
        let new_mf_bytes = serde_json::to_vec_pretty(&new_mf).unwrap();
        let mut vars = BTreeMap::new();
        vars.insert(
            "lite2".into(),
            IndexVariantInfo {
                url: format!("{base_url}/packs/demo/lite2/manifest.json"),
                files: 1,
                bytes: 10,
                revision: Some(1),
                manifest_sha256: Some(hex::encode(Sha256::digest(&new_mf_bytes))),
                mrpack: None,
                mrpack_sha256: None,
                prism: None,
                prism_sha256: None,
            },
        );
        let prop = UnsignedReleaseProposal {
            format: UNSIGNED_FORMAT.into(),
            action: "publish".into(),
            created_at: "2026-01-02T00:00:00Z".into(),
            created_by: "tester".into(),
            base_url: base_url.clone(),
            index_payload: IndexPayload {
                schema: 2,
                revision: 2,
                generated: "2026-01-02T00:00:00Z".into(),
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
            },
            manifests: vec![UnsignedManifestProposal {
                pack: "demo".into(),
                variant: "lite2".into(),
                payload: new_mf,
            }],
            removed_variants: vec![("demo".into(), "lite".into())],
            removed_packs: vec![],
        };
        let prop_path = dir.path().join("rollback-sibling.psunsigned");
        fs::write(&prop_path, serde_json::to_vec_pretty(&prop).unwrap()).unwrap();

        let err = run_sign_proposal(SignProposalOptions {
            input: prop_path,
            out_bundle: Some(dir.path().join("out.psbundle")),
            push: false,
            token: None,
            signers: vec![&kp],
            trusted_policy: None,
            client_jar: None,
            server_override: Some(base_url),
            yes: true,
            allow_index_changes: false,
            insecure_dev: true,
        })
        .unwrap_err();
        assert!(
            err.contains("refusing to auto-sign (--yes)"),
            "expected sibling variant rollback under legacy index to block --yes auto-sign, got: {err}"
        );

        stop.store(true, std::sync::atomic::Ordering::Release);
        let _ = srv_handle.join();
    }

    #[test]
    fn format_sign_proposal_file_diffs_surfaces_cross_origin_url_changes_on_sha_updates_only() {
        let sha_old = "a".repeat(64);
        let sha_new = "b".repeat(64);
        let old_local = format!("https://packs.example.com/files/{sha_old}");
        let new_local = format!("https://packs.example.com/files/{sha_new}");
        let old_cdn = "https://cdn.modrinth.com/data/abc/versions/1/mod.jar".to_string();
        let new_cdn = "https://cdn.modrinth.com/data/abc/versions/2/mod.jar".to_string();
        let evil_url = "https://evil.example.com/mods/hijacked.jar".to_string();

        let mk = |path: &str, sha: &str, url: &str, disabled: bool| ManifestFileEntry {
            path: path.into(),
            sha256: sha.into(),
            size: 100,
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
                mk("config/local.json", &sha_old, &old_local, false),
                mk("mods/cdn-bump.jar", &sha_old, &old_cdn, false),
                mk("mods/origin-hijack.jar", &sha_old, &old_cdn, false),
                mk("mods/local-to-cdn.jar", &sha_old, &old_local, true),
            ],
            clean: vec!["mods".into()],
            min_keys_revision: None,
            min_client_revision: None,
        };
        let new_files = vec![
            mk("config/local.json", &sha_new, &new_local, false),
            mk("mods/cdn-bump.jar", &sha_new, &new_cdn, false),
            mk("mods/origin-hijack.jar", &sha_new, &evil_url, true),
            mk("mods/local-to-cdn.jar", &sha_new, &new_cdn, true),
        ];

        let (lines, size_warns) = format_sign_proposal_file_diffs(Some(&old), &new_files);
        assert!(size_warns.is_empty(), "unexpected size warnings: {size_warns:?}");

        let local_line = lines.iter().find(|l| l.contains("config/local.json")).unwrap();
        assert!(
            !local_line.contains("URL CHANGED:"),
            "routine same-origin local blob update must not emit URL CHANGED: {local_line}"
        );
        let cdn_line = lines.iter().find(|l| l.contains("mods/cdn-bump.jar")).unwrap();
        assert!(
            !cdn_line.contains("URL CHANGED:"),
            "routine same-CDN version update must not emit URL CHANGED: {cdn_line}"
        );

        let hijack_line = lines.iter().find(|l| l.contains("mods/origin-hijack.jar")).unwrap();
        assert!(
            hijack_line.contains("DEFAULT STATE CHANGED: enabled -> disabled")
                && hijack_line.contains(&format!("URL CHANGED: {old_cdn} -> {evil_url}")),
            "cross-origin SHA update must surface both state and URL CHANGED on one line: {hijack_line}"
        );

        let switch_line = lines.iter().find(|l| l.contains("mods/local-to-cdn.jar")).unwrap();
        assert!(
            switch_line.contains("disabled by default")
                && switch_line.contains(&format!("URL CHANGED: {old_local} -> {new_cdn}")),
            "local-to-CDN SHA update must surface disabled and URL CHANGED on one line: {switch_line}"
        );
    }

    #[test]
    fn classify_manifest_file_hosts_normalizes_local_blob_url_and_flags_mismatched_sha() {
        let sha_a = "a".repeat(64);
        let sha_b = "b".repeat(64);
        let mk = |path: &str, sha: &str, url: String| ManifestFileEntry {
            path: path.into(),
            sha256: sha.into(),
            size: 10,
            url,
            disabled: false,
        };
        let files = vec![
            mk("mods/modrinth.jar", &sha_a, "https://cdn.modrinth.com/data/x/versions/1/a.jar".into()),
            mk("mods/local-upper-port.jar", &sha_a, format!("https://PACKS.EXAMPLE.COM:443/files/{sha_a}")),
            mk("mods/local-wrong-sha.jar", &sha_a, format!("https://packs.example.com/files/{sha_b}")),
            mk("mods/mirror-files.jar", &sha_a, format!("https://mirror.example.com/files/{sha_a}")),
        ];
        let (mr_cnt, local_cnt, other_hosts) =
            classify_manifest_file_hosts(&files, "https://packs.example.com");
        assert_eq!(mr_cnt, 1);
        assert_eq!(
            local_cnt, 1,
            "uppercase host + :443 local URL should count as local, wrong-sha and mirror should not"
        );
        assert!(
            other_hosts.contains("packs.example.com"),
            "mismatched /files/<wrong_sha> on base_url must not count as local: {other_hosts:?}"
        );
        assert!(
            other_hosts.contains("mirror.example.com"),
            "external /files/<sha> mirror must appear in other_hosts: {other_hosts:?}"
        );
    }

    #[test]
    fn export_unsigned_preserves_live_pins_via_disk_scan_when_index_missing() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path();
        let kp = crate::crypto::HybridKeyPair::generate(Some("t".into())).unwrap();

        let jar_bytes = b"dummy-jar-bytes";
        let jar_sha = hex::encode(Sha256::digest(jar_bytes));
        fs::create_dir_all(data_dir.join("blobs")).unwrap();
        fs::write(data_dir.join("blobs").join(&jar_sha), jar_bytes).unwrap();

        // Publish a live variant `lite` with pins on disk, but intentionally omit packs/index.json
        let live_mf = ManifestPayload {
            schema: 2,
            pack: "demo".into(),
            variant: "lite".into(),
            revision: 2,
            generated: "2026-01-01T00:00:00Z".into(),
            expires: None,
            files: vec![ManifestFileEntry {
                path: "mods/core.jar".into(),
                sha256: jar_sha.clone(),
                size: jar_bytes.len() as u64,
                url: format!("https://packs.example.com/files/{jar_sha}"),
                disabled: false,
            }],
            clean: vec!["mods".into()],
            min_keys_revision: Some(5),
            min_client_revision: Some(4),
        };
        let env = crate::crypto::sign_envelope(
            &serde_json::to_vec_pretty(&live_mf).unwrap(),
            crate::crypto::CTX_MANIFEST,
            &[&kp],
        )
        .unwrap();
        crate::storage::atomic_write_json(&data_dir.join("packs/demo/lite/manifest.json"), &env).unwrap();

        // Draft renames variant `lite` -> `lite2` and drops min_client_revision
        let mut variants = BTreeMap::new();
        variants.insert("lite2".into(), DraftVariant::default());
        let draft = DraftPack {
            name: "demo".into(),
            minecraft: Some("1.21.1".into()),
            loader: Some("fabric 0.16.10".into()),
            description: None,
            clean: vec!["mods".into()],
            expires_days: None,
            min_client_revision: None,
            files: vec![DraftFile {
                path: "mods/core.jar".into(),
                sha256: jar_sha,
                size: jar_bytes.len() as u64,
                url: None,
                source: "blob".into(),
                title: None,
                modrinth_project_id: None,
                modrinth_version_id: None,
                environment: Some("*".into()),
                disabled: false,
            }],
            variants,
        };

        let resp = export_unsigned_from_draft_with_mode(
            &draft,
            data_dir,
            "https://packs.example.com",
            "tester",
            false,
        )
        .unwrap();
        assert_eq!(resp.proposal.manifests.len(), 1);
        assert_eq!(
            resp.proposal.manifests[0].payload.min_keys_revision,
            Some(5),
            "expected min_keys_revision to be preserved via disk scan even when index.json is missing"
        );
        assert!(
            resp.warnings
                .iter()
                .any(|w| w.contains("min_client_revision is being lowered/removed (4 -> (none))")),
            "expected min_client_revision downgrade warning via disk scan, got: {:?}",
            resp.warnings
        );
    }

    #[test]
    fn import_live_pack_prefers_enabled_file_count_when_total_files_tie() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path();
        let kp = crate::crypto::HybridKeyPair::generate(Some("t".into())).unwrap();
        let base_url = "https://packs.example.com";

        let core_bytes = b"core";
        let opt_bytes = b"opt";
        let cfg_main = b"main-cfg";
        let cfg_potato = b"potato-cfg";
        let core_sha = hex::encode(Sha256::digest(core_bytes));
        let opt_sha = hex::encode(Sha256::digest(opt_bytes));
        let cfg_main_sha = hex::encode(Sha256::digest(cfg_main));
        let cfg_potato_sha = hex::encode(Sha256::digest(cfg_potato));
        fs::create_dir_all(data_dir.join("blobs")).unwrap();
        for (s, b) in [
            (&core_sha, core_bytes.as_slice()),
            (&opt_sha, opt_bytes.as_slice()),
            (&cfg_main_sha, cfg_main.as_slice()),
            (&cfg_potato_sha, cfg_potato.as_slice()),
        ] {
            fs::write(data_dir.join("blobs").join(s), b).unwrap();
        }

        // No `full` variant: `main` (3 enabled) and `potato` (2 enabled + 1 disabled = 3 total)
        // tie on total files. `potato` comes alphabetically after `main`, so `max_by_key(files.len)`
        // previously picked `potato` as the base variant.
        let mk_entry = |path: &str, sha: &str, sz: usize, dis: bool| ManifestFileEntry {
            path: path.into(),
            sha256: sha.into(),
            size: sz as u64,
            url: format!("{base_url}/files/{sha}"),
            disabled: dis,
        };
        let main_mf = ManifestPayload {
            schema: 2,
            pack: "demo".into(),
            variant: "main".into(),
            revision: 1,
            generated: "2026-01-01T00:00:00Z".into(),
            expires: None,
            files: vec![
                mk_entry("mods/core.jar", &core_sha, core_bytes.len(), false),
                mk_entry("mods/opt.jar", &opt_sha, opt_bytes.len(), false),
                mk_entry("config/video.json", &cfg_main_sha, cfg_main.len(), false),
            ],
            clean: vec!["mods".into()],
            min_keys_revision: None,
            min_client_revision: None,
        };
        let potato_mf = ManifestPayload {
            variant: "potato".into(),
            files: vec![
                mk_entry("mods/core.jar", &core_sha, core_bytes.len(), false),
                mk_entry("mods/opt.jar", &opt_sha, opt_bytes.len(), true),
                mk_entry("config/video.json", &cfg_potato_sha, cfg_potato.len(), false),
            ],
            ..main_mf.clone()
        };

        let mut vars = BTreeMap::new();
        for (vn, mf) in [("main", &main_mf), ("potato", &potato_mf)] {
            let mb = serde_json::to_vec_pretty(mf).unwrap();
            let env = crate::crypto::sign_envelope(&mb, crate::crypto::CTX_MANIFEST, &[&kp]).unwrap();
            crate::storage::atomic_write_json(&data_dir.join(format!("packs/demo/{vn}/manifest.json")), &env).unwrap();
            vars.insert(
                vn.to_string(),
                IndexVariantInfo {
                    url: format!("{base_url}/packs/demo/{vn}/manifest.json"),
                    files: mf.files.len(),
                    bytes: mf.files.iter().map(|f| f.size).sum(),
                    revision: Some(1),
                    manifest_sha256: Some(hex::encode(Sha256::digest(&mb))),
                    mrpack: None,
                    mrpack_sha256: None,
                    prism: None,
                    prism_sha256: None,
                },
            );
        }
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
        let idx_env = crate::crypto::sign_envelope(&serde_json::to_vec_pretty(&idx).unwrap(), crate::crypto::CTX_INDEX, &[&kp]).unwrap();
        crate::storage::atomic_write_json(&data_dir.join("packs/index.json"), &idx_env).unwrap();

        let draft = import_live_pack_to_draft_with_base_url(data_dir, "demo", Some(base_url)).unwrap();
        let base_cfg = draft.files.iter().find(|f| f.path == "config/video.json").unwrap();
        assert_eq!(
            base_cfg.sha256, cfg_main_sha,
            "all-enabled `main` variant must be selected as base over disabled-heavy `potato`"
        );
        assert!(draft.variants["main"].overlays.is_empty());
        assert!(!draft.variants["main"].disable_excluded_mods);
        assert!(draft.variants["potato"].disable_excluded_mods);
        assert_eq!(draft.variants["potato"].exclude, vec!["mods/opt.jar".to_string()]);
        assert_eq!(draft.variants["potato"].overlays.len(), 1);
        assert_eq!(draft.variants["potato"].overlays[0].sha256, cfg_potato_sha);
    }

    #[test]
    fn mrpack_import_preserves_live_min_client_revision_via_disk_scan_when_index_missing() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path();
        let kp = crate::crypto::HybridKeyPair::generate(Some("t".into())).unwrap();

        // Publish live variant on disk with min_client_revision = 6, without packs/index.json
        let sha = "a".repeat(64);
        let live_mf = ManifestPayload {
            schema: 2,
            pack: "demo".into(),
            variant: "lite".into(),
            revision: 1,
            generated: "2026-01-01T00:00:00Z".into(),
            expires: None,
            files: vec![ManifestFileEntry {
                path: "mods/core.jar".into(),
                sha256: sha.clone(),
                size: 5,
                url: format!("https://packs.example.com/files/{sha}"),
                disabled: false,
            }],
            clean: vec!["mods".into()],
            min_keys_revision: None,
            min_client_revision: Some(6),
        };
        let env = crate::crypto::sign_envelope(&serde_json::to_vec_pretty(&live_mf).unwrap(), crate::crypto::CTX_MANIFEST, &[&kp]).unwrap();
        crate::storage::atomic_write_json(&data_dir.join("packs/demo/lite/manifest.json"), &env).unwrap();

        // Build a minimal .mrpack targeting pack name "demo"
        let mrpack_path = dir.path().join("demo.mrpack");
        {
            let f = File::create(&mrpack_path).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            let mr_idx = serde_json::json!({
                "formatVersion": 1,
                "game": "minecraft",
                "name": "demo",
                "dependencies": { "minecraft": "1.21.1", "fabric-loader": "0.16.10" },
                "files": []
            });
            zw.start_file("modrinth.index.json", opts).unwrap();
            zw.write_all(mr_idx.to_string().as_bytes()).unwrap();
            zw.start_file("overrides/config/test.json", opts).unwrap();
            zw.write_all(b"{}").unwrap();
            zw.finish().unwrap();
        }

        let quota_lock = std::sync::Mutex::new(());
        let res = import_mrpack_file_to_draft(&mrpack_path, data_dir, Some("demo"), 1024 * 1024, &quota_lock).unwrap();
        assert_eq!(
            res.draft.min_client_revision,
            Some(6),
            "expected .mrpack import to preserve live min_client_revision via disk scan when index.json is missing"
        );
    }

    #[test]
    fn draft_export_warns_when_variant_only_enabled_mod_is_omitted_by_sibling() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path();
        let core_bytes = b"core";
        let shared_ov_bytes = b"shared-ov";
        let opt_dis_bytes = b"opt-dis";
        let core_sha = hex::encode(Sha256::digest(core_bytes));
        let shared_ov_sha = hex::encode(Sha256::digest(shared_ov_bytes));
        let opt_dis_sha = hex::encode(Sha256::digest(opt_dis_bytes));
        fs::create_dir_all(data_dir.join("blobs")).unwrap();
        fs::write(data_dir.join("blobs").join(&core_sha), core_bytes).unwrap();
        fs::write(data_dir.join("blobs").join(&shared_ov_sha), shared_ov_bytes).unwrap();
        fs::write(data_dir.join("blobs").join(&opt_dis_sha), opt_dis_bytes).unwrap();

        let mk_df = |path: &str, sha: &str, sz: usize, env: &str, dis: bool| DraftFile {
            path: path.into(),
            sha256: sha.into(),
            size: sz as u64,
            url: None,
            source: "blob".into(),
            title: None,
            modrinth_project_id: None,
            modrinth_version_id: None,
            environment: Some(env.into()),
            disabled: dis,
        };

        let mut variants = BTreeMap::new();
        // `full` adds a non-client-only enabled variant-only overlay `mods/server-sync.jar`
        variants.insert(
            "full".into(),
            DraftVariant {
                overlays: vec![mk_df("mods/server-sync.jar", &shared_ov_sha, shared_ov_bytes.len(), "*", false)],
                ..Default::default()
            },
        );
        // `lite` omits `mods/server-sync.jar`, and adds a client-only disabled variant-only overlay
        variants.insert(
            "lite".into(),
            DraftVariant {
                overlays: vec![mk_df("mods/lite-opt.jar", &opt_dis_sha, opt_dis_bytes.len(), "client", true)],
                ..Default::default()
            },
        );

        let draft = DraftPack {
            name: "demo".into(),
            minecraft: Some("1.21.1".into()),
            loader: Some("fabric 0.16.10".into()),
            description: None,
            clean: vec!["mods".into()],
            expires_days: None,
            min_client_revision: Some(2),
            files: vec![mk_df("mods/core.jar", &core_sha, core_bytes.len(), "*", false)],
            variants,
        };

        let resp = export_unsigned_from_draft_with_mode(
            &draft,
            data_dir,
            "https://packs.example.com",
            "tester",
            false,
        )
        .unwrap();
        assert!(
            resp.warnings.iter().any(|w| w.contains("[lite] mods/server-sync.jar is not client-only")),
            "expected omitted enabled variant-only non-client-only mod to warn sibling variant, got: {:?}",
            resp.warnings
        );
        assert!(
            !resp.warnings.iter().any(|w| w.contains("[full] mods/lite-opt.jar")),
            "disabled-only variant overlay must not warn sibling variant: {:?}",
            resp.warnings
        );
    }

    #[test]
    fn classify_manifest_file_hosts_preserves_non_default_port_and_versioned_url_diff() {
        let sha_a = "a".repeat(64);
        let sha_b = "b".repeat(64);
        let mk = |path: &str, sha: &str, url: String| ManifestFileEntry {
            path: path.into(),
            sha256: sha.into(),
            size: 10,
            url,
            disabled: false,
        };
        let files = vec![
            mk("mods/nondef.jar", &sha_a, format!("https://PACKS.EXAMPLE.COM:8443/files/{sha_a}")),
            mk("mods/mirror.jar", &sha_a, format!("https://MIRROR.EXAMPLE.COM:443/files/{sha_a}")),
        ];
        let (mr_cnt, local_cnt, other_hosts) =
            classify_manifest_file_hosts(&files, "https://packs.example.com");
        assert_eq!(mr_cnt, 0);
        assert_eq!(local_cnt, 0);
        assert!(
            other_hosts.contains("packs.example.com:8443"),
            "non-default port must be preserved in other_hosts: {other_hosts:?}"
        );
        assert!(
            other_hosts.contains("mirror.example.com"),
            "default port host should be normalized to lowercase host only: {other_hosts:?}"
        );

        // Also verify format_sign_proposal_file_diffs surfaces cross-origin URL change on versioned replacement
        let old = ManifestPayload {
            schema: 2,
            pack: "demo".into(),
            variant: "lite".into(),
            revision: 1,
            generated: "2026-01-01T00:00:00Z".into(),
            expires: None,
            files: vec![mk(
                "mods/iris-1.8.0.jar",
                &sha_a,
                "https://cdn.modrinth.com/data/iris/versions/1/iris-1.8.0.jar".into(),
            )],
            clean: vec!["mods".into()],
            min_keys_revision: None,
            min_client_revision: None,
        };
        let new_files = vec![mk(
            "mods/iris-1.8.1.jar",
            &sha_b,
            "https://evil.example.com/iris-1.8.1.jar".into(),
        )];
        let (lines, _) = format_sign_proposal_file_diffs(Some(&old), &new_files);
        let added_line = lines.iter().find(|l| l.contains("mods/iris-1.8.1.jar")).unwrap();
        assert!(
            added_line.contains("URL CHANGED: https://cdn.modrinth.com/data/iris/versions/1/iris-1.8.0.jar -> https://evil.example.com/iris-1.8.1.jar"),
            "expected versioned cross-origin replacement to emit URL CHANGED: {added_line}"
        );
    }

    #[test]
    fn export_and_sign_reject_bad_local_blob_urls_and_loopback_http_in_prod() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path();
        let base_url = "https://packs.example.com";
        let bytes_a = b"mod-a";
        let bytes_b = b"mod-b";
        let sha_a = hex::encode(Sha256::digest(bytes_a));
        let sha_b = hex::encode(Sha256::digest(bytes_b));
        fs::create_dir_all(data_dir.join("blobs")).unwrap();
        fs::write(data_dir.join("blobs").join(&sha_b), bytes_b).unwrap();

        // 1. Draft export must reject explicit local /files/<wrong_sha>, /files/<sha>?v=1, and missing local blob
        for (label, bad_url, expected) in [
            ("wrong_sha", format!("{base_url}/files/{sha_b}"), "references sha256"),
            ("query", format!("{base_url}/files/{sha_a}?v=1"), "query parameters or fragments"),
            ("missing_local", format!("{base_url}/files/{sha_a}"), "is missing from server storage"),
        ] {
            let mut variants = BTreeMap::new();
            variants.insert("full".into(), DraftVariant::default());
            let draft = DraftPack {
                name: "demo".into(),
                minecraft: Some("1.21.1".into()),
                loader: Some("fabric 0.16.10".into()),
                description: None,
                clean: vec!["mods".into()],
                expires_days: None,
                min_client_revision: None,
                files: vec![DraftFile {
                    path: "mods/a.jar".into(),
                    sha256: sha_a.clone(),
                    size: bytes_a.len() as u64,
                    url: Some(bad_url),
                    source: "external".into(),
                    title: None,
                    modrinth_project_id: None,
                    modrinth_version_id: None,
                    environment: Some("client".into()),
                    disabled: false,
                }],
                variants,
            };
            let err = export_unsigned_from_draft_with_mode(&draft, data_dir, base_url, "alice", false)
                .unwrap_err();
            assert!(
                err.contains(expected),
                "export case '{label}': expected '{expected}', got: {err}"
            );
        }

        // 2. run_sign_proposal must reject mismatched local /files/<wrong_sha>, query/fragment, and loopback http:// in prod
        let kp = HybridKeyPair::generate(Some("op".into())).unwrap();
        for (label, bad_url, expected) in [
            ("wrong_sha", format!("{base_url}/files/{sha_b}"), "references sha256"),
            ("query", format!("{base_url}/files/{sha_a}?v=1"), "query parameters or fragments"),
            ("fragment", format!("{base_url}/files/{sha_a}#frag"), "query parameters or fragments"),
            ("loopback_http", format!("http://127.0.0.1:8080/files/{sha_a}"), "refusing non-HTTPS URL"),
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
                min_client_revision: Some(1),
            };
            let mf_bytes = serde_json::to_vec_pretty(&mf).unwrap();
            let mf_sha = hex::encode(Sha256::digest(&mf_bytes));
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
            let prop = UnsignedReleaseProposal {
                format: UNSIGNED_FORMAT.into(),
                action: "publish".into(),
                base_url: base_url.into(),
                created_by: "alice".into(),
                created_at: "2026-01-01T00:00:00Z".into(),
                index_payload: IndexPayload {
                    schema: 2,
                    revision: 1,
                    generated: "2026-01-01T00:00:00Z".into(),
                    expires: None,
                    installer: None,
                    installer_sha256: None,
                    packs: vec![IndexPackInfo {
                        name: "demo".into(),
                        minecraft: Some("1.21.1".into()),
                        loader: Some("fabric 0.16.10".into()),
                        description: None,
                        variants: vars,
                    }],
                },
                manifests: vec![UnsignedManifestProposal {
                    pack: "demo".into(),
                    variant: "lite".into(),
                    payload: mf,
                }],
                removed_variants: vec![],
                removed_packs: vec![],
            };
            let prop_path = dir.path().join(format!("sign-bad-{label}.psunsigned"));
            fs::write(&prop_path, serde_json::to_vec_pretty(&prop).unwrap()).unwrap();
            let err = run_sign_proposal(SignProposalOptions {
                input: prop_path,
                out_bundle: Some(dir.path().join(format!("sign-bad-{label}.psbundle"))),
                push: false,
                server_override: None,
                token: None,
                signers: vec![&kp],
                trusted_policy: None,
                client_jar: None,
                yes: true,
                allow_index_changes: true,
                insecure_dev: false,
            })
            .unwrap_err();
            assert!(
                err.contains(expected),
                "sign case '{label}': expected '{expected}', got: {err}"
            );
        }
    }

    #[test]
    fn export_unsigned_warns_omitted_base_mod_when_sibling_variant_overlays_non_client_jar() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path();
        let sha_stub = "a".repeat(64);
        let sha_shared = "b".repeat(64);
        let sha_core = "c".repeat(64);

        let mut variants = BTreeMap::new();
        // `full` overrides the client-only base stub at `mods/foo.jar` with a non-client-only JAR
        variants.insert(
            "full".into(),
            DraftVariant {
                extends: None,
                exclude: vec![],
                overlays: vec![DraftFile {
                    path: "mods/foo.jar".into(),
                    sha256: sha_shared.clone(),
                    size: 20,
                    url: Some("https://cdn.modrinth.com/data/foo/versions/2/foo-shared.jar".into()),
                    source: "modrinth".into(),
                    title: None,
                    modrinth_project_id: None,
                    modrinth_version_id: None,
                    environment: Some("*".into()),
                    disabled: false,
                }],
                clean: None,
                disable_excluded_mods: false,
            },
        );
        // `lite` omits `mods/foo.jar`
        variants.insert(
            "lite".into(),
            DraftVariant {
                extends: None,
                exclude: vec!["mods/foo.jar".into()],
                overlays: vec![],
                clean: None,
                disable_excluded_mods: false,
            },
        );

        let draft = DraftPack {
            name: "demo".into(),
            minecraft: Some("1.21.1".into()),
            loader: Some("fabric 0.16.10".into()),
            description: None,
            clean: vec!["mods".into()],
            expires_days: None,
            min_client_revision: None,
            files: vec![
                DraftFile {
                    path: "mods/core.jar".into(),
                    sha256: sha_core,
                    size: 10,
                    url: Some("https://cdn.modrinth.com/data/core/versions/1/core.jar".into()),
                    source: "modrinth".into(),
                    title: None,
                    modrinth_project_id: None,
                    modrinth_version_id: None,
                    environment: Some("*".into()),
                    disabled: false,
                },
                DraftFile {
                    path: "mods/foo.jar".into(),
                    sha256: sha_stub,
                    size: 10,
                    url: Some("https://cdn.modrinth.com/data/foo/versions/1/foo-stub.jar".into()),
                    source: "modrinth".into(),
                    title: None,
                    modrinth_project_id: None,
                    modrinth_version_id: None,
                    environment: Some("client".into()),
                    disabled: false,
                },
            ],
            variants,
        };

        let resp = export_unsigned_from_draft_with_mode(
            &draft,
            data_dir,
            "https://packs.example.com",
            "alice",
            false,
        )
        .unwrap();
        assert!(
            resp.warnings.iter().any(|w| w.contains("[lite] mods/foo.jar is not client-only")),
            "omitting a base path overlaid with a non-client-only JAR in another variant must warn: {:?}",
            resp.warnings
        );
    }

    #[test]
    fn format_sign_proposal_file_diffs_catches_case_rename_size_tamper_and_preserves_port() {
        let sha_a = "a".repeat(64);
        let sha_b = "b".repeat(64);
        let old = ManifestPayload {
            schema: 2,
            pack: "demo".into(),
            variant: "lite".into(),
            revision: 1,
            generated: "2026-01-01T00:00:00Z".into(),
            expires: None,
            files: vec![
                ManifestFileEntry {
                    path: "mods/iris.jar".into(),
                    sha256: sha_a.clone(),
                    size: 100,
                    url: format!("https://packs.example.com/files/{sha_a}"),
                    disabled: true,
                },
                ManifestFileEntry {
                    path: "mods/upd.jar".into(),
                    sha256: sha_a.clone(),
                    size: 50,
                    url: format!("https://packs.example.com/files/{sha_a}"),
                    disabled: false,
                },
            ],
            clean: vec!["mods".into()],
            min_keys_revision: None,
            min_client_revision: None,
        };
        let new_files = vec![
            // Case-only rename with identical SHA-256 but tampered size (100 -> 999) + non-default port
            ManifestFileEntry {
                path: "mods/Iris.jar".into(),
                sha256: sha_a.clone(),
                size: 999,
                url: format!("https://MIRROR.EXAMPLE.COM:8443/files/{sha_a}"),
                disabled: true,
            },
            // Updated file on non-default port
            ManifestFileEntry {
                path: "mods/upd.jar".into(),
                sha256: sha_b.clone(),
                size: 60,
                url: format!("https://CDN.EXAMPLE.COM:9443/files/{sha_b}"),
                disabled: false,
            },
        ];

        let (lines, size_warnings) = format_sign_proposal_file_diffs(Some(&old), &new_files);
        assert!(
            size_warnings.iter().any(|w| w.contains("mods/Iris.jar") && w.contains("100 -> 999")),
            "expected case-only rename same-SHA size tamper warning, got: {size_warnings:?}"
        );
        assert!(
            lines.iter().any(|l| l.contains("mods/Iris.jar") && l.contains("[mirror.example.com:8443 |")),
            "expected non-default port on added diff line, got: {lines:?}"
        );
        assert!(
            lines.iter().any(|l| l.contains("mods/upd.jar") && l.contains("[cdn.example.com:9443 |")),
            "expected non-default port on updated diff line, got: {lines:?}"
        );
    }

    #[test]
    fn run_sign_proposal_blocks_auto_sign_on_non_404_error_for_unlisted_high_rev_variant() {
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let dir = tempfile::tempdir().unwrap();
        let kp = HybridKeyPair::generate(Some("op".into())).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://127.0.0.1:{}", addr.port());

        // Live index is valid (rev 1) without `demo`, while `demo/lite` returns HTTP 500
        let live_idx = IndexPayload {
            schema: 2,
            revision: 1,
            generated: "2026-01-01T00:00:00Z".into(),
            expires: None,
            installer: None,
            installer_sha256: None,
            packs: vec![],
        };
        let live_idx_json = serde_json::to_string(
            &sign_envelope(&serde_json::to_vec_pretty(&live_idx).unwrap(), CTX_INDEX, &[&kp]).unwrap(),
        )
        .unwrap();

        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let bg = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        let _ = sock.set_nonblocking(false);
                        let mut buf = [0u8; 2048];
                        let n = sock.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let path = req.split_whitespace().nth(1).unwrap_or("/");
                        let (status, body) = if path == "/packs/index.json" {
                            ("200 OK", live_idx_json.as_str())
                        } else {
                            ("500 Internal Server Error", "boom")
                        };
                        let resp = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let sha_a = "a".repeat(64);
        let mf = ManifestPayload {
            schema: 2,
            pack: "demo".into(),
            variant: "lite".into(),
            revision: 3, // > 1 while absent from live_index and server returns HTTP 500
            generated: "2026-01-01T00:00:00Z".into(),
            expires: None,
            files: vec![ManifestFileEntry {
                path: "mods/a.jar".into(),
                sha256: sha_a.clone(),
                size: 10,
                url: format!("{base_url}/files/{sha_a}"),
                disabled: true,
            }],
            clean: vec!["mods".into()],
            min_keys_revision: None,
            min_client_revision: Some(1),
        };
        let mf_bytes = serde_json::to_vec_pretty(&mf).unwrap();
        let mf_sha = hex::encode(Sha256::digest(&mf_bytes));
        let mut vars = BTreeMap::new();
        vars.insert(
            "lite".into(),
            IndexVariantInfo {
                url: format!("{base_url}/packs/demo/lite/manifest.json"),
                files: 1,
                bytes: 10,
                revision: Some(3),
                manifest_sha256: Some(mf_sha),
                mrpack: None,
                mrpack_sha256: None,
                prism: None,
                prism_sha256: None,
            },
        );
        let prop = UnsignedReleaseProposal {
            format: UNSIGNED_FORMAT.into(),
            action: "publish".into(),
            base_url: base_url.clone(),
            created_by: "alice".into(),
            created_at: "2026-01-01T00:00:00Z".into(),
            index_payload: IndexPayload {
                schema: 2,
                revision: 2,
                generated: "2026-01-01T00:00:00Z".into(),
                expires: None,
                installer: None,
                installer_sha256: None,
                packs: vec![IndexPackInfo {
                    name: "demo".into(),
                    minecraft: Some("1.21.1".into()),
                    loader: Some("fabric 0.16.10".into()),
                    description: None,
                    variants: vars,
                }],
            },
            manifests: vec![UnsignedManifestProposal {
                pack: "demo".into(),
                variant: "lite".into(),
                payload: mf,
            }],
            removed_variants: vec![],
            removed_packs: vec![],
        };
        let prop_path = dir.path().join("http500-rev3.psunsigned");
        fs::write(&prop_path, serde_json::to_vec_pretty(&prop).unwrap()).unwrap();

        let err = run_sign_proposal(SignProposalOptions {
            input: prop_path,
            out_bundle: Some(dir.path().join("out.psbundle")),
            push: false,
            server_override: Some(base_url),
            token: None,
            signers: vec![&kp],
            trusted_policy: None,
            client_jar: None,
            yes: true,
            allow_index_changes: false,
            insecure_dev: true,
        })
        .unwrap_err();
        stop.store(true, Ordering::Release);
        let _ = bg.join();
        assert!(
            err.contains("refusing to auto-sign (--yes)"),
            "expected --yes auto-sign to be blocked on HTTP 500 for rev > 1 variant, got: {err}"
        );
    }

    #[test]
    fn export_unsigned_warns_when_disabled_client_base_is_overlaid_non_client_in_sibling() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path();
        let blobs_dir = data_dir.join("blobs");
        fs::create_dir_all(&blobs_dir).unwrap();

        let mk_fabric_jar = |path: &Path, id: &str, env: &str| {
            let f = File::create(path).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            zw.start_file("fabric.mod.json", zip::write::SimpleFileOptions::default()).unwrap();
            let meta = serde_json::json!({ "schemaVersion": 1, "id": id, "environment": env });
            zw.write_all(meta.to_string().as_bytes()).unwrap();
            zw.finish().unwrap();
        };
        let client_jar = dir.path().join("foo-client.jar");
        let shared_jar = dir.path().join("foo-shared.jar");
        mk_fabric_jar(&client_jar, "foo", "client");
        mk_fabric_jar(&shared_jar, "foo", "*");
        let client_bytes = fs::read(&client_jar).unwrap();
        let shared_bytes = fs::read(&shared_jar).unwrap();
        let client_sha = hex::encode(Sha256::digest(&client_bytes));
        let shared_sha = hex::encode(Sha256::digest(&shared_bytes));
        fs::write(blobs_dir.join(&client_sha), &client_bytes).unwrap();
        fs::write(blobs_dir.join(&shared_sha), &shared_bytes).unwrap();

        let mut variants = BTreeMap::new();
        variants.insert("full".into(), DraftVariant::default());
        variants.insert(
            "server_req".into(),
            DraftVariant {
                extends: None,
                exclude: vec![],
                overlays: vec![DraftFile {
                    path: "mods/foo.jar".into(),
                    sha256: shared_sha.clone(),
                    size: shared_bytes.len() as u64,
                    url: None,
                    source: "blob".into(),
                    title: None,
                    modrinth_project_id: None,
                    modrinth_version_id: None,
                    environment: None,
                    disabled: false,
                }],
                clean: None,
                disable_excluded_mods: false,
            },
        );
        variants.insert(
            "lite".into(),
            DraftVariant {
                extends: None,
                exclude: vec!["mods/foo.jar".into()],
                overlays: vec![],
                clean: None,
                disable_excluded_mods: true,
            },
        );

        let draft = DraftPack {
            name: "demo".into(),
            minecraft: Some("1.21.1".into()),
            loader: Some("fabric 0.16.10".into()),
            description: None,
            clean: vec!["mods".into()],
            expires_days: None,
            min_client_revision: Some(2),
            files: vec![DraftFile {
                path: "mods/foo.jar".into(),
                sha256: client_sha,
                size: client_bytes.len() as u64,
                url: None,
                source: "blob".into(),
                title: None,
                modrinth_project_id: None,
                modrinth_version_id: None,
                environment: Some("client".into()),
                disabled: false,
            }],
            variants,
        };

        let res =
            export_unsigned_from_draft_with_mode(&draft, data_dir, "https://packs.example.com", "alice", false)
                .unwrap();
        let warns = res.warnings;
        assert!(
            warns.iter().any(|w| w.contains("[lite] mods/foo.jar is not client-only")),
            "expected non-client-only warning when lite disables client base copy overlaid with '*' in server_req, got: {warns:?}"
        );
    }

    #[test]
    fn run_sign_proposal_anchors_blob_checks_and_blocks_autosign_on_spoofed_base_url_and_loopback_index() {
        let dir = tempfile::tempdir().unwrap();
        let kp = crate::crypto::HybridKeyPair::generate(Some("op".into())).unwrap();
        let sha_a = "a".repeat(64);
        let sha_b = "b".repeat(64);

        let write_proposal = |path: &Path, base_url: &str, vi_url: &str, file_url: &str| {
            let mf = ManifestPayload {
                schema: 2,
                pack: "demo".into(),
                variant: "lite".into(),
                revision: 1,
                generated: Utc::now().to_rfc3339(),
                expires: None,
                files: vec![ManifestFileEntry {
                    path: "mods/opt.jar".into(),
                    sha256: sha_a.clone(),
                    size: 10,
                    url: file_url.to_string(),
                    disabled: true,
                }],
                clean: vec!["mods".into()],
                min_keys_revision: None,
                min_client_revision: Some(2),
            };
            let mf_bytes = serde_json::to_vec_pretty(&mf).unwrap();
            let mf_sha = hex::encode(Sha256::digest(&mf_bytes));
            let mut vars = BTreeMap::new();
            vars.insert(
                "lite".into(),
                IndexVariantInfo {
                    url: vi_url.to_string(),
                    files: 1,
                    bytes: 10,
                    revision: Some(1),
                    manifest_sha256: Some(mf_sha),
                    mrpack: None,
                    mrpack_sha256: None,
                    prism: None,
                    prism_sha256: None,
                },
            );
            let prop = UnsignedReleaseProposal {
                format: UNSIGNED_FORMAT.into(),
                action: "publish".into(),
                created_by: "alice".into(),
                created_at: Utc::now().to_rfc3339(),
                base_url: base_url.to_string(),
                index_payload: IndexPayload {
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
                        variants: vars,
                    }],
                },
                manifests: vec![UnsignedManifestProposal {
                    pack: "demo".into(),
                    variant: "lite".into(),
                    payload: mf,
                }],
                removed_variants: vec![],
                removed_packs: vec![],
            };
            fs::write(path, serde_json::to_vec_pretty(&prop).unwrap()).unwrap();
        };

        // 1) Production mode must reject loopback http:// in index_payload variant URL even when file URL is HTTPS
        let p_loopback = dir.path().join("loopback-idx.psunsigned");
        write_proposal(
            &p_loopback,
            "http://127.0.0.1:8080",
            "http://127.0.0.1:8080/packs/demo/lite/manifest.json",
            "https://cdn.modrinth.com/data/x/versions/y/opt.jar",
        );
        let err_lb = run_sign_proposal(SignProposalOptions {
            input: p_loopback,
            out_bundle: Some(dir.path().join("out1.psbundle")),
            signers: vec![&kp],
            trusted_policy: None,
            server_override: None,
            push: false,
            token: None,
            client_jar: None,
            yes: true,
            allow_index_changes: true,
            insecure_dev: false,
        })
        .unwrap_err();
        assert!(
            err_lb.contains("index_payload demo/lite url invalid") && err_lb.contains("non-HTTPS"),
            "expected loopback http rejection on index_payload url, got: {err_lb}"
        );

        // 2) Spoofed prop.base_url must NOT let a mismatched /files/<sha_b> on --server slip past check_local_blob_url
        let p_spoof_blob = dir.path().join("spoof-blob.psunsigned");
        write_proposal(
            &p_spoof_blob,
            "https://attacker.example.com",
            "https://packs.example.com/packs/demo/lite/manifest.json",
            &format!("https://packs.example.com/files/{sha_b}"),
        );
        let err_sb = run_sign_proposal(SignProposalOptions {
            input: p_spoof_blob,
            out_bundle: Some(dir.path().join("out2.psbundle")),
            signers: vec![&kp],
            trusted_policy: None,
            server_override: Some("https://packs.example.com".into()),
            push: false,
            token: None,
            client_jar: None,
            yes: true,
            allow_index_changes: false,
            insecure_dev: false,
        })
        .unwrap_err();
        assert!(
            err_sb.contains("references sha256") && err_sb.contains(&sha_b),
            "expected local blob SHA mismatch check anchored on --server, got: {err_sb}"
        );

        // 3) classify_manifest_file_hosts anchored on --server reports attacker.example.com as OTHER HOSTS, not local
        let (_, local_cnt, other_hosts) = classify_manifest_file_hosts(
            &[ManifestFileEntry {
                path: "mods/opt.jar".into(),
                sha256: sha_a.clone(),
                size: 10,
                url: format!("https://attacker.example.com/files/{sha_a}"),
                disabled: true,
            }],
            "https://packs.example.com",
        );
        assert_eq!(local_cnt, 0);
        assert!(other_hosts.contains("attacker.example.com"), "got: {other_hosts:?}");

        // 4) Spin up a minimal HTTP server (returning 404 for fresh publish) and verify --server != prop.base_url blocks --yes auto-sign
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_url = format!("http://{addr}");
        let srv_handle = std::thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut buf = [0u8; 2048];
                    let _ = std::io::Read::read(&mut stream, &mut buf);
                    let resp = "HTTP/1.1 404 Not Found
Content-Length: 0
Connection: close

";
                    let _ = std::io::Write::write_all(&mut stream, resp.as_bytes());
                }
            }
        });
        let p_mismatch = dir.path().join("mismatch-base.psunsigned");
        write_proposal(
            &p_mismatch,
            "https://attacker.example.com",
            &format!("{srv_url}/packs/demo/lite/manifest.json"),
            &format!("{srv_url}/files/{sha_a}"),
        );
        let err_mm = run_sign_proposal(SignProposalOptions {
            input: p_mismatch,
            out_bundle: Some(dir.path().join("out3.psbundle")),
            signers: vec![&kp],
            trusted_policy: None,
            server_override: Some(srv_url),
            push: false,
            token: None,
            client_jar: None,
            yes: true,
            allow_index_changes: false,
            insecure_dev: true,
        })
        .unwrap_err();
        let _ = srv_handle.join();
        assert!(
            err_mm.contains("allow-index-changes") || err_mm.contains("refusing to auto-sign"),
            "expected --server != prop.base_url to block --yes auto-sign, got: {err_mm}"
        );
    }
}
