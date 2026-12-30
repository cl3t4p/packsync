use crate::builder::{
    DraftFile, DraftPack, DraftVariant, ExportUnsignedResponse, UNSIGNED_FORMAT,
    UnsignedManifestProposal, UnsignedReleaseProposal, export_unsigned_from_draft_with_history,
    validate_draft_basic,
};
use crate::publish::{
    IndexPackInfo, IndexPayload, IndexVariantInfo, ManifestFileEntry, ManifestPayload,
    iso_now_plus_days, read_existing_index, read_existing_manifest,
};
use crate::crypto::{CTX_VERSION_META, HybridKeyPair, SignedEnvelope, sign_envelope};
use crate::storage::{
    DRAFT_BLOBS_DIR, decode_envelope_payload, set_mode_0600,
};
use crate::validate::{
    SHA256_RE, glob_to_regex, is_modrinth_cdn_url, is_valid_pack_name, is_valid_variant_name,
    validate_public_base_url,
};
use chrono::{SecondsFormat, Utc};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::Path;

pub const DEFAULT_BRANCH: &str = "main";
pub const DEFAULT_HISTORY_KEEP_LAST: usize = 20;
pub const DEFAULT_HISTORY_KEEP_DAYS: u64 = 30;
pub const MAX_COMMIT_MESSAGE_LEN: usize = 500;
pub const MAX_REF_NAME_LEN: usize = 64;

/// Optional server-side versioning metadata carried through `.psunsigned` -> `sign` -> `.psbundle`/commit.
/// Never touches client-facing `manifest.json` or `index.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct VersionCommitMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restored_from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_variant: Option<String>,
}

impl VersionCommitMeta {
    pub fn sanitized(&self) -> Self {
        let clean_str = |opt: &Option<String>, max_len: usize| -> Option<String> {
            opt.as_deref()
                .map(|s| {
                    s.chars()
                        .filter(|c| !c.is_control() || *c == ' ')
                        .take(max_len)
                        .collect::<String>()
                        .trim()
                        .to_string()
                })
                .filter(|s| !s.is_empty())
        };
        Self {
            message: clean_str(&self.message, MAX_COMMIT_MESSAGE_LEN),
            restored_from: self
                .restored_from
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| SHA256_RE.is_match(s)),
            source_branch: self
                .source_branch
                .as_deref()
                .map(str::trim)
                .filter(|s| is_valid_ref_name(s))
                .map(ToString::to_string),
            source_commit: self
                .source_commit
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| SHA256_RE.is_match(s)),
            published_variant: self
                .published_variant
                .as_deref()
                .map(str::trim)
                .filter(|s| is_valid_variant_name(s))
                .map(ToString::to_string),
        }
    }
}

/// Cryptographically signed server-side release metadata bound to a specific signed `packs/index.json`.
/// Carried in `.psbundle` / `POST /api/admin/publish` alongside `index_envelope` without touching
/// client-facing `packs/index.json` or `manifest.json` payloads.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedVersionMetaPayload {
    pub schema: u32,
    pub index_revision: u64,
    pub index_sha256: String,
    pub meta: VersionCommitMeta,
}

pub fn sign_version_meta_envelope(
    index_bytes: &[u8],
    index_revision: u64,
    meta: &VersionCommitMeta,
    signers: &[&HybridKeyPair],
) -> Result<SignedEnvelope, String> {
    let payload = SignedVersionMetaPayload {
        schema: 1,
        index_revision,
        index_sha256: hex::encode(Sha256::digest(index_bytes)),
        meta: meta.sanitized(),
    };
    let bytes = serde_json::to_vec_pretty(&payload)
        .map_err(|e| format!("serialize version_meta payload: {e}"))?;
    sign_envelope(&bytes, CTX_VERSION_META, signers)
}

pub fn parse_verified_version_meta(
    verified_bytes: &[u8],
    expected_index_bytes: &[u8],
    expected_index_revision: u64,
) -> Result<VersionCommitMeta, String> {
    let parsed: SignedVersionMetaPayload = serde_json::from_slice(verified_bytes)
        .map_err(|e| format!("parse signed version_meta payload: {e}"))?;
    if parsed.schema != 1 {
        return Err(format!(
            "unsupported signed version_meta schema {} (expected 1)",
            parsed.schema
        ));
    }
    if parsed.index_revision != expected_index_revision {
        return Err(format!(
            "signed version_meta index_revision {} does not match signed index.json revision {}",
            parsed.index_revision, expected_index_revision
        ));
    }
    let expected_sha = hex::encode(Sha256::digest(expected_index_bytes));
    if !parsed.index_sha256.eq_ignore_ascii_case(&expected_sha) {
        return Err(
            "signed version_meta index_sha256 does not match signed index.json bytes (possible replay)"
                .into(),
        );
    }
    Ok(parsed.meta.sanitized())
}

/// Configurable blob retention policy for pack version history during GC.
/// Commit metadata is always preserved; only unreferenced local `data/blobs/` files outside
/// the retention window (and not protected by any branch HEAD, tag, or pin) are eligible for GC.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct HistoryRetentionPolicy {
    /// Keep local blobs for at least the last N commits per pack (0 = only refs/tags/pins/days).
    pub keep_last: usize,
    /// Keep local blobs for commits newer than D days (0 = disabled).
    pub keep_days: u64,
}

impl Default for HistoryRetentionPolicy {
    fn default() -> Self {
        Self {
            keep_last: DEFAULT_HISTORY_KEEP_LAST,
            keep_days: DEFAULT_HISTORY_KEEP_DAYS,
        }
    }
}

impl HistoryRetentionPolicy {
    pub fn from_env() -> Self {
        let keep_last = std::env::var("PACKSYNC_HISTORY_KEEP_LAST")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(DEFAULT_HISTORY_KEEP_LAST);
        let keep_days = std::env::var("PACKSYNC_HISTORY_KEEP_DAYS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_HISTORY_KEEP_DAYS);
        Self {
            keep_last,
            keep_days,
        }
    }
}

/// Full immutable snapshot stored per commit.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackSnapshot {
    pub schema: u32,
    pub draft: DraftPack,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub manifests: BTreeMap<String, ManifestPayload>,
    #[serde(default)]
    pub unpublished: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitBlobStatus {
    pub total_local: usize,
    pub present_local: usize,
    pub missing_local: usize,
    pub protected_by_gc: bool,
    pub restorable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitDiffStats {
    pub added: usize,
    pub replaced: usize,
    pub updated: usize,
    pub removed: usize,
    pub meta_changed: bool,
    #[serde(default)]
    pub variants_changed: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefBadge {
    pub ref_type: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub published_variant: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitSummary {
    pub commit_id: String,
    pub short_id: String,
    pub pack: String,
    pub parent_id: Option<String>,
    pub second_parent_id: Option<String>,
    pub restored_from: Option<String>,
    pub kind: String,
    pub branch_hint: Option<String>,
    pub published_rev: Option<u64>,
    pub author: String,
    pub signer_key_id: Option<String>,
    pub message: String,
    pub created_at: i64,
    pub pinned: bool,
    pub unpublished: bool,
    #[serde(default)]
    pub parent_unpublished: bool,
    pub file_count: usize,
    pub total_bytes: u64,
    pub refs: Vec<RefBadge>,
    pub blob_status: CommitBlobStatus,
    pub diff_stats: Option<CommitDiffStats>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BranchInfo {
    pub name: String,
    pub commit_id: String,
    pub short_id: String,
    pub updated_at: i64,
    pub updated_by: String,
    pub published_variant: Option<String>,
    pub ahead_of_main: usize,
    pub behind_main: usize,
    pub is_main: bool,
    pub head_message: String,
    pub head_kind: String,
    pub published_rev: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TagInfo {
    pub name: String,
    pub commit_id: String,
    pub short_id: String,
    pub updated_at: i64,
    pub updated_by: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackRefsResponse {
    pub pack: String,
    pub is_live: bool,
    pub live_variants: Vec<String>,
    pub branches: Vec<BranchInfo>,
    pub tags: Vec<TagInfo>,
    pub total_commits: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VersionedPackSummary {
    pub pack: String,
    pub is_live: bool,
    pub live_variants: Vec<String>,
    pub main_head: Option<String>,
    pub main_short_id: Option<String>,
    pub main_published_rev: Option<u64>,
    pub main_updated_at: Option<i64>,
    pub branches_count: usize,
    pub tags_count: usize,
    pub commits_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitLogResponse {
    pub pack: String,
    pub ref_spec: String,
    pub resolved_commit: Option<String>,
    pub total: usize,
    pub limit: usize,
    pub offset: usize,
    pub commits: Vec<CommitSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MissingBlobInfo {
    pub sha256: String,
    pub size: u64,
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitDetailResponse {
    pub commit: CommitSummary,
    pub snapshot: PackSnapshot,
    pub missing_blobs: Vec<MissingBlobInfo>,
    pub diff_vs_parent: Option<PackDiff>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetaChange {
    pub field: String,
    pub old: String,
    pub new: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileDiffEntry {
    pub path: String,
    pub sha256: String,
    pub size: u64,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileReplacedEntry {
    pub old_path: String,
    pub new_path: String,
    pub old_sha256: String,
    pub new_sha256: String,
    pub old_size: u64,
    pub new_size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileUpdatedEntry {
    pub path: String,
    pub old_sha256: String,
    pub new_sha256: String,
    pub old_size: u64,
    pub new_size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileSetDiff {
    pub added: Vec<FileDiffEntry>,
    pub replaced: Vec<FileReplacedEntry>,
    pub updated: Vec<FileUpdatedEntry>,
    pub removed: Vec<FileDiffEntry>,
}

impl FileSetDiff {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty()
            && self.replaced.is_empty()
            && self.updated.is_empty()
            && self.removed.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VariantDiffEntry {
    pub variant: String,
    pub status: String,
    pub files: FileSetDiff,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackDiff {
    pub from_commit: Option<String>,
    pub to_commit: String,
    pub meta_changes: Vec<MetaChange>,
    pub base_files: FileSetDiff,
    pub variants: Vec<VariantDiffEntry>,
    pub has_changes: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergeConflict {
    pub kind: String,
    pub target: String,
    pub base: Option<String>,
    pub ours: Option<String>,
    pub theirs: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergeStrategy {
    Fail,
    Ours,
    Theirs,
}

impl MergeStrategy {
    pub fn parse(s: Option<&str>) -> Result<Self, String> {
        match s.map(str::trim).filter(|v| !v.is_empty()) {
            None | Some("fail") | Some("strict") => Ok(Self::Fail),
            Some("ours") => Ok(Self::Ours),
            Some("theirs") => Ok(Self::Theirs),
            Some(other) => Err(format!("invalid merge strategy '{other}' (expected fail, ours, or theirs)")),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergeResult {
    pub merged: bool,
    pub fast_forward: bool,
    pub base_commit: Option<String>,
    pub source_commit: String,
    pub target_commit: String,
    pub new_commit: Option<CommitSummary>,
    pub conflicts: Vec<MergeConflict>,
}

#[derive(Debug, Clone, Default)]
pub struct HistoryGcInfo {
    pub protected_commit_ids: HashSet<String>,
    pub archived_commit_ids: HashSet<String>,
    pub protected_local_blobs: HashSet<String>,
}

pub fn is_valid_ref_name(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_REF_NAME_LEN {
        return false;
    }
    if name.eq_ignore_ascii_case("HEAD") || name.eq_ignore_ascii_case("ALL") {
        return false;
    }
    if name.starts_with('-')
        || name.starts_with('/')
        || name.ends_with('/')
        || name.starts_with('.')
        || name.ends_with('.')
    {
        return false;
    }
    if name.contains("..") || name.contains("//") || name.contains("/.") || name.contains("./") {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
}

pub fn suggest_variant_name_for_branch(branch: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for ch in branch.chars() {
        let c = ch.to_ascii_lowercase();
        if c.is_ascii_alphanumeric() || c == '_' {
            out.push(c);
            last_dash = false;
        } else if !last_dash {
            out.push('-');
            last_dash = true;
        }
    }
    let trimmed = out
        .trim_matches(|c: char| !c.is_ascii_alphanumeric())
        .to_string();
    let candidate = if trimmed.is_empty() {
        "branch".to_string()
    } else if trimmed.len() > 48 {
        trimmed[..48]
            .trim_end_matches(|c: char| !c.is_ascii_alphanumeric())
            .to_string()
    } else {
        trimmed
    };
    if is_valid_variant_name(&candidate) {
        candidate
    } else {
        "branch".to_string()
    }
}

pub fn init_versioning_tables(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "PRAGMA foreign_keys = ON;
         CREATE TABLE IF NOT EXISTS pack_commits (
             commit_id        TEXT PRIMARY KEY,
             pack             TEXT NOT NULL,
             parent_id        TEXT,
             second_parent_id TEXT,
             restored_from    TEXT,
             kind             TEXT NOT NULL,
             branch_hint      TEXT,
             published_rev    INTEGER,
             author           TEXT NOT NULL,
             signer_key_id    TEXT,
             message          TEXT NOT NULL,
             created_at       INTEGER NOT NULL,
             pinned           INTEGER NOT NULL DEFAULT 0,
             pruned_by_gc     INTEGER NOT NULL DEFAULT 0,
             snapshot_json    TEXT NOT NULL,
             file_count       INTEGER NOT NULL DEFAULT 0,
             total_bytes      INTEGER NOT NULL DEFAULT 0
         );
         CREATE INDEX IF NOT EXISTS idx_pack_commits_pack_time
             ON pack_commits(pack, created_at DESC);
         CREATE INDEX IF NOT EXISTS idx_pack_commits_parent
             ON pack_commits(parent_id);

         CREATE TABLE IF NOT EXISTS pack_refs (
             pack              TEXT NOT NULL,
             ref_type          TEXT NOT NULL,
             name              TEXT NOT NULL,
             commit_id         TEXT NOT NULL REFERENCES pack_commits(commit_id),
             updated_at        INTEGER NOT NULL,
             updated_by        TEXT NOT NULL,
             published_variant TEXT,
             PRIMARY KEY (pack, ref_type, name)
         );
         CREATE INDEX IF NOT EXISTS idx_pack_refs_commit
             ON pack_refs(commit_id);

         CREATE TABLE IF NOT EXISTS pack_commit_blobs (
             commit_id    TEXT NOT NULL REFERENCES pack_commits(commit_id) ON DELETE CASCADE,
             sha256       TEXT NOT NULL,
             size         INTEGER NOT NULL DEFAULT 0,
             is_local     INTEGER NOT NULL DEFAULT 1,
             pruned_by_gc INTEGER NOT NULL DEFAULT 0,
             PRIMARY KEY (commit_id, sha256)
         );
         CREATE INDEX IF NOT EXISTS idx_pack_commit_blobs_sha
             ON pack_commit_blobs(sha256);

         CREATE TABLE IF NOT EXISTS pack_variant_revisions (
             pack               TEXT NOT NULL,
             variant            TEXT NOT NULL,
             max_rev            INTEGER NOT NULL,
             max_min_keys_rev   INTEGER NOT NULL DEFAULT 0,
             max_min_client_rev INTEGER NOT NULL DEFAULT 0,
             PRIMARY KEY (pack, variant)
         );",
    )
    .map_err(|e| format!("init versioning tables: {e}"))?;
    // Backwards-compatible migrations for existing DBs
    let _ = conn.execute(
        "ALTER TABLE pack_commits ADD COLUMN pruned_by_gc INTEGER NOT NULL DEFAULT 0",
        [],
    );
    if conn
        .execute(
            "ALTER TABLE pack_commit_blobs ADD COLUMN pruned_by_gc INTEGER NOT NULL DEFAULT 0",
            [],
        )
        .is_ok()
    {
        // One-time migration from legacy commit-level pruned_by_gc to per-blob pruned_by_gc
        let _ = conn.execute(
            "UPDATE pack_commit_blobs SET pruned_by_gc = 1
             WHERE is_local = 1 AND commit_id IN (
                 SELECT commit_id FROM pack_commits WHERE pruned_by_gc != 0
             )",
            [],
        );
    }
    let added_pin_cols = conn
        .execute(
            "ALTER TABLE pack_variant_revisions ADD COLUMN max_min_keys_rev INTEGER NOT NULL DEFAULT 0",
            [],
        )
        .is_ok()
        | conn
            .execute(
                "ALTER TABLE pack_variant_revisions ADD COLUMN max_min_client_rev INTEGER NOT NULL DEFAULT 0",
                [],
            )
            .is_ok();
    // Backfill pack_variant_revisions once if empty (or newly migrated to track freeze pins)
    let rev_rows: i64 = conn
        .query_row("SELECT COUNT(*) FROM pack_variant_revisions", [], |r| r.get(0))
        .unwrap_or(0);
    if rev_rows == 0 || added_pin_cols {
        let mut stmt = conn
            .prepare(
                "SELECT pack, snapshot_json FROM pack_commits WHERE published_rev IS NOT NULL",
            )
            .map_err(|e| format!("prepare backfill pack_variant_revisions: {e}"))?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .map_err(|e| format!("query backfill pack_variant_revisions: {e}"))?;
        let mut max_revs: HashMap<(String, String), (u64, u64, u64)> = HashMap::new();
        for row in rows {
            let (pack, raw) = row.map_err(|e| format!("read backfill row: {e}"))?;
            if let Ok(snap) = serde_json::from_str::<PackSnapshot>(&raw) {
                for (vn, mf) in &snap.manifests {
                    let e = max_revs.entry((pack.clone(), vn.clone())).or_insert((0, 0, 0));
                    if mf.revision > e.0 {
                        e.0 = mf.revision;
                    }
                    if let Some(mk) = mf.min_keys_revision.filter(|&v| v >= 1)
                        && mk > e.1
                    {
                        e.1 = mk;
                    }
                    if let Some(mc) = mf.min_client_revision.filter(|&v| v >= 1)
                        && mc > e.2
                    {
                        e.2 = mc;
                    }
                }
            }
        }
        if !max_revs.is_empty() {
            let mut up = conn
                .prepare(
                    "INSERT INTO pack_variant_revisions (pack, variant, max_rev, max_min_keys_rev, max_min_client_rev)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(pack, variant) DO UPDATE SET
                       max_rev = MAX(max_rev, excluded.max_rev),
                       max_min_keys_rev = MAX(max_min_keys_rev, excluded.max_min_keys_rev),
                       max_min_client_rev = MAX(max_min_client_rev, excluded.max_min_client_rev)",
                )
                .map_err(|e| format!("prepare upsert backfill rev: {e}"))?;
            for ((pack, vn), (rev, mk, mc)) in max_revs {
                up.execute(params![pack, vn, rev as i64, mk as i64, mc as i64])
                    .map_err(|e| format!("upsert backfill rev {pack}/{vn}: {e}"))?;
            }
        }
    }
    Ok(())
}

pub fn open_versioning_db(data_dir: &Path) -> Result<Connection, String> {
    fs::create_dir_all(data_dir)
        .map_err(|e| format!("create data dir {}: {e}", data_dir.display()))?;
    let db_path = data_dir.join(".packsync.db");
    let conn =
        Connection::open(&db_path).map_err(|e| format!("open {}: {e}", db_path.display()))?;
    set_mode_0600(&db_path);
    conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON;")
        .map_err(|e| format!("configure sqlite: {e}"))?;
    init_versioning_tables(&conn)?;
    Ok(conn)
}

fn open_versioning_db_readonly(data_dir: &Path) -> Result<Option<Connection>, String> {
    let db_path = data_dir.join(".packsync.db");
    if !db_path.is_file() {
        return Ok(None);
    }
    let conn = Connection::open_with_flags(
        &db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("open versioning DB {} read-only: {e}", db_path.display()))?;
    conn.execute_batch("PRAGMA busy_timeout=5000;")
        .map_err(|e| format!("configure read-only versioning DB: {e}"))?;
    Ok(Some(conn))
}

fn table_exists(conn: &Connection, table: &str) -> Result<bool, String> {
    conn.query_row(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1",
        params![table],
        |_| Ok(true),
    )
    .optional()
    .map(|v| v.unwrap_or(false))
    .map_err(|e| format!("check table {table}: {e}"))
}

fn versioning_tables_exist(conn: &Connection) -> Result<bool, String> {
    table_exists(conn, "pack_commits")
}

fn table_has_column(conn: &Connection, table: &str, column: &str) -> Result<bool, String> {
    let sql = format!("PRAGMA table_info({table})");
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| format!("pragma {table}: {e}"))?;
    let cols = stmt
        .query_map([], |r| r.get::<_, String>(1))
        .map_err(|e| format!("query pragma {table}: {e}"))?;
    for col in cols {
        if col.map_err(|e| format!("read pragma col: {e}"))? == column {
            return Ok(true);
        }
    }
    Ok(false)
}

fn blob_pruned_column_exists(conn: &Connection) -> Result<bool, String> {
    table_has_column(conn, "pack_commit_blobs", "pruned_by_gc")
}

// =============================================================================
// Snapshot Extraction, Canonical Commit IDs & Blob Indexing
// =============================================================================

fn compute_commit_id(
    pack: &str,
    parent_id: Option<&str>,
    second_parent_id: Option<&str>,
    restored_from: Option<&str>,
    kind: &str,
    published_rev: Option<u64>,
    author: &str,
    signer_key_id: Option<&str>,
    message: &str,
    created_at: i64,
    snapshot_json: &str,
) -> String {
    let snap_hash = hex::encode(Sha256::digest(snapshot_json.as_bytes()));
    let header = serde_json::json!({
        "v": 1,
        "pack": pack,
        "parent_id": parent_id,
        "second_parent_id": second_parent_id,
        "restored_from": restored_from,
        "kind": kind,
        "published_rev": published_rev,
        "author": author,
        "signer_key_id": signer_key_id,
        "message": message,
        "created_at": created_at,
        "snapshot_sha256": snap_hash,
    });
    let mut h = Sha256::new();
    h.update(b"packsync-commit-v1\0");
    h.update(header.to_string().as_bytes());
    hex::encode(h.finalize())
}

fn collect_snapshot_blobs(snapshot: &PackSnapshot) -> BTreeMap<String, (u64, bool)> {
    let mut out: BTreeMap<String, (u64, bool)> = BTreeMap::new();
    let mut insert = |sha: &str, size: u64, is_local: bool| {
        if !SHA256_RE.is_match(sha) {
            return;
        }
        out.entry(sha.to_string())
            .and_modify(|(sz, loc)| {
                if *sz == 0 && size > 0 {
                    *sz = size;
                }
                if is_local {
                    *loc = true;
                }
            })
            .or_insert((size, is_local));
    };

    for f in &snapshot.draft.files {
        let is_local = f
            .url
            .as_deref()
            .map(|u| u.is_empty() || u.ends_with(&format!("/files/{}", f.sha256)))
            .unwrap_or(true);
        insert(&f.sha256, f.size, is_local);
    }
    for v in snapshot.draft.variants.values() {
        for ov in &v.overlays {
            let is_local = ov
                .url
                .as_deref()
                .map(|u| u.is_empty() || u.ends_with(&format!("/files/{}", ov.sha256)))
                .unwrap_or(true);
            insert(&ov.sha256, ov.size, is_local);
        }
    }
    for mf in snapshot.manifests.values() {
        for e in &mf.files {
            let is_local = e.url.ends_with(&format!("/files/{}", e.sha256));
            insert(&e.sha256, e.size, is_local);
        }
    }
    out
}

fn snapshot_summary_counts(snapshot: &PackSnapshot) -> (usize, u64) {
    if snapshot.unpublished {
        return (0, 0);
    }
    if !snapshot.manifests.is_empty() {
        let best = snapshot
            .manifests
            .get("full")
            .or_else(|| snapshot.manifests.values().max_by_key(|m| m.files.len()));
        if let Some(m) = best {
            let bytes: u64 = m.files.iter().map(|f| f.size).sum();
            return (m.files.len(), bytes);
        }
    }
    let bytes: u64 = snapshot.draft.files.iter().map(|f| f.size).sum();
    (snapshot.draft.files.len(), bytes)
}

fn to_draft_file_from_manifest(e: &ManifestFileEntry) -> DraftFile {
    let is_local = e.url.ends_with(&format!("/files/{}", e.sha256));
    let is_modrinth = is_modrinth_cdn_url(&e.url);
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
        environment: None,
    }
}

pub fn snapshot_from_live_pack(
    data_dir: &Path,
    pack_name: &str,
) -> Result<(PackSnapshot, u64, Option<String>), String> {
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
    let mut max_rev = 0u64;
    let mut primary_signer: Option<String> = None;

    for vn in pinfo.variants.keys() {
        let mf_path = data_dir
            .join("packs")
            .join(pack_name)
            .join(vn)
            .join("manifest.json");
        let (env, val) = decode_envelope_payload(&mf_path)?;
        let mf: ManifestPayload = serde_json::from_value(val)
            .map_err(|e| format!("parse manifest {pack_name}/{vn}: {e}"))?;
        if mf.revision > max_rev {
            max_rev = mf.revision;
        }
        if primary_signer.is_none() {
            primary_signer = env.signatures.first().map(|s| s.key_id.clone());
        }
        manifests.insert(vn.clone(), mf);
    }

    let base_vn = if manifests.contains_key("full") {
        "full".to_string()
    } else {
        manifests
            .iter()
            .max_by_key(|(_, m)| m.files.len())
            .map(|(k, _)| k.clone())
            .ok_or_else(|| format!("Pack '{pack_name}' has no variants"))?
    };

    let mut base_files_map: BTreeMap<String, DraftFile> = BTreeMap::new();
    for f in &manifests[&base_vn].files {
        base_files_map.insert(f.path.to_ascii_lowercase(), to_draft_file_from_manifest(f));
    }

    let clean = manifests[&base_vn].clean.clone();
    let mut variants = BTreeMap::new();
    for (vn, mf) in &manifests {
        let mf_map: HashMap<String, &ManifestFileEntry> = mf
            .files
            .iter()
            .map(|e| (e.path.to_ascii_lowercase(), e))
            .collect();
        let mut exclude = Vec::new();
        let mut overlays = Vec::new();
        for (k, bf) in &base_files_map {
            match mf_map.get(k) {
                None => exclude.push(bf.path.clone()),
                Some(entry) if entry.sha256 != bf.sha256 => {
                    overlays.push(to_draft_file_from_manifest(entry));
                }
                _ => {}
            }
        }
        for (k, entry) in &mf_map {
            if !base_files_map.contains_key(k) {
                overlays.push(to_draft_file_from_manifest(entry));
            }
        }
        exclude.sort();
        overlays.sort_by(|a, b| a.path.cmp(&b.path));
        variants.insert(
            vn.clone(),
            DraftVariant {
                extends: None,
                exclude,
                overlays,
                clean: if mf.clean == clean {
                    None
                } else {
                    Some(mf.clean.clone())
                },
            },
        );
    }

    let draft = DraftPack {
        name: pinfo.name.clone(),
        minecraft: pinfo.minecraft.clone(),
        loader: pinfo.loader.clone(),
        description: pinfo.description.clone(),
        clean,
        expires_days: None,
        files: base_files_map.into_values().collect(),
        variants,
    };

    Ok((
        PackSnapshot {
            schema: 1,
            draft,
            manifests,
            unpublished: false,
        },
        max_rev,
        primary_signer,
    ))
}

struct NewCommitParams<'a> {
    pack: &'a str,
    parent_id: Option<&'a str>,
    second_parent_id: Option<&'a str>,
    restored_from: Option<&'a str>,
    kind: &'a str,
    branch_hint: Option<&'a str>,
    published_rev: Option<u64>,
    author: &'a str,
    signer_key_id: Option<&'a str>,
    message: &'a str,
    created_at: i64,
    pinned: bool,
    snapshot: &'a PackSnapshot,
}

fn insert_commit_and_update_ref(
    conn: &Connection,
    p: &NewCommitParams<'_>,
    update_branch: Option<&str>,
    published_variant_opt: Option<&str>,
    expected_branch_head: Option<Option<&str>>,
) -> Result<String, String> {
    let snapshot_json =
        serde_json::to_string(p.snapshot).map_err(|e| format!("serialize snapshot: {e}"))?;
    let (file_count, total_bytes) = snapshot_summary_counts(p.snapshot);
    let blobs = collect_snapshot_blobs(p.snapshot);

    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| format!("begin commit tx: {e}"))?;
    let res: Result<String, String> = (|| {
        if let (Some(branch), Some(expected)) = (update_branch, expected_branch_head) {
            let current = get_ref_commit(conn, p.pack, "branch", branch)?;
            if current.as_deref() != expected {
                return Err(format!(
                    "branch '{branch}' on pack '{}' was updated concurrently; please retry",
                    p.pack
                ));
            }
        }

        let mut created_at = p.created_at;
        let mut commit_id = compute_commit_id(
            p.pack,
            p.parent_id,
            p.second_parent_id,
            p.restored_from,
            p.kind,
            p.published_rev,
            p.author,
            p.signer_key_id,
            p.message,
            created_at,
            &snapshot_json,
        );

        while conn
            .query_row(
                "SELECT 1 FROM pack_commits WHERE commit_id = ?1",
                params![commit_id],
                |_| Ok(()),
            )
            .optional()
            .map_err(|e| format!("check commit_id: {e}"))?
            .is_some()
        {
            created_at += 1;
            commit_id = compute_commit_id(
                p.pack,
                p.parent_id,
                p.second_parent_id,
                p.restored_from,
                p.kind,
                p.published_rev,
                p.author,
                p.signer_key_id,
                p.message,
                created_at,
                &snapshot_json,
            );
        }

        conn.execute(
            "INSERT INTO pack_commits (
                 commit_id, pack, parent_id, second_parent_id, restored_from,
                 kind, branch_hint, published_rev, author, signer_key_id,
                 message, created_at, pinned, snapshot_json, file_count, total_bytes
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
            params![
                commit_id,
                p.pack,
                p.parent_id,
                p.second_parent_id,
                p.restored_from,
                p.kind,
                p.branch_hint,
                p.published_rev.map(|v| v as i64),
                p.author,
                p.signer_key_id,
                p.message,
                created_at,
                if p.pinned { 1i64 } else { 0i64 },
                snapshot_json,
                file_count as i64,
                total_bytes as i64,
            ],
        )
        .map_err(|e| format!("insert pack_commit: {e}"))?;

        {
            let mut stmt = conn
                .prepare(
                    "INSERT OR REPLACE INTO pack_commit_blobs (commit_id, sha256, size, is_local)
                     VALUES (?1, ?2, ?3, ?4)",
                )
                .map_err(|e| format!("prepare insert commit blobs: {e}"))?;
            for (sha, (size, is_local)) in &blobs {
                stmt.execute(params![
                    commit_id,
                    sha,
                    *size as i64,
                    if *is_local { 1i64 } else { 0i64 }
                ])
                .map_err(|e| format!("insert commit blob {sha}: {e}"))?;
            }
        }

        if !p.snapshot.manifests.is_empty() && p.published_rev.is_some() {
            let mut rstmt = conn
                .prepare(
                    "INSERT INTO pack_variant_revisions (pack, variant, max_rev, max_min_keys_rev, max_min_client_rev)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(pack, variant) DO UPDATE SET
                       max_rev = MAX(max_rev, excluded.max_rev),
                       max_min_keys_rev = MAX(max_min_keys_rev, excluded.max_min_keys_rev),
                       max_min_client_rev = MAX(max_min_client_rev, excluded.max_min_client_rev)",
                )
                .map_err(|e| format!("prepare upsert variant rev: {e}"))?;
            for (vn, mf) in &p.snapshot.manifests {
                let mk = mf.min_keys_revision.filter(|&v| v >= 1).unwrap_or(0);
                let mc = mf.min_client_revision.filter(|&v| v >= 1).unwrap_or(0);
                rstmt
                    .execute(params![p.pack, vn, mf.revision as i64, mk as i64, mc as i64])
                    .map_err(|e| format!("upsert variant rev {}/{vn}: {e}", p.pack))?;
            }
        }

        if let Some(branch) = update_branch {
            conn.execute(
                "INSERT INTO pack_refs (pack, ref_type, name, commit_id, updated_at, updated_by, published_variant)
                 VALUES (?1, 'branch', ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(pack, ref_type, name) DO UPDATE SET
                   commit_id = excluded.commit_id,
                   updated_at = excluded.updated_at,
                   updated_by = excluded.updated_by,
                   published_variant = COALESCE(excluded.published_variant, pack_refs.published_variant)",
                params![p.pack, branch, commit_id, created_at, p.author, published_variant_opt],
            )
            .map_err(|e| format!("update branch ref {branch}: {e}"))?;
        }
        Ok(commit_id)
    })();

    match res {
        Ok(commit_id) => {
            conn.execute_batch("COMMIT;")
                .map_err(|e| format!("commit tx: {e}"))?;
            Ok(commit_id)
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

fn get_ref_commit(
    conn: &Connection,
    pack: &str,
    ref_type: &str,
    name: &str,
) -> Result<Option<String>, String> {
    conn.query_row(
        "SELECT commit_id FROM pack_refs WHERE pack = ?1 AND ref_type = ?2 AND name = ?3",
        params![pack, ref_type, name],
        |r| r.get::<_, String>(0),
    )
    .optional()
    .map_err(|e| format!("query ref {pack}/{ref_type}/{name}: {e}"))
}

pub fn ensure_live_packs_seeded(data_dir: &Path) -> Result<usize, String> {
    let Some(idx) = read_existing_index(&data_dir.join("packs/index.json")) else {
        return Ok(0);
    };
    if idx.packs.is_empty() {
        return Ok(0);
    }
    let conn = open_versioning_db(data_dir)?;
    ensure_live_packs_seeded_with_conn(&conn, data_dir)
}

pub fn ensure_live_packs_seeded_with_conn(
    conn: &Connection,
    data_dir: &Path,
) -> Result<usize, String> {
    if !has_unseeded_live_packs(conn, data_dir) {
        return Ok(0);
    }
    let Some(idx) = read_existing_index(&data_dir.join("packs/index.json")) else {
        return Ok(0);
    };
    let mut seeded = 0usize;
    let now = Utc::now().timestamp();
    for p in &idx.packs {
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM pack_commits WHERE pack = ?1",
                params![p.name],
                |r| r.get(0),
            )
            .map_err(|e| format!("count commits for {}: {e}", p.name))?;
        if count > 0 {
            continue;
        }
        match snapshot_from_live_pack(data_dir, &p.name) {
            Ok((snapshot, max_rev, signer)) => {
                let msg = format!("Initial snapshot from live pack (rev {max_rev})");
                match insert_commit_and_update_ref(
                    conn,
                    &NewCommitParams {
                        pack: &p.name,
                        parent_id: None,
                        second_parent_id: None,
                        restored_from: None,
                        kind: "seed",
                        branch_hint: Some(DEFAULT_BRANCH),
                        published_rev: Some(max_rev),
                        author: "system",
                        signer_key_id: signer.as_deref(),
                        message: &msg,
                        created_at: now,
                        pinned: false,
                        snapshot: &snapshot,
                    },
                    Some(DEFAULT_BRANCH),
                    None,
                    Some(None),
                ) {
                    Ok(_) => seeded += 1,
                    Err(e) if e.contains("was updated concurrently") => {
                        // Another process/thread already seeded `main` concurrently; skip cleanly.
                    }
                    Err(e) => return Err(e),
                }
            }
            Err(e) => {
                eprintln!("WARNING: skipping seed for unreadable live pack '{}': {e}", p.name);
            }
        }
    }
    Ok(seeded)
}

/// Returns true if any currently live pack in `packs/index.json` has zero commits in SQLite yet.
/// Safe to execute on a read-only WAL connection.
pub fn has_unseeded_live_packs(conn: &Connection, data_dir: &Path) -> bool {
    let Some(idx) = read_existing_index(&data_dir.join("packs/index.json")) else {
        return false;
    };
    if idx.packs.is_empty() {
        return false;
    }
    if !versioning_tables_exist(conn).unwrap_or(false) {
        return true;
    }
    for p in &idx.packs {
        if p.variants.is_empty() {
            continue;
        }
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM pack_commits WHERE pack = ?1",
                params![p.name],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if count == 0 {
            let manifests_present = p.variants.keys().all(|vn| {
                data_dir
                    .join("packs")
                    .join(&p.name)
                    .join(vn)
                    .join("manifest.json")
                    .is_file()
            });
            if manifests_present && snapshot_from_live_pack(data_dir, &p.name).is_ok() {
                return true;
            }
        }
    }
    false
}

/// Computes the highest published manifest revision ever recorded in history for every variant of `pack`.
/// Prevents anti-rollback client lockout when restoring an unpublished pack or re-publishing a retired variant.
pub fn max_historical_variant_revisions(
    conn: &Connection,
    pack: &str,
) -> Result<HashMap<String, u64>, String> {
    if !versioning_tables_exist(conn)? {
        return Ok(HashMap::new());
    }
    if table_exists(conn, "pack_variant_revisions")? {
        let mut stmt = conn
            .prepare("SELECT variant, max_rev FROM pack_variant_revisions WHERE pack = ?1")
            .map_err(|e| format!("prepare pack_variant_revisions: {e}"))?;
        let rows = stmt
            .query_map(params![pack], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64))
            })
            .map_err(|e| format!("query pack_variant_revisions: {e}"))?;
        let mut max_revs: HashMap<String, u64> = HashMap::new();
        for row in rows {
            let (vn, rev) = row.map_err(|e| format!("read pack_variant_revisions row: {e}"))?;
            max_revs.insert(vn, rev);
        }
        return Ok(max_revs);
    }
    // Fallback for pre-migration read-only DBs
    let mut stmt = conn
        .prepare(
            "SELECT snapshot_json FROM pack_commits
             WHERE pack = ?1 AND published_rev IS NOT NULL",
        )
        .map_err(|e| format!("prepare historical variant revisions: {e}"))?;
    let rows = stmt
        .query_map(params![pack], |r| r.get::<_, String>(0))
        .map_err(|e| format!("query historical variant revisions: {e}"))?;
    let mut max_revs: HashMap<String, u64> = HashMap::new();
    for row in rows {
        let raw = row.map_err(|e| format!("read historical snapshot: {e}"))?;
        if let Ok(snap) = serde_json::from_str::<PackSnapshot>(&raw) {
            for (vn, mf) in &snap.manifests {
                let entry = max_revs.entry(vn.clone()).or_insert(0);
                if mf.revision > *entry {
                    *entry = mf.revision;
                }
            }
        }
    }
    Ok(max_revs)
}

pub fn max_historical_variant_revisions_from_dir(
    data_dir: &Path,
    pack: &str,
) -> Result<HashMap<String, u64>, String> {
    match open_versioning_db_readonly(data_dir)? {
        Some(conn) => max_historical_variant_revisions(&conn, pack),
        None => Ok(HashMap::new()),
    }
}

pub fn all_historical_variant_revisions(
    conn: &Connection,
) -> Result<BTreeMap<String, BTreeMap<String, u64>>, String> {
    if !versioning_tables_exist(conn)? {
        return Ok(BTreeMap::new());
    }
    let mut out: BTreeMap<String, BTreeMap<String, u64>> = BTreeMap::new();
    if table_exists(conn, "pack_variant_revisions")? {
        let mut stmt = conn
            .prepare("SELECT pack, variant, max_rev FROM pack_variant_revisions")
            .map_err(|e| format!("prepare all pack_variant_revisions: {e}"))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)? as u64,
                ))
            })
            .map_err(|e| format!("query all pack_variant_revisions: {e}"))?;
        for row in rows {
            let (pack, vn, rev) = row.map_err(|e| format!("read pack_variant_revisions row: {e}"))?;
            out.entry(pack).or_default().insert(vn, rev);
        }
        return Ok(out);
    }
    Ok(out)
}

/// Computes the highest historical freeze-defense pins (`min_keys_revision`, `min_client_revision`)
/// ever published for `pack`, so restoring an unpublished pack or re-publishing a retired variant
/// never silently strips client freeze-defense protection.
pub fn max_historical_freeze_pins(
    conn: &Connection,
    pack: &str,
) -> Result<(Option<u64>, Option<u64>), String> {
    if !versioning_tables_exist(conn)? {
        return Ok((None, None));
    }
    if table_exists(conn, "pack_variant_revisions")?
        && table_has_column(conn, "pack_variant_revisions", "max_min_keys_rev")?
        && table_has_column(conn, "pack_variant_revisions", "max_min_client_rev")?
    {
        let (mk, mc): (Option<i64>, Option<i64>) = conn
            .query_row(
                "SELECT MAX(max_min_keys_rev), MAX(max_min_client_rev)
                 FROM pack_variant_revisions WHERE pack = ?1",
                params![pack],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|e| format!("query historical freeze pins: {e}"))?;
        let min_keys = mk.and_then(|v| (v >= 1).then_some(v as u64));
        let min_client = mc.and_then(|v| (v >= 1).then_some(v as u64));
        return Ok((min_keys, min_client));
    }
    let mut stmt = conn
        .prepare(
            "SELECT snapshot_json FROM pack_commits
             WHERE pack = ?1 AND published_rev IS NOT NULL",
        )
        .map_err(|e| format!("prepare historical freeze pins fallback: {e}"))?;
    let rows = stmt
        .query_map(params![pack], |r| r.get::<_, String>(0))
        .map_err(|e| format!("query historical freeze pins fallback: {e}"))?;
    let mut min_keys: Option<u64> = None;
    let mut min_client: Option<u64> = None;
    for row in rows {
        let raw = row.map_err(|e| format!("read historical snapshot for pins: {e}"))?;
        if let Ok(snap) = serde_json::from_str::<PackSnapshot>(&raw) {
            for mf in snap.manifests.values() {
                if let Some(v) = mf.min_keys_revision.filter(|&v| v >= 1) {
                    min_keys = Some(min_keys.map_or(v, |cur| cur.max(v)));
                }
                if let Some(v) = mf.min_client_revision.filter(|&v| v >= 1) {
                    min_client = Some(min_client.map_or(v, |cur| cur.max(v)));
                }
            }
        }
    }
    Ok((min_keys, min_client))
}

pub fn max_historical_freeze_pins_from_dir(
    data_dir: &Path,
    pack: &str,
) -> Result<(Option<u64>, Option<u64>), String> {
    match open_versioning_db_readonly(data_dir)? {
        Some(conn) => max_historical_freeze_pins(&conn, pack),
        None => Ok((None, None)),
    }
}

fn snapshot_matches_live_manifests(target_snap: &PackSnapshot, live_snap: &PackSnapshot) -> bool {
    if target_snap.unpublished || live_snap.unpublished {
        return false;
    }
    let Ok(target_vars) = resolve_draft_effective_variants(&target_snap.draft) else {
        return false;
    };
    if target_vars.len() != live_snap.manifests.len() {
        return false;
    }
    for (vn, (t_files, _)) in &target_vars {
        let Some(live_mf) = live_snap.manifests.get(vn) else {
            return false;
        };
        if t_files.len() != live_mf.files.len() {
            return false;
        }
        let t_set: BTreeMap<String, &str> = t_files
            .iter()
            .map(|f| (f.path.to_ascii_lowercase(), f.sha256.as_str()))
            .collect();
        let l_set: BTreeMap<String, &str> = live_mf
            .files
            .iter()
            .map(|f| (f.path.to_ascii_lowercase(), f.sha256.as_str()))
            .collect();
        if t_set != l_set {
            return false;
        }
    }
    true
}

pub fn record_live_publish_commit(
    data_dir: &Path,
    pack_name: &str,
    author: &str,
    signer_key_id: Option<&str>,
    meta: Option<&VersionCommitMeta>,
) -> Result<String, String> {
    record_live_publish_commit_with_variants(data_dir, pack_name, author, signer_key_id, meta, None)
}

pub fn record_live_publish_commit_with_variants(
    data_dir: &Path,
    pack_name: &str,
    author: &str,
    signer_key_id: Option<&str>,
    meta: Option<&VersionCommitMeta>,
    updated_variants: Option<&[String]>,
) -> Result<String, String> {
    let conn = open_versioning_db(data_dir)?;
    let (snapshot, max_rev, manifest_signer) = snapshot_from_live_pack(data_dir, pack_name)?;
    let clean_meta = meta.map(VersionCommitMeta::sanitized).unwrap_or_default();
    let live_variant_names: HashSet<String> = snapshot.manifests.keys().cloned().collect();

    // Only accept published_variant if it actually exists live AND was touched by this publish.
    let validated_published_variant = clean_meta.published_variant.as_deref().filter(|pv| {
        live_variant_names.contains(*pv)
            && updated_variants
                .map(|uv| uv.iter().any(|v| v == pv))
                .unwrap_or(true)
    });

    let parent_id = get_ref_commit(&conn, pack_name, "branch", DEFAULT_BRANCH)?;
    // Verify restored_from actually exists for this pack AND its resolved files match the signed live manifests.
    let restored_from = match clean_meta.restored_from.as_deref() {
        Some(cid) => match load_commit_row(&conn, pack_name, cid) {
            Ok((_, target_snap)) if snapshot_matches_live_manifests(&target_snap, &snapshot) => {
                Some(cid.to_string())
            }
            _ => None,
        },
        None => None,
    };

    // CRITICAL: Publishing a branch as a side variant (published_variant.is_some()) does NOT merge
    // that branch into `main`'s primary variant. Never record a second_parent_id merge edge for a
    // side-variant publish, otherwise future 3-way merges of that branch into `main` compute the
    // wrong LCA and silently drop the branch's changes!
    let second_parent_id = if validated_published_variant.is_some() || restored_from.is_some() {
        None
    } else {
        let candidate = if let Some(ref sc) = clean_meta.source_commit {
            conn.query_row(
                "SELECT commit_id FROM pack_commits WHERE pack = ?1 AND commit_id = ?2",
                params![pack_name, sc],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| format!("verify source_commit: {e}"))?
        } else if let Some(ref sb) = clean_meta.source_branch {
            get_ref_commit(&conn, pack_name, "branch", sb)?
        } else {
            None
        };
        match candidate {
            Some(ref sc) => {
                if parent_id.as_deref() == Some(sc.as_str()) {
                    None
                } else if let Some(ref pid) = parent_id {
                    // Reject redundant/spoofed merge edge if `sc` is already an ancestor of `main`.
                    let parents = load_commit_parents_map(&conn, pack_name)?;
                    if reachable_ancestors(&parents, pid).contains(sc) {
                        None
                    } else {
                        Some(sc.clone())
                    }
                } else {
                    Some(sc.clone())
                }
            }
            None => None,
        }
    };

    let kind = if restored_from.is_some() {
        "restore"
    } else if second_parent_id.is_some() {
        "merge"
    } else {
        "publish"
    };

    let default_msg = if let Some(ref rf) = restored_from {
        format!("Restore commit {} (rev {max_rev})", &rf[..10.min(rf.len())])
    } else if let (Some(sb), Some(pv)) = (
        clean_meta.source_branch.as_deref(),
        validated_published_variant,
    ) {
        format!("Publish branch '{sb}' as variant '{pv}' (rev {max_rev})")
    } else if let Some(sb) = clean_meta.source_branch.as_deref() {
        format!("Publish branch '{sb}' to live (rev {max_rev})")
    } else {
        format!("Publish rev {max_rev}")
    };
    let message = clean_meta.message.as_deref().unwrap_or(&default_msg);
    let eff_signer = signer_key_id.or(manifest_signer.as_deref());
    let now = Utc::now().timestamp();

    let cid = insert_commit_and_update_ref(
        &conn,
        &NewCommitParams {
            pack: pack_name,
            parent_id: parent_id.as_deref(),
            second_parent_id: second_parent_id.as_deref(),
            restored_from: restored_from.as_deref(),
            kind,
            branch_hint: Some(DEFAULT_BRANCH),
            published_rev: Some(max_rev),
            author,
            signer_key_id: eff_signer,
            message,
            created_at: now,
            pinned: false,
            snapshot: &snapshot,
        },
        Some(DEFAULT_BRANCH),
        None,
        Some(parent_id.as_deref()),
    )?;

    if let (Some(sb), Some(pv)) = (
        clean_meta.source_branch.as_deref(),
        validated_published_variant,
    ) && sb != DEFAULT_BRANCH
    {
        let _ = conn.execute(
            "UPDATE pack_refs SET published_variant = NULL
             WHERE pack = ?1 AND ref_type = 'branch' AND published_variant = ?2 AND name != ?3",
            params![pack_name, pv, sb],
        );
        let _ = conn.execute(
            "UPDATE pack_refs SET published_variant = ?1
             WHERE pack = ?2 AND ref_type = 'branch' AND name = ?3",
            params![pv, pack_name, sb],
        );
    }
    if let Ok(mut stmt) = conn.prepare(
        "SELECT name, published_variant FROM pack_refs
         WHERE pack = ?1 AND ref_type = 'branch' AND published_variant IS NOT NULL",
    ) {
        let pairs: Vec<(String, String)> = stmt
            .query_map(params![pack_name], |r| Ok((r.get(0)?, r.get(1)?)))
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .collect();
        for (bname, pvar) in pairs {
            if !live_variant_names.contains(&pvar) {
                let _ = conn.execute(
                    "UPDATE pack_refs SET published_variant = NULL
                     WHERE pack = ?1 AND ref_type = 'branch' AND name = ?2",
                    params![pack_name, bname],
                );
            }
        }
    }

    Ok(cid)
}

pub fn record_live_unpublish_commit(
    data_dir: &Path,
    pack_name: &str,
    author: &str,
    signer_key_id: Option<&str>,
    message: Option<&str>,
) -> Result<String, String> {
    let conn = open_versioning_db(data_dir)?;
    let parent_id = get_ref_commit(&conn, pack_name, "branch", DEFAULT_BRANCH)?;
    let empty_snapshot = PackSnapshot {
        schema: 1,
        draft: DraftPack {
            name: pack_name.to_string(),
            minecraft: None,
            loader: None,
            description: None,
            clean: vec!["mods".to_string()],
            expires_days: None,
            files: Vec::new(),
            variants: BTreeMap::new(),
        },
        manifests: BTreeMap::new(),
        unpublished: true,
    };
    let msg = message.unwrap_or("Unpublish pack");
    let now = Utc::now().timestamp();
    let cid = insert_commit_and_update_ref(
        &conn,
        &NewCommitParams {
            pack: pack_name,
            parent_id: parent_id.as_deref(),
            second_parent_id: None,
            restored_from: None,
            kind: "unpublish",
            branch_hint: Some(DEFAULT_BRANCH),
            published_rev: None,
            author,
            signer_key_id,
            message: msg,
            created_at: now,
            pinned: false,
            snapshot: &empty_snapshot,
        },
        Some(DEFAULT_BRANCH),
        None,
        Some(parent_id.as_deref()),
    )?;
    let _ = conn.execute(
        "UPDATE pack_refs SET published_variant = NULL WHERE pack = ?1 AND ref_type = 'branch'",
        params![pack_name],
    );
    Ok(cid)
}

// =============================================================================
// Ref Resolution, Ancestry & GC Retention
// =============================================================================

pub fn resolve_ref(conn: &Connection, pack: &str, spec: &str) -> Result<String, String> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Err("empty revision specifier".into());
    }
    let (base_spec, parent_hops) = if let Some((lhs, rhs)) = spec.rsplit_once('~') {
        if !lhs.is_empty() && !rhs.is_empty() && rhs.chars().all(|c| c.is_ascii_digit()) {
            let n: usize = rhs
                .parse()
                .map_err(|_| format!("invalid parent offset '~{rhs}'"))?;
            if n > 500 {
                return Err("parent offset '~N' too large (max 500)".into());
            }
            (lhs, n)
        } else {
            (spec, 0)
        }
    } else {
        (spec, 0)
    };

    let mut cid = resolve_base_ref(conn, pack, base_spec)?;
    for _ in 0..parent_hops {
        let parent: Option<String> = conn
            .query_row(
                "SELECT parent_id FROM pack_commits WHERE pack = ?1 AND commit_id = ?2",
                params![pack, cid],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("walk parent of {cid}: {e}"))?
            .flatten();
        cid = parent.ok_or_else(|| format!("commit '{spec}' has no parent at that depth"))?;
    }
    Ok(cid)
}

fn resolve_base_ref(conn: &Connection, pack: &str, spec: &str) -> Result<String, String> {
    if let Some(cid) = get_ref_commit(conn, pack, "branch", spec)? {
        return Ok(cid);
    }
    if let Some(cid) = get_ref_commit(conn, pack, "tag", spec)? {
        return Ok(cid);
    }
    if let Some(rev_str) = spec.strip_prefix("rev:")
        && let Ok(rev) = rev_str.parse::<i64>()
        && let Some(cid) = conn
            .query_row(
                "SELECT commit_id FROM pack_commits
                 WHERE pack = ?1 AND published_rev = ?2
                 ORDER BY created_at DESC, rowid DESC LIMIT 1",
                params![pack, rev],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| format!("lookup rev:{rev}: {e}"))?
    {
        return Ok(cid);
    }
    let lower = spec.to_ascii_lowercase();
    if SHA256_RE.is_match(&lower)
        && let Some(cid) = conn
            .query_row(
                "SELECT commit_id FROM pack_commits WHERE pack = ?1 AND commit_id = ?2",
                params![pack, lower],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| format!("lookup commit {lower}: {e}"))?
    {
        return Ok(cid);
    }
    if lower.len() >= 7 && lower.len() < 64 && lower.bytes().all(|b| b.is_ascii_hexdigit()) {
        let pattern = format!("{lower}%");
        let mut stmt = conn
            .prepare(
                "SELECT commit_id FROM pack_commits
                 WHERE pack = ?1 AND commit_id LIKE ?2
                 LIMIT 3",
            )
            .map_err(|e| format!("prepare prefix lookup: {e}"))?;
        let matches: Vec<String> = stmt
            .query_map(params![pack, pattern], |r| r.get::<_, String>(0))
            .map_err(|e| format!("query prefix lookup: {e}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("read prefix lookup: {e}"))?;
        if matches.len() == 1 {
            return Ok(matches[0].clone());
        } else if matches.len() > 1 {
            return Err(format!("ambiguous commit prefix '{spec}' (provide more characters)"));
        }
    }
    Err(format!("unknown ref or commit '{spec}' for pack '{pack}'"))
}

fn load_commit_parents_map(
    conn: &Connection,
    pack: &str,
) -> Result<HashMap<String, (Option<String>, Option<String>, i64, i64)>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT commit_id, parent_id, second_parent_id, created_at, rowid
             FROM pack_commits WHERE pack = ?1",
        )
        .map_err(|e| format!("prepare parents map: {e}"))?;
    let rows = stmt
        .query_map(params![pack], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
            ))
        })
        .map_err(|e| format!("query parents map: {e}"))?;
    let mut map = HashMap::new();
    for row in rows {
        let (cid, p1, p2, ts, rid) = row.map_err(|e| format!("read parents row: {e}"))?;
        map.insert(cid, (p1, p2, ts, rid));
    }
    Ok(map)
}

fn reachable_ancestors(
    parents: &HashMap<String, (Option<String>, Option<String>, i64, i64)>,
    start: &str,
) -> HashSet<String> {
    let mut visited = HashSet::new();
    let mut q = VecDeque::new();
    q.push_back(start.to_string());
    while let Some(cid) = q.pop_front() {
        if !visited.insert(cid.clone()) {
            continue;
        }
        if let Some((p1, p2, _, _)) = parents.get(&cid) {
            if let Some(a) = p1 {
                q.push_back(a.clone());
            }
            if let Some(b) = p2 {
                q.push_back(b.clone());
            }
        }
    }
    visited
}

pub fn find_lca(conn: &Connection, pack: &str, commit_a: &str, commit_b: &str) -> Result<Option<String>, String> {
    let parents = load_commit_parents_map(conn, pack)?;
    let anc_a = reachable_ancestors(&parents, commit_a);
    let anc_b = reachable_ancestors(&parents, commit_b);
    let common: HashSet<&String> = anc_a.intersection(&anc_b).collect();
    if common.is_empty() {
        return Ok(None);
    }
    let mut shadowed: HashSet<&str> = HashSet::new();
    for &c in &common {
        if let Some((p1, p2, _, _)) = parents.get(c.as_str()) {
            if let Some(a) = p1
                && common.contains(a)
            {
                shadowed.insert(a.as_str());
            }
            if let Some(b) = p2
                && common.contains(b)
            {
                shadowed.insert(b.as_str());
            }
        }
    }
    let best = common
        .into_iter()
        .filter(|c| !shadowed.contains(c.as_str()))
        .max_by_key(|c| parents.get(c.as_str()).map(|v| (v.2, v.3)).unwrap_or((0, 0)));
    Ok(best.cloned())
}

pub fn collect_protected_history_blobs(
    data_dir: &Path,
    retention: HistoryRetentionPolicy,
) -> Result<HistoryGcInfo, String> {
    let Some(conn) = open_versioning_db_readonly(data_dir)? else {
        return Ok(HistoryGcInfo::default());
    };
    collect_protected_history_blobs_with_conn(&conn, retention)
}

/// Computes GC-protected and archived commit IDs without scanning `pack_commit_blobs`.
/// When `pack_filter` is `Some(p)`, only commits and refs for pack `p` are inspected.
fn collect_protected_commit_ids_with_conn(
    conn: &Connection,
    retention: HistoryRetentionPolicy,
    pack_filter: Option<&str>,
) -> Result<(HashSet<String>, HashSet<String>), String> {
    if !versioning_tables_exist(conn)? {
        return Ok((HashSet::new(), HashSet::new()));
    }
    let mut protected_commit_ids = HashSet::new();
    let mut archived_commit_ids = HashSet::new();
    let now = Utc::now().timestamp();
    let cutoff = if retention.keep_days > 0 {
        let keep_secs = i64::try_from(retention.keep_days)
            .unwrap_or(i64::MAX)
            .saturating_mul(86_400);
        now.saturating_sub(keep_secs)
    } else {
        i64::MAX
    };

    if let Some(pack) = pack_filter {
        let mut stmt = conn
            .prepare("SELECT DISTINCT commit_id FROM pack_refs WHERE pack = ?1")
            .map_err(|e| format!("prepare pack_refs for GC retention: {e}"))?;
        let rows = stmt
            .query_map(params![pack], |r| r.get::<_, String>(0))
            .map_err(|e| format!("query pack_refs for GC retention: {e}"))?;
        for row in rows {
            protected_commit_ids.insert(row.map_err(|e| format!("read pack_refs row: {e}"))?);
        }

        let mut stmt = conn
            .prepare(
                "SELECT commit_id, created_at, pinned
                 FROM pack_commits
                 WHERE pack = ?1
                 ORDER BY created_at DESC, rowid DESC",
            )
            .map_err(|e| format!("prepare pack_commits for GC retention: {e}"))?;
        let rows = stmt
            .query_map(params![pack], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })
            .map_err(|e| format!("query pack_commits for GC retention: {e}"))?;
        for (idx, row) in rows.enumerate() {
            let (cid, created_at, pinned) =
                row.map_err(|e| format!("read pack_commits row: {e}"))?;
            let in_last_n = retention.keep_last > 0 && idx < retention.keep_last;
            let in_days = retention.keep_days > 0 && created_at >= cutoff;
            let is_protected =
                pinned != 0 || in_last_n || in_days || protected_commit_ids.contains(&cid);
            if is_protected {
                protected_commit_ids.insert(cid);
            } else {
                archived_commit_ids.insert(cid);
            }
        }
        return Ok((protected_commit_ids, archived_commit_ids));
    }

    {
        let mut stmt = conn
            .prepare("SELECT DISTINCT commit_id FROM pack_refs")
            .map_err(|e| format!("prepare pack_refs for GC retention: {e}"))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| format!("query pack_refs for GC retention: {e}"))?;
        for row in rows {
            protected_commit_ids.insert(row.map_err(|e| format!("read pack_refs row: {e}"))?);
        }
    }

    let mut per_pack_seen: HashMap<String, usize> = HashMap::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT commit_id, pack, created_at, pinned
                 FROM pack_commits
                 ORDER BY pack ASC, created_at DESC, rowid DESC",
            )
            .map_err(|e| format!("prepare pack_commits for GC retention: {e}"))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            })
            .map_err(|e| format!("query pack_commits for GC retention: {e}"))?;
        for row in rows {
            let (cid, pack, created_at, pinned) =
                row.map_err(|e| format!("read pack_commits row: {e}"))?;
            let idx = per_pack_seen.entry(pack).or_insert(0);
            let in_last_n = retention.keep_last > 0 && *idx < retention.keep_last;
            *idx += 1;
            let in_days = retention.keep_days > 0 && created_at >= cutoff;
            let is_protected =
                pinned != 0 || in_last_n || in_days || protected_commit_ids.contains(&cid);
            if is_protected {
                protected_commit_ids.insert(cid);
            } else {
                archived_commit_ids.insert(cid);
            }
        }
    }

    Ok((protected_commit_ids, archived_commit_ids))
}

pub fn collect_protected_history_blobs_with_conn(
    conn: &Connection,
    retention: HistoryRetentionPolicy,
) -> Result<HistoryGcInfo, String> {
    let (protected_commit_ids, archived_commit_ids) =
        collect_protected_commit_ids_with_conn(conn, retention, None)?;
    let mut info = HistoryGcInfo {
        protected_commit_ids,
        archived_commit_ids,
        protected_local_blobs: HashSet::new(),
    };

    if !info.protected_commit_ids.is_empty() {
        let mut stmt = conn
            .prepare("SELECT commit_id, sha256 FROM pack_commit_blobs WHERE is_local = 1")
            .map_err(|e| format!("prepare pack_commit_blobs for GC retention: {e}"))?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .map_err(|e| format!("query pack_commit_blobs for GC retention: {e}"))?;
        for row in rows {
            let (cid, sha) = row.map_err(|e| format!("read pack_commit_blobs row: {e}"))?;
            if info.protected_commit_ids.contains(&cid) && SHA256_RE.is_match(&sha) {
                info.protected_local_blobs.insert(sha);
            }
        }
    }

    Ok(info)
}

fn blob_exists_on_disk(data_dir: &Path, sha: &str) -> bool {
    data_dir.join("blobs").join(sha).is_file()
        || data_dir.join(DRAFT_BLOBS_DIR).join(sha).is_file()
}

fn commit_blob_status(
    conn: &Connection,
    data_dir: &Path,
    commit_id: &str,
    protected_commits: &HashSet<String>,
) -> CommitBlobStatus {
    let mut total_local = 0usize;
    let mut present_local = 0usize;
    if let Ok(mut stmt) =
        conn.prepare("SELECT sha256 FROM pack_commit_blobs WHERE commit_id = ?1 AND is_local = 1")
        && let Ok(rows) = stmt.query_map(params![commit_id], |r| r.get::<_, String>(0))
    {
        for sha in rows.flatten() {
            total_local += 1;
            if blob_exists_on_disk(data_dir, &sha) {
                present_local += 1;
            }
        }
    }
    let missing_local = total_local.saturating_sub(present_local);
    CommitBlobStatus {
        total_local,
        present_local,
        missing_local,
        protected_by_gc: protected_commits.contains(commit_id),
        restorable: missing_local == 0,
    }
}

/// Marks commits whose local blobs were intentionally deleted by GC so `verify` distinguishes
/// intentional GC archiving from unexpected missing/corrupt blobs even across policy changes.
/// Only marks commits for blobs that no longer exist anywhere on disk (neither `blobs/` nor
/// `draft-blobs/`), so cleaning up a redundant `draft-blobs/` duplicate never marks a live commit.
pub fn mark_commits_pruned_for_blobs(data_dir: &Path, deleted_shas: &[String]) -> Result<(), String> {
    if deleted_shas.is_empty() || !data_dir.join(".packsync.db").is_file() {
        return Ok(());
    }
    let gone_shas: Vec<&str> = deleted_shas
        .iter()
        .map(|raw| raw.rsplit('/').next().unwrap_or(raw.as_str()))
        .filter(|sha| SHA256_RE.is_match(sha) && !blob_exists_on_disk(data_dir, sha))
        .collect();
    if gone_shas.is_empty() {
        return Ok(());
    }
    let conn = open_versioning_db(data_dir)
        .map_err(|e| format!("open versioning DB to mark GC-pruned blobs: {e}"))?;
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| format!("begin tx for marking GC-pruned blobs: {e}"))?;
    let res: Result<(), String> = (|| {
        let mut stmt = conn
            .prepare(
                "UPDATE pack_commit_blobs SET pruned_by_gc = 1
                 WHERE sha256 = ?1 AND is_local = 1",
            )
            .map_err(|e| format!("prepare per-blob pruned_by_gc update: {e}"))?;
        for sha in &gone_shas {
            stmt.execute(params![sha])
                .map_err(|e| format!("mark per-blob pruned_by_gc for {sha}: {e}"))?;
        }
        Ok(())
    })();
    match res {
        Ok(()) => conn
            .execute_batch("COMMIT;")
            .map_err(|e| format!("commit GC-pruned blob marks: {e}")),
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

/// Clears per-blob `pruned_by_gc` marks on an existing DB connection without running DDL migrations.
pub fn clear_pruned_flag_for_blobs_with_conn(
    conn: &Connection,
    restored_shas: &[String],
) -> Result<(), String> {
    if restored_shas.is_empty() {
        return Ok(());
    }
    let valid_shas: Vec<&str> = restored_shas
        .iter()
        .map(String::as_str)
        .filter(|sha| SHA256_RE.is_match(sha))
        .collect();
    if valid_shas.is_empty() {
        return Ok(());
    }
    if !table_exists(conn, "pack_commit_blobs")? || !blob_pruned_column_exists(conn)? {
        return Ok(());
    }
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| format!("begin tx clearing pruned_by_gc: {e}"))?;
    let res = (|| -> Result<(), String> {
        let mut stmt = conn
            .prepare(
                "UPDATE pack_commit_blobs SET pruned_by_gc = 0
                 WHERE sha256 = ?1 AND pruned_by_gc != 0",
            )
            .map_err(|e| format!("prepare clear pruned_by_gc: {e}"))?;
        for sha in &valid_shas {
            stmt.execute(params![sha])
                .map_err(|e| format!("clear pruned_by_gc for {sha}: {e}"))?;
        }
        Ok(())
    })();
    match res {
        Ok(()) => conn
            .execute_batch("COMMIT;")
            .map_err(|e| format!("commit clear pruned_by_gc: {e}")),
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

/// Clears per-blob `pruned_by_gc` marks when previously GC-pruned blobs are re-uploaded,
/// ingested, or promoted back onto disk so `verify` immediately resumes verifying them.
pub fn clear_pruned_flag_for_blobs(data_dir: &Path, restored_shas: &[String]) {
    if restored_shas.is_empty() {
        return;
    }
    let db_path = data_dir.join(".packsync.db");
    if !db_path.is_file() {
        return;
    }
    let Ok(conn) = Connection::open(&db_path) else {
        return;
    };
    let _ = conn.execute_batch("PRAGMA busy_timeout=5000;");
    let _ = clear_pruned_flag_for_blobs_with_conn(&conn, restored_shas);
}

pub fn verify_protected_commits(
    data_dir: &Path,
    verified_public_blobs: &HashSet<String>,
    verified_draft_blobs: &HashSet<String>,
    retention: HistoryRetentionPolicy,
) -> (usize, usize, Vec<String>) {
    let conn = match open_versioning_db_readonly(data_dir) {
        Ok(Some(c)) => c,
        Ok(None) => return (0, 0, Vec::new()),
        Err(e) => return (0, 0, vec![format!("version history DB unreadable: {e}")]),
    };
    match versioning_tables_exist(&conn) {
        Ok(false) => return (0, 0, Vec::new()),
        Err(e) => return (0, 0, vec![format!("version history schema check failed: {e}")]),
        Ok(true) => {}
    }
    let gc_info = match collect_protected_history_blobs_with_conn(&conn, retention) {
        Ok(info) => info,
        Err(e) => return (0, 0, vec![format!("version history retention query failed: {e}")]),
    };
    let has_per_blob_pruned = match blob_pruned_column_exists(&conn) {
        Ok(v) => v,
        Err(e) => return (0, 0, vec![format!("version history schema inspection failed: {e}")]),
    };
    let mut errors = Vec::new();
    let mut commits_with_pruned_blobs: HashSet<String> = HashSet::new();

    let sql = if has_per_blob_pruned {
        "SELECT c.pack, c.commit_id, b.sha256, b.pruned_by_gc
         FROM pack_commit_blobs b
         JOIN pack_commits c ON c.commit_id = b.commit_id
         WHERE b.is_local = 1"
    } else {
        "SELECT c.pack, c.commit_id, b.sha256, c.pruned_by_gc
         FROM pack_commit_blobs b
         JOIN pack_commits c ON c.commit_id = b.commit_id
         WHERE b.is_local = 1"
    };

    match conn.prepare(sql) {
        Ok(mut stmt) => match stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)? != 0,
            ))
        }) {
            Ok(rows) => {
                for row in rows {
                    match row {
                        Ok((pack, cid, sha, blob_pruned)) => {
                            if blob_pruned {
                                commits_with_pruned_blobs.insert(cid.clone());
                            }
                            if !gc_info.protected_commit_ids.contains(&cid) {
                                continue;
                            }
                            if blob_pruned {
                                continue;
                            }
                            if !verified_public_blobs.contains(&sha)
                                && !verified_draft_blobs.contains(&sha)
                            {
                                errors.push(format!(
                                    "protected history commit {pack}@{} references missing or corrupt local blob {sha}",
                                    &cid[..10.min(cid.len())]
                                ));
                            }
                        }
                        Err(e) => errors.push(format!("read commit blob row: {e}")),
                    }
                }
            }
            Err(e) => errors.push(format!("query commit blobs: {e}")),
        },
        Err(e) => errors.push(format!("prepare commit blobs query: {e}")),
    }

    let archived_total = gc_info
        .archived_commit_ids
        .union(&commits_with_pruned_blobs)
        .count();
    let protected_active = gc_info
        .protected_commit_ids
        .difference(&commits_with_pruned_blobs)
        .count();
    (protected_active, archived_total, errors)
}

// =============================================================================
// Mod-Aware Diff Engine & History Queries
// =============================================================================

fn normalize_mod_stem(path: &str) -> Option<String> {
    let fname = path.rsplit('/').next().unwrap_or(path);
    let lower = fname.to_ascii_lowercase();
    if !lower.ends_with(".jar") && !lower.ends_with(".zip") {
        return None;
    }
    let stem = lower.trim_end_matches(".jar").trim_end_matches(".zip");
    let mut base = String::new();
    let bytes = stem.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if matches!(b, b'-' | b'_' | b'+' | b' ')
            && let Some(&next) = bytes.get(i + 1)
            && (next.is_ascii_digit()
                || (next == b'v'
                    && bytes.get(i + 2).map(|c| c.is_ascii_digit()).unwrap_or(false))
                || stem[i + 1..].starts_with("mc1.")
                || stem[i + 1..].starts_with("forge-")
                || stem[i + 1..].starts_with("fabric-")
                || stem[i + 1..].starts_with("neoforge-")
                || stem[i + 1..].starts_with("quilt-"))
        {
            break;
        }
        base.push(b as char);
        i += 1;
    }
    let dir = path
        .rsplit_once('/')
        .map(|(d, _)| d.to_ascii_lowercase())
        .unwrap_or_default();
    let clean: String = base.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    if clean.len() < 3 {
        return None;
    }
    Some(format!("{dir}/{clean}"))
}

fn diff_draft_file_lists(old_files: &[DraftFile], new_files: &[DraftFile]) -> FileSetDiff {
    let old_map: BTreeMap<String, &DraftFile> = old_files
        .iter()
        .map(|f| (f.path.to_ascii_lowercase(), f))
        .collect();
    let new_map: BTreeMap<String, &DraftFile> = new_files
        .iter()
        .map(|f| (f.path.to_ascii_lowercase(), f))
        .collect();

    let mut raw_added: Vec<&DraftFile> = Vec::new();
    let mut raw_removed: Vec<&DraftFile> = Vec::new();
    let mut updated: Vec<FileUpdatedEntry> = Vec::new();

    for (k, nf) in &new_map {
        match old_map.get(k) {
            None => raw_added.push(nf),
            Some(of) if of.sha256 != nf.sha256 => {
                updated.push(FileUpdatedEntry {
                    path: nf.path.clone(),
                    old_sha256: of.sha256.clone(),
                    new_sha256: nf.sha256.clone(),
                    old_size: of.size,
                    new_size: nf.size,
                });
            }
            _ => {}
        }
    }
    for (k, of) in &old_map {
        if !new_map.contains_key(k) {
            raw_removed.push(of);
        }
    }

    let mut matched_add: HashSet<usize> = HashSet::new();
    let mut matched_rem: HashSet<usize> = HashSet::new();
    let mut replaced: Vec<FileReplacedEntry> = Vec::new();

    for (ri, of) in raw_removed.iter().enumerate() {
        let Some(ref pid) = of.modrinth_project_id else {
            continue;
        };
        if let Some((ai, nf)) = raw_added.iter().enumerate().find(|(ai, nf)| {
            !matched_add.contains(ai) && nf.modrinth_project_id.as_deref() == Some(pid.as_str())
        }) {
            matched_rem.insert(ri);
            matched_add.insert(ai);
            replaced.push(FileReplacedEntry {
                old_path: of.path.clone(),
                new_path: nf.path.clone(),
                old_sha256: of.sha256.clone(),
                new_sha256: nf.sha256.clone(),
                old_size: of.size,
                new_size: nf.size,
            });
        }
    }

    for (ri, of) in raw_removed.iter().enumerate() {
        if matched_rem.contains(&ri) {
            continue;
        }
        let Some(ostem) = normalize_mod_stem(&of.path) else {
            continue;
        };
        let candidates: Vec<(usize, &&DraftFile)> = raw_added
            .iter()
            .enumerate()
            .filter(|(ai, nf)| {
                !matched_add.contains(ai)
                    && normalize_mod_stem(&nf.path).as_deref() == Some(ostem.as_str())
            })
            .collect();
        if candidates.len() == 1 {
            let (ai, nf) = candidates[0];
            matched_rem.insert(ri);
            matched_add.insert(ai);
            replaced.push(FileReplacedEntry {
                old_path: of.path.clone(),
                new_path: nf.path.clone(),
                old_sha256: of.sha256.clone(),
                new_sha256: nf.sha256.clone(),
                old_size: of.size,
                new_size: nf.size,
            });
        }
    }

    let mut added: Vec<FileDiffEntry> = raw_added
        .into_iter()
        .enumerate()
        .filter(|(i, _)| !matched_add.contains(i))
        .map(|(_, f)| FileDiffEntry {
            path: f.path.clone(),
            sha256: f.sha256.clone(),
            size: f.size,
            source: f.source.clone(),
        })
        .collect();
    let mut removed: Vec<FileDiffEntry> = raw_removed
        .into_iter()
        .enumerate()
        .filter(|(i, _)| !matched_rem.contains(i))
        .map(|(_, f)| FileDiffEntry {
            path: f.path.clone(),
            sha256: f.sha256.clone(),
            size: f.size,
            source: f.source.clone(),
        })
        .collect();

    added.sort_by(|a, b| a.path.cmp(&b.path));
    removed.sort_by(|a, b| a.path.cmp(&b.path));
    updated.sort_by(|a, b| a.path.cmp(&b.path));
    replaced.sort_by(|a, b| a.new_path.cmp(&b.new_path));

    FileSetDiff {
        added,
        replaced,
        updated,
        removed,
    }
}

pub fn resolve_draft_effective_variants(
    draft: &DraftPack,
) -> Result<BTreeMap<String, (Vec<DraftFile>, Vec<String>)>, String> {
    let mut raw_variants = draft.variants.clone();
    if raw_variants.is_empty() {
        raw_variants.insert("full".to_string(), DraftVariant::default());
    }

    #[derive(Clone)]
    struct ResolvedVar {
        exclude: Vec<String>,
        overlays: Vec<DraftFile>,
        clean: Vec<String>,
    }

    fn resolve_one(
        vn: &str,
        stack: &mut Vec<String>,
        raw: &BTreeMap<String, DraftVariant>,
        draft: &DraftPack,
        out: &mut HashMap<String, ResolvedVar>,
    ) -> Result<ResolvedVar, String> {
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
            ResolvedVar {
                exclude: Vec::new(),
                overlays: Vec::new(),
                clean: draft.clean.clone(),
            }
        };
        stack.pop();
        let mut exclude = parent.exclude;
        exclude.extend(v.exclude.iter().cloned());
        let mut overlays = parent.overlays;
        overlays.extend(v.overlays.iter().cloned());
        let clean = v.clean.clone().unwrap_or(parent.clean);
        let r = ResolvedVar {
            exclude,
            overlays,
            clean,
        };
        out.insert(vn.to_string(), r.clone());
        Ok(r)
    }

    let mut memo = HashMap::new();
    let mut result = BTreeMap::new();
    for vn in raw_variants.keys() {
        let mut stack = Vec::new();
        let rv = resolve_one(vn, &mut stack, &raw_variants, draft, &mut memo)?;
        let mut fmap: BTreeMap<String, DraftFile> = draft
            .files
            .iter()
            .map(|f| (f.path.to_ascii_lowercase(), f.clone()))
            .collect();
        for g in &rv.exclude {
            if let Ok(rx) = glob_to_regex(g) {
                fmap.retain(|_, f| !rx.is_match(&f.path));
            }
        }
        for ov in &rv.overlays {
            fmap.insert(ov.path.to_ascii_lowercase(), ov.clone());
        }
        let mut files: Vec<DraftFile> = fmap.into_values().collect();
        files.sort_by(|a, b| a.path.cmp(&b.path));
        result.insert(vn.clone(), (files, rv.clean));
    }
    Ok(result)
}

pub fn compute_snapshot_diff(
    from_commit: Option<&str>,
    from_snap: Option<&PackSnapshot>,
    to_commit: &str,
    to_snap: &PackSnapshot,
) -> PackDiff {
    let mut meta_changes = Vec::new();
    let empty_draft = DraftPack {
        name: to_snap.draft.name.clone(),
        minecraft: None,
        loader: None,
        description: None,
        clean: Vec::new(),
        expires_days: None,
        files: Vec::new(),
        variants: BTreeMap::new(),
    };
    let old_draft = from_snap
        .filter(|s| !s.unpublished)
        .map(|s| &s.draft)
        .unwrap_or(&empty_draft);
    let new_draft = if to_snap.unpublished {
        &empty_draft
    } else {
        &to_snap.draft
    };

    let mut cmp_opt = |field: &str, a: &Option<String>, b: &Option<String>| {
        if a != b {
            meta_changes.push(MetaChange {
                field: field.to_string(),
                old: a.clone().unwrap_or_else(|| "(none)".into()),
                new: b.clone().unwrap_or_else(|| "(none)".into()),
            });
        }
    };
    cmp_opt("minecraft", &old_draft.minecraft, &new_draft.minecraft);
    cmp_opt("loader", &old_draft.loader, &new_draft.loader);
    cmp_opt("description", &old_draft.description, &new_draft.description);
    if old_draft.clean != new_draft.clean {
        meta_changes.push(MetaChange {
            field: "clean".into(),
            old: old_draft.clean.join(", "),
            new: new_draft.clean.join(", "),
        });
    }
    if old_draft.expires_days != new_draft.expires_days {
        meta_changes.push(MetaChange {
            field: "expires_days".into(),
            old: old_draft
                .expires_days
                .map(|d| d.to_string())
                .unwrap_or_else(|| "(none)".into()),
            new: new_draft
                .expires_days
                .map(|d| d.to_string())
                .unwrap_or_else(|| "(none)".into()),
        });
    }

    let base_files = diff_draft_file_lists(&old_draft.files, &new_draft.files);

    let old_vars = if from_snap.map(|s| s.unpublished).unwrap_or(true) {
        BTreeMap::new()
    } else {
        resolve_draft_effective_variants(old_draft).unwrap_or_default()
    };
    let new_vars = if to_snap.unpublished {
        BTreeMap::new()
    } else {
        resolve_draft_effective_variants(new_draft).unwrap_or_default()
    };

    let all_vnames: BTreeSet<String> = old_vars.keys().chain(new_vars.keys()).cloned().collect();
    let mut variants = Vec::new();
    for vn in all_vnames {
        match (old_vars.get(&vn), new_vars.get(&vn)) {
            (None, Some((nf, _))) => {
                variants.push(VariantDiffEntry {
                    variant: vn,
                    status: "added".into(),
                    files: diff_draft_file_lists(&[], nf),
                });
            }
            (Some((of, _)), None) => {
                variants.push(VariantDiffEntry {
                    variant: vn,
                    status: "removed".into(),
                    files: diff_draft_file_lists(of, &[]),
                });
            }
            (Some((of, oc)), Some((nf, nc))) => {
                let d = diff_draft_file_lists(of, nf);
                if !d.is_empty() || oc != nc {
                    variants.push(VariantDiffEntry {
                        variant: vn,
                        status: "modified".into(),
                        files: d,
                    });
                }
            }
            (None, None) => {}
        }
    }

    let has_changes = !meta_changes.is_empty() || !base_files.is_empty() || !variants.is_empty();
    PackDiff {
        from_commit: from_commit.map(ToString::to_string),
        to_commit: to_commit.to_string(),
        meta_changes,
        base_files,
        variants,
        has_changes,
    }
}

struct CommitRow {
    commit_id: String,
    pack: String,
    parent_id: Option<String>,
    second_parent_id: Option<String>,
    restored_from: Option<String>,
    kind: String,
    branch_hint: Option<String>,
    published_rev: Option<u64>,
    author: String,
    signer_key_id: Option<String>,
    message: String,
    created_at: i64,
    pinned: bool,
    snapshot_json: String,
    file_count: usize,
    total_bytes: u64,
}

fn load_commit_row(
    conn: &Connection,
    pack: &str,
    commit_id: &str,
) -> Result<(CommitRow, PackSnapshot), String> {
    let row = conn
        .query_row(
            "SELECT commit_id, pack, parent_id, second_parent_id, restored_from,
                    kind, branch_hint, published_rev, author, signer_key_id,
                    message, created_at, pinned, snapshot_json, file_count, total_bytes
             FROM pack_commits WHERE pack = ?1 AND commit_id = ?2",
            params![pack, commit_id],
            |r| {
                Ok(CommitRow {
                    commit_id: r.get(0)?,
                    pack: r.get(1)?,
                    parent_id: r.get(2)?,
                    second_parent_id: r.get(3)?,
                    restored_from: r.get(4)?,
                    kind: r.get(5)?,
                    branch_hint: r.get(6)?,
                    published_rev: r.get::<_, Option<i64>>(7)?.map(|v| v as u64),
                    author: r.get(8)?,
                    signer_key_id: r.get(9)?,
                    message: r.get(10)?,
                    created_at: r.get(11)?,
                    pinned: r.get::<_, i64>(12)? != 0,
                    snapshot_json: r.get(13)?,
                    file_count: r.get::<_, i64>(14)? as usize,
                    total_bytes: r.get::<_, i64>(15)? as u64,
                })
            },
        )
        .optional()
        .map_err(|e| format!("load commit {commit_id}: {e}"))?
        .ok_or_else(|| format!("commit '{commit_id}' not found for pack '{pack}'"))?;
    let snapshot: PackSnapshot = serde_json::from_str(&row.snapshot_json)
        .map_err(|e| format!("parse snapshot for commit {commit_id}: {e}"))?;
    Ok((row, snapshot))
}

fn load_refs_by_commit(conn: &Connection, pack: &str) -> Result<HashMap<String, Vec<RefBadge>>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT commit_id, ref_type, name, published_variant
             FROM pack_refs WHERE pack = ?1
             ORDER BY CASE WHEN ref_type='branch' AND name='main' THEN 0 WHEN ref_type='branch' THEN 1 ELSE 2 END, name ASC",
        )
        .map_err(|e| format!("prepare refs by commit: {e}"))?;
    let rows = stmt
        .query_map(params![pack], |r| {
            Ok((
                r.get::<_, String>(0)?,
                RefBadge {
                    ref_type: r.get(1)?,
                    name: r.get(2)?,
                    published_variant: r.get(3)?,
                },
            ))
        })
        .map_err(|e| format!("query refs by commit: {e}"))?;
    let mut map: HashMap<String, Vec<RefBadge>> = HashMap::new();
    for row in rows {
        let (cid, badge) = row.map_err(|e| format!("read ref row: {e}"))?;
        map.entry(cid).or_default().push(badge);
    }
    Ok(map)
}

fn build_commit_summary_with_cache(
    conn: &Connection,
    data_dir: &Path,
    row: &CommitRow,
    snap: &PackSnapshot,
    refs_map: &HashMap<String, Vec<RefBadge>>,
    protected_commits: &HashSet<String>,
    snap_cache: &mut HashMap<String, PackSnapshot>,
) -> CommitSummary {
    let blob_status = commit_blob_status(conn, data_dir, &row.commit_id, protected_commits);
    let mut parent_unpublished = false;
    let diff_stats = if let Some(ref pid) = row.parent_id {
        if !snap_cache.contains_key(pid)
            && let Ok((_, psnap)) = load_commit_row(conn, &row.pack, pid)
        {
            snap_cache.insert(pid.clone(), psnap);
        }
        snap_cache.get(pid).map(|psnap| {
            parent_unpublished = psnap.unpublished;
            let d = compute_snapshot_diff(Some(pid), Some(psnap), &row.commit_id, snap);
            CommitDiffStats {
                added: d.base_files.added.len(),
                replaced: d.base_files.replaced.len(),
                updated: d.base_files.updated.len(),
                removed: d.base_files.removed.len(),
                meta_changed: !d.meta_changes.is_empty(),
                variants_changed: d.variants.len(),
            }
        })
    } else {
        Some(CommitDiffStats {
            added: snap.draft.files.len(),
            replaced: 0,
            updated: 0,
            removed: 0,
            meta_changed: false,
            variants_changed: snap.draft.variants.len(),
        })
    };
    CommitSummary {
        commit_id: row.commit_id.clone(),
        short_id: row.commit_id[..10.min(row.commit_id.len())].to_string(),
        pack: row.pack.clone(),
        parent_id: row.parent_id.clone(),
        second_parent_id: row.second_parent_id.clone(),
        restored_from: row.restored_from.clone(),
        kind: row.kind.clone(),
        branch_hint: row.branch_hint.clone(),
        published_rev: row.published_rev,
        author: row.author.clone(),
        signer_key_id: row.signer_key_id.clone(),
        message: row.message.clone(),
        created_at: row.created_at,
        pinned: row.pinned,
        unpublished: snap.unpublished,
        parent_unpublished,
        file_count: row.file_count,
        total_bytes: row.total_bytes,
        refs: refs_map.get(&row.commit_id).cloned().unwrap_or_default(),
        blob_status,
        diff_stats,
    }
}

fn build_commit_summary(
    conn: &Connection,
    data_dir: &Path,
    row: &CommitRow,
    snap: &PackSnapshot,
    refs_map: &HashMap<String, Vec<RefBadge>>,
    protected_commits: &HashSet<String>,
) -> CommitSummary {
    let mut cache = HashMap::new();
    build_commit_summary_with_cache(conn, data_dir, row, snap, refs_map, protected_commits, &mut cache)
}

pub fn list_versioned_packs(
    conn: &Connection,
    data_dir: &Path,
) -> Result<Vec<VersionedPackSummary>, String> {
    if !versioning_tables_exist(conn)? {
        return Ok(Vec::new());
    }
    let live_idx = read_existing_index(&data_dir.join("packs/index.json"));
    let live_map: HashMap<String, Vec<String>> = live_idx
        .map(|idx| {
            idx.packs
                .into_iter()
                .map(|p| (p.name, p.variants.keys().cloned().collect()))
                .collect()
        })
        .unwrap_or_default();

    let mut stmt = conn
        .prepare("SELECT DISTINCT pack FROM pack_commits ORDER BY pack ASC")
        .map_err(|e| format!("prepare list versioned packs: {e}"))?;
    let packs: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(|e| format!("query versioned packs: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("read versioned packs: {e}"))?;

    let mut out = Vec::with_capacity(packs.len());
    for pack in packs {
        let commits_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM pack_commits WHERE pack = ?1",
                params![pack],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let branches_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM pack_refs WHERE pack = ?1 AND ref_type = 'branch'",
                params![pack],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let tags_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM pack_refs WHERE pack = ?1 AND ref_type = 'tag'",
                params![pack],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let main_head = get_ref_commit(conn, &pack, "branch", DEFAULT_BRANCH)?;
        let (main_published_rev, main_updated_at) = if let Some(ref mh) = main_head {
            conn.query_row(
                "SELECT published_rev, created_at FROM pack_commits WHERE commit_id = ?1",
                params![mh],
                |r| {
                    Ok((
                        r.get::<_, Option<i64>>(0)?.map(|v| v as u64),
                        r.get::<_, Option<i64>>(1)?,
                    ))
                },
            )
            .unwrap_or((None, None))
        } else {
            (None, None)
        };
        let live_variants = live_map.get(&pack).cloned().unwrap_or_default();
        let is_live = !live_variants.is_empty();
        out.push(VersionedPackSummary {
            pack,
            is_live,
            live_variants,
            main_short_id: main_head.as_deref().map(|s| s[..10.min(s.len())].to_string()),
            main_head,
            main_published_rev,
            main_updated_at,
            branches_count: branches_count as usize,
            tags_count: tags_count as usize,
            commits_count: commits_count as usize,
        });
    }
    Ok(out)
}

pub fn list_pack_refs(
    conn: &Connection,
    data_dir: &Path,
    pack: &str,
) -> Result<PackRefsResponse, String> {
    if !is_valid_pack_name(pack) {
        return Err(format!("invalid pack name '{pack}'"));
    }

    let live_variants: Vec<String> = read_existing_index(&data_dir.join("packs/index.json"))
        .and_then(|idx| idx.packs.into_iter().find(|p| p.name == pack))
        .map(|p| p.variants.keys().cloned().collect())
        .unwrap_or_default();
    let is_live = !live_variants.is_empty();

    let parents = load_commit_parents_map(conn, pack)?;
    let main_head = get_ref_commit(conn, pack, "branch", DEFAULT_BRANCH)?;
    let main_anc = main_head
        .as_deref()
        .map(|h| reachable_ancestors(&parents, h))
        .unwrap_or_default();

    let mut branches = Vec::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT r.name, r.commit_id, r.updated_at, r.updated_by, r.published_variant,
                        c.message, c.kind, c.published_rev
                 FROM pack_refs r
                 JOIN pack_commits c ON c.commit_id = r.commit_id
                 WHERE r.pack = ?1 AND r.ref_type = 'branch'
                 ORDER BY CASE WHEN r.name = 'main' THEN 0 ELSE 1 END, r.updated_at DESC, r.name ASC",
            )
            .map_err(|e| format!("prepare list branches: {e}"))?;
        let rows = stmt
            .query_map(params![pack], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, Option<i64>>(7)?.map(|v| v as u64),
                ))
            })
            .map_err(|e| format!("query list branches: {e}"))?;
        for row in rows {
            let (name, cid, updated_at, updated_by, published_variant, head_message, head_kind, published_rev) =
                row.map_err(|e| format!("read branch row: {e}"))?;
            let (ahead, behind) = if name == DEFAULT_BRANCH || main_head.is_none() {
                (0, 0)
            } else {
                let br_anc = reachable_ancestors(&parents, &cid);
                let ahead = br_anc.difference(&main_anc).count();
                let behind = main_anc.difference(&br_anc).count();
                (ahead, behind)
            };
            branches.push(BranchInfo {
                is_main: name == DEFAULT_BRANCH,
                name,
                short_id: cid[..10.min(cid.len())].to_string(),
                commit_id: cid,
                updated_at,
                updated_by,
                published_variant,
                ahead_of_main: ahead,
                behind_main: behind,
                head_message,
                head_kind,
                published_rev,
            });
        }
    }

    let mut tags = Vec::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT r.name, r.commit_id, r.updated_at, r.updated_by, c.message
                 FROM pack_refs r
                 JOIN pack_commits c ON c.commit_id = r.commit_id
                 WHERE r.pack = ?1 AND r.ref_type = 'tag'
                 ORDER BY r.updated_at DESC, r.name ASC",
            )
            .map_err(|e| format!("prepare list tags: {e}"))?;
        let rows = stmt
            .query_map(params![pack], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                ))
            })
            .map_err(|e| format!("query list tags: {e}"))?;
        for row in rows {
            let (name, cid, updated_at, updated_by, message) =
                row.map_err(|e| format!("read tag row: {e}"))?;
            tags.push(TagInfo {
                name,
                short_id: cid[..10.min(cid.len())].to_string(),
                commit_id: cid,
                updated_at,
                updated_by,
                message,
            });
        }
    }

    let total_commits: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM pack_commits WHERE pack = ?1",
            params![pack],
            |r| r.get(0),
        )
        .unwrap_or(0);

    Ok(PackRefsResponse {
        pack: pack.to_string(),
        is_live,
        live_variants,
        branches,
        tags,
        total_commits: total_commits as usize,
    })
}

pub fn get_commit_log(
    conn: &Connection,
    data_dir: &Path,
    pack: &str,
    ref_spec: Option<&str>,
    limit: usize,
    offset: usize,
    retention: HistoryRetentionPolicy,
) -> Result<CommitLogResponse, String> {
    if !is_valid_pack_name(pack) {
        return Err(format!("invalid pack name '{pack}'"));
    }

    let limit = limit.clamp(1, 200);
    let spec = ref_spec.map(str::trim).filter(|s| !s.is_empty()).unwrap_or(DEFAULT_BRANCH);
    let parents = load_commit_parents_map(conn, pack)?;

    let (resolved_commit, ordered_ids): (Option<String>, Vec<String>) = if spec == "--all" || spec == "ALL" {
        let mut stmt = conn
            .prepare(
                "SELECT commit_id FROM pack_commits WHERE pack = ?1
                 ORDER BY created_at DESC, rowid DESC",
            )
            .map_err(|e| format!("prepare all commits: {e}"))?;
        let ids: Vec<String> = stmt
            .query_map(params![pack], |r| r.get::<_, String>(0))
            .map_err(|e| format!("query all commits: {e}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("read all commits: {e}"))?;
        (None, ids)
    } else {
        match resolve_ref(conn, pack, spec) {
            Ok(head) => {
                let reachable = reachable_ancestors(&parents, &head);
                let mut ids: Vec<String> = reachable.into_iter().collect();
                ids.sort_by(|a, b| {
                    let ka = parents.get(a).map(|v| (v.2, v.3)).unwrap_or((0, 0));
                    let kb = parents.get(b).map(|v| (v.2, v.3)).unwrap_or((0, 0));
                    kb.cmp(&ka).then_with(|| a.cmp(b))
                });
                (Some(head), ids)
            }
            Err(_) if spec == DEFAULT_BRANCH => (None, Vec::new()),
            Err(e) => return Err(e),
        }
    };

    let total = ordered_ids.len();
    let (protected_commit_ids, _) = collect_protected_commit_ids_with_conn(conn, retention, Some(pack))?;
    let refs_map = load_refs_by_commit(conn, pack)?;

    let mut commits = Vec::new();
    let mut snap_cache: HashMap<String, PackSnapshot> = HashMap::new();
    for cid in ordered_ids.into_iter().skip(offset).take(limit) {
        if let Ok((row, snap)) = load_commit_row(conn, pack, &cid) {
            let summary = build_commit_summary_with_cache(
                conn,
                data_dir,
                &row,
                &snap,
                &refs_map,
                &protected_commit_ids,
                &mut snap_cache,
            );
            snap_cache.insert(cid, snap);
            commits.push(summary);
        }
    }

    Ok(CommitLogResponse {
        pack: pack.to_string(),
        ref_spec: spec.to_string(),
        resolved_commit,
        total,
        limit,
        offset,
        commits,
    })
}

pub fn get_commit_detail(
    conn: &Connection,
    data_dir: &Path,
    pack: &str,
    rev_spec: &str,
    retention: HistoryRetentionPolicy,
) -> Result<CommitDetailResponse, String> {
    if !is_valid_pack_name(pack) {
        return Err(format!("invalid pack name '{pack}'"));
    }
    let cid = resolve_ref(conn, pack, rev_spec)?;
    let (row, snap) = load_commit_row(conn, pack, &cid)?;
    let (protected_commit_ids, _) =
        collect_protected_commit_ids_with_conn(conn, retention, Some(pack))?;
    let refs_map = load_refs_by_commit(conn, pack)?;
    let commit = build_commit_summary(
        conn,
        data_dir,
        &row,
        &snap,
        &refs_map,
        &protected_commit_ids,
    );
    let missing_blobs = collect_missing_local_blobs(data_dir, &snap);
    let diff_vs_parent = if let Some(ref pid) = row.parent_id {
        load_commit_row(conn, pack, pid)
            .ok()
            .map(|(_, psnap)| compute_snapshot_diff(Some(pid), Some(&psnap), &cid, &snap))
    } else {
        Some(compute_snapshot_diff(None, None, &cid, &snap))
    };

    Ok(CommitDetailResponse {
        commit,
        snapshot: snap,
        missing_blobs,
        diff_vs_parent,
    })
}

pub fn collect_missing_local_blobs(data_dir: &Path, snap: &PackSnapshot) -> Vec<MissingBlobInfo> {
    let mut sha_paths: BTreeMap<String, (u64, BTreeSet<String>)> = BTreeMap::new();
    let mut check_file = |f: &DraftFile| {
        let is_local = f
            .url
            .as_deref()
            .map(|u| u.is_empty() || u.ends_with(&format!("/files/{}", f.sha256)))
            .unwrap_or(true);
        if is_local && !blob_exists_on_disk(data_dir, &f.sha256) {
            let entry = sha_paths
                .entry(f.sha256.clone())
                .or_insert_with(|| (f.size, BTreeSet::new()));
            entry.1.insert(f.path.clone());
        }
    };
    for f in &snap.draft.files {
        check_file(f);
    }
    for v in snap.draft.variants.values() {
        for ov in &v.overlays {
            check_file(ov);
        }
    }
    sha_paths
        .into_iter()
        .map(|(sha256, (size, paths))| MissingBlobInfo {
            sha256,
            size,
            paths: paths.into_iter().collect(),
        })
        .collect()
}

pub fn diff_commits(
    conn: &Connection,
    _data_dir: &Path,
    pack: &str,
    from_spec: &str,
    to_spec: &str,
) -> Result<PackDiff, String> {
    if !is_valid_pack_name(pack) {
        return Err(format!("invalid pack name '{pack}'"));
    }
    let from_id = resolve_ref(conn, pack, from_spec)?;
    let to_id = resolve_ref(conn, pack, to_spec)?;
    let (_, from_snap) = load_commit_row(conn, pack, &from_id)?;
    let (_, to_snap) = load_commit_row(conn, pack, &to_id)?;
    Ok(compute_snapshot_diff(
        Some(&from_id),
        Some(&from_snap),
        &to_id,
        &to_snap,
    ))
}

// =============================================================================
// Branch, Tag, Pin, Commit & Non-Destructive Restore Mutations
// =============================================================================

pub fn create_branch(
    conn: &Connection,
    data_dir: &Path,
    pack: &str,
    branch_name: &str,
    from_spec: Option<&str>,
    author: &str,
) -> Result<BranchInfo, String> {
    if !is_valid_pack_name(pack) {
        return Err(format!("invalid pack name '{pack}'"));
    }
    if !is_valid_ref_name(branch_name) {
        return Err(format!(
            "invalid branch name '{branch_name}' (use 1-64 ASCII letters, digits, '.', '_', '-', '/')"
        ));
    }
    let _ = ensure_live_packs_seeded_with_conn(conn, data_dir);

    if get_ref_commit(conn, pack, "branch", branch_name)?.is_some() {
        return Err(format!("branch '{branch_name}' already exists on pack '{pack}'"));
    }
    if get_ref_commit(conn, pack, "tag", branch_name)?.is_some() {
        return Err(format!(
            "a tag named '{branch_name}' already exists on pack '{pack}'; choose a distinct branch name"
        ));
    }
    let source = from_spec
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_BRANCH);
    let target_cid = resolve_ref(conn, pack, source)?;
    let (_, target_snap) = load_commit_row(conn, pack, &target_cid)?;
    if target_snap.unpublished {
        return Err(
            "cannot create a branch from an unpublish tombstone commit; choose an earlier commit instead"
                .into(),
        );
    }
    let now = Utc::now().timestamp();
    conn.execute(
        "INSERT INTO pack_refs (pack, ref_type, name, commit_id, updated_at, updated_by, published_variant)
         VALUES (?1, 'branch', ?2, ?3, ?4, ?5, NULL)",
        params![pack, branch_name, target_cid, now, author],
    )
    .map_err(|e| format!("create branch '{branch_name}': {e}"))?;

    let refs = list_pack_refs(conn, data_dir, pack)?;
    refs.branches
        .into_iter()
        .find(|b| b.name == branch_name)
        .ok_or_else(|| "branch created but not found".into())
}

pub fn delete_branch(conn: &Connection, pack: &str, branch_name: &str) -> Result<bool, String> {
    if !is_valid_pack_name(pack) {
        return Err(format!("invalid pack name '{pack}'"));
    }
    if branch_name == DEFAULT_BRANCH {
        return Err("cannot delete the protected 'main' branch".into());
    }
    let n = conn
        .execute(
            "DELETE FROM pack_refs WHERE pack = ?1 AND ref_type = 'branch' AND name = ?2",
            params![pack, branch_name],
        )
        .map_err(|e| format!("delete branch '{branch_name}': {e}"))?;
    Ok(n > 0)
}

pub fn create_tag(
    conn: &Connection,
    data_dir: &Path,
    pack: &str,
    tag_name: &str,
    target_spec: &str,
    author: &str,
) -> Result<TagInfo, String> {
    if !is_valid_pack_name(pack) {
        return Err(format!("invalid pack name '{pack}'"));
    }
    if !is_valid_ref_name(tag_name) {
        return Err(format!("invalid tag name '{tag_name}'"));
    }
    let _ = ensure_live_packs_seeded_with_conn(conn, data_dir);
    if get_ref_commit(conn, pack, "branch", tag_name)?.is_some() {
        return Err(format!(
            "a branch named '{tag_name}' already exists on pack '{pack}'; choose a distinct tag name"
        ));
    }
    let cid = resolve_ref(conn, pack, target_spec)?;
    let now = Utc::now().timestamp();
    conn.execute(
        "INSERT INTO pack_refs (pack, ref_type, name, commit_id, updated_at, updated_by, published_variant)
         VALUES (?1, 'tag', ?2, ?3, ?4, ?5, NULL)
         ON CONFLICT(pack, ref_type, name) DO UPDATE SET
           commit_id = excluded.commit_id,
           updated_at = excluded.updated_at,
           updated_by = excluded.updated_by",
        params![pack, tag_name, cid, now, author],
    )
    .map_err(|e| format!("create tag '{tag_name}': {e}"))?;

    let (row, _) = load_commit_row(conn, pack, &cid)?;
    Ok(TagInfo {
        name: tag_name.to_string(),
        short_id: cid[..10.min(cid.len())].to_string(),
        commit_id: cid,
        updated_at: now,
        updated_by: author.to_string(),
        message: row.message,
    })
}

pub fn delete_tag(conn: &Connection, pack: &str, tag_name: &str) -> Result<bool, String> {
    if !is_valid_pack_name(pack) {
        return Err(format!("invalid pack name '{pack}'"));
    }
    let n = conn
        .execute(
            "DELETE FROM pack_refs WHERE pack = ?1 AND ref_type = 'tag' AND name = ?2",
            params![pack, tag_name],
        )
        .map_err(|e| format!("delete tag '{tag_name}': {e}"))?;
    Ok(n > 0)
}

pub fn set_commit_pinned(
    conn: &Connection,
    data_dir: &Path,
    pack: &str,
    rev_spec: &str,
    pinned: bool,
) -> Result<CommitSummary, String> {
    if !is_valid_pack_name(pack) {
        return Err(format!("invalid pack name '{pack}'"));
    }
    let _ = ensure_live_packs_seeded_with_conn(conn, data_dir);
    let cid = resolve_ref(conn, pack, rev_spec)?;
    conn.execute(
        "UPDATE pack_commits SET pinned = ?1 WHERE pack = ?2 AND commit_id = ?3",
        params![if pinned { 1i64 } else { 0i64 }, pack, cid],
    )
    .map_err(|e| format!("update pin for {cid}: {e}"))?;

    let (row, snap) = load_commit_row(conn, pack, &cid)?;
    let (protected_commit_ids, _) =
        collect_protected_commit_ids_with_conn(conn, HistoryRetentionPolicy::from_env(), Some(pack))?;
    let refs_map = load_refs_by_commit(conn, pack)?;
    Ok(build_commit_summary(
        conn,
        data_dir,
        &row,
        &snap,
        &refs_map,
        &protected_commit_ids,
    ))
}

pub fn commit_draft_to_branch(
    conn: &Connection,
    data_dir: &Path,
    pack: &str,
    branch_name: &str,
    draft: &DraftPack,
    author: &str,
    message: &str,
    create_if_missing: bool,
    insecure_dev: bool,
) -> Result<CommitSummary, String> {
    if !is_valid_pack_name(pack) {
        return Err(format!("invalid pack name '{pack}'"));
    }
    if !is_valid_ref_name(branch_name) {
        return Err(format!("invalid branch name '{branch_name}'"));
    }
    if branch_name == DEFAULT_BRANCH {
        return Err(
            "cannot commit directly to 'main' (main tracks offline-signed live releases); commit to a branch and export/publish to main instead"
                .into(),
        );
    }
    if draft.name != pack {
        return Err(format!(
            "draft pack name '{}' does not match target pack '{pack}'",
            draft.name
        ));
    }
    validate_draft_basic(draft, insecure_dev)?;
    let msg = message.trim();
    if msg.is_empty() || msg.len() > MAX_COMMIT_MESSAGE_LEN {
        return Err(format!(
            "commit message must be 1..={MAX_COMMIT_MESSAGE_LEN} characters"
        ));
    }

    let _ = ensure_live_packs_seeded_with_conn(conn, data_dir);

    let snapshot = PackSnapshot {
        schema: 1,
        draft: draft.clone(),
        manifests: BTreeMap::new(),
        unpublished: false,
    };
    let missing = collect_missing_local_blobs(data_dir, &snapshot);
    if !missing.is_empty() {
        return Err(format!(
            "cannot commit: {} referenced local blob(s) are missing on server storage (first: {} -> {:?})",
            missing.len(),
            &missing[0].sha256[..12],
            missing[0].paths
        ));
    }

    let existing_branch_head = get_ref_commit(conn, pack, "branch", branch_name)?;
    if existing_branch_head.is_none()
        && create_if_missing
        && get_ref_commit(conn, pack, "tag", branch_name)?.is_some()
    {
        return Err(format!(
            "a tag named '{branch_name}' already exists on pack '{pack}'; choose a distinct branch name"
        ));
    }
    let parent_id = match existing_branch_head.clone() {
        Some(head) => Some(head),
        None if create_if_missing => get_ref_commit(conn, pack, "branch", DEFAULT_BRANCH)?,
        None => {
            return Err(format!(
                "branch '{branch_name}' does not exist on pack '{pack}'"
            ));
        }
    };

    let now = Utc::now().timestamp();
    let cid = insert_commit_and_update_ref(
        conn,
        &NewCommitParams {
            pack,
            parent_id: parent_id.as_deref(),
            second_parent_id: None,
            restored_from: None,
            kind: "snapshot",
            branch_hint: Some(branch_name),
            published_rev: None,
            author,
            signer_key_id: None,
            message: msg,
            created_at: now,
            pinned: false,
            snapshot: &snapshot,
        },
        Some(branch_name),
        None,
        Some(existing_branch_head.as_deref()),
    )?;

    let (row, snap) = load_commit_row(conn, pack, &cid)?;
    let (protected_commit_ids, _) =
        collect_protected_commit_ids_with_conn(conn, HistoryRetentionPolicy::from_env(), Some(pack))?;
    let refs_map = load_refs_by_commit(conn, pack)?;
    Ok(build_commit_summary(
        conn,
        data_dir,
        &row,
        &snap,
        &refs_map,
        &protected_commit_ids,
    ))
}

#[allow(clippy::too_many_arguments)]
pub fn restore_branch(
    conn: &Connection,
    data_dir: &Path,
    pack: &str,
    branch_name: &str,
    target_spec: &str,
    author: &str,
    message: Option<&str>,
    allow_partial: bool,
    insecure_dev: bool,
) -> Result<(CommitSummary, Vec<String>), String> {
    if !is_valid_pack_name(pack) {
        return Err(format!("invalid pack name '{pack}'"));
    }
    if branch_name == DEFAULT_BRANCH {
        return Err(
            "cannot restore 'main' server-side without offline signing; use export-restore to generate a signed release proposal"
                .into(),
        );
    }
    let _ = ensure_live_packs_seeded_with_conn(conn, data_dir);

    let current_head = get_ref_commit(conn, pack, "branch", branch_name)?
        .ok_or_else(|| format!("branch '{branch_name}' not found on pack '{pack}'"))?;
    let target_cid = resolve_ref(conn, pack, target_spec)?;
    let (_, mut target_snap) = load_commit_row(conn, pack, &target_cid)?;
    if target_snap.unpublished {
        return Err("cannot restore an unpublish tombstone commit onto a branch".into());
    }

    let missing = collect_missing_local_blobs(data_dir, &target_snap);
    let mut warnings = Vec::new();
    if !missing.is_empty() {
        if !allow_partial {
            return Err(format!(
                "commit {} is archived and missing {} pruned local blob(s); re-upload missing files or pass allow_partial to restore surviving files only",
                &target_cid[..10.min(target_cid.len())],
                missing.len()
            ));
        }
        let missing_shas: HashSet<String> = missing.iter().map(|m| m.sha256.clone()).collect();
        target_snap.draft.files.retain(|f| {
            let is_local = f
                .url
                .as_deref()
                .map(|u| u.is_empty() || u.ends_with(&format!("/files/{}", f.sha256)))
                .unwrap_or(true);
            !(is_local && missing_shas.contains(&f.sha256))
        });
        for v in target_snap.draft.variants.values_mut() {
            v.overlays.retain(|f| {
                let is_local = f
                    .url
                    .as_deref()
                    .map(|u| u.is_empty() || u.ends_with(&format!("/files/{}", f.sha256)))
                    .unwrap_or(true);
                !(is_local && missing_shas.contains(&f.sha256))
            });
        }
        for m in &missing {
            warnings.push(format!(
                "omitted pruned local blob {} ({})",
                &m.sha256[..12],
                m.paths.join(", ")
            ));
        }
    }
    // Branch snapshots are unpublished drafts; never retain stale live manifest payloads.
    target_snap.manifests.clear();
    validate_draft_basic(&target_snap.draft, insecure_dev)
        .map_err(|e| format!("restored branch snapshot is invalid: {e}"))?;
    let resolved_after = resolve_draft_effective_variants(&target_snap.draft)
        .map_err(|e| format!("restored branch snapshot variants are invalid: {e}"))?;
    for (vn, (files, clean)) in &resolved_after {
        if files.is_empty() && !clean.is_empty() {
            return Err(format!(
                "cannot restore: variant '{vn}' has 0 surviving files while \"clean\" is set ({clean:?}); load into Pack Builder instead"
            ));
        }
    }

    let default_msg = format!(
        "Restore {} on branch '{branch_name}'",
        &target_cid[..10.min(target_cid.len())]
    );
    let msg = message
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&default_msg);
    let now = Utc::now().timestamp();
    let new_cid = insert_commit_and_update_ref(
        conn,
        &NewCommitParams {
            pack,
            parent_id: Some(&current_head),
            second_parent_id: None,
            restored_from: Some(&target_cid),
            kind: "restore",
            branch_hint: Some(branch_name),
            published_rev: None,
            author,
            signer_key_id: None,
            message: msg,
            created_at: now,
            pinned: false,
            snapshot: &target_snap,
        },
        Some(branch_name),
        None,
        Some(Some(current_head.as_str())),
    )?;

    let (row, snap) = load_commit_row(conn, pack, &new_cid)?;
    let (protected_commit_ids, _) =
        collect_protected_commit_ids_with_conn(conn, HistoryRetentionPolicy::from_env(), Some(pack))?;
    let refs_map = load_refs_by_commit(conn, pack)?;
    Ok((
        build_commit_summary(
            conn,
            data_dir,
            &row,
            &snap,
            &refs_map,
            &protected_commit_ids,
        ),
        warnings,
    ))
}

// =============================================================================
// 3-Way Structured Merge Engine
// =============================================================================

fn draft_file_eq(a: &DraftFile, b: &DraftFile) -> bool {
    fn norm_url(u: &Option<String>) -> Option<&str> { u.as_deref().map(str::trim).filter(|s| !s.is_empty()) }
    a.path.eq_ignore_ascii_case(&b.path)
        && a.sha256 == b.sha256
        && a.size == b.size
        && norm_url(&a.url) == norm_url(&b.url)
}

fn draft_variant_eq(a: &DraftVariant, b: &DraftVariant) -> bool {
    if a.extends != b.extends || a.clean != b.clean || a.overlays.len() != b.overlays.len() {
        return false;
    }
    let mut ex_a = a.exclude.clone();
    let mut ex_b = b.exclude.clone();
    ex_a.sort();
    ex_b.sort();
    if ex_a != ex_b {
        return false;
    }
    let mut ov_a: Vec<&DraftFile> = a.overlays.iter().collect();
    let mut ov_b: Vec<&DraftFile> = b.overlays.iter().collect();
    ov_a.sort_by_key(|f| f.path.to_ascii_lowercase());
    ov_b.sort_by_key(|f| f.path.to_ascii_lowercase());
    ov_a.iter().zip(ov_b.iter()).all(|(x, y)| draft_file_eq(x, y))
}

fn merge_opt_field<T: Clone + PartialEq>(
    field: &str,
    base: &Option<T>,
    ours: &Option<T>,
    theirs: &Option<T>,
    fmt: impl Fn(&Option<T>) -> Option<String>,
    strategy: MergeStrategy,
    conflicts: &mut Vec<MergeConflict>,
) -> Option<T> {
    if ours == theirs {
        return ours.clone();
    }
    if ours == base {
        return theirs.clone();
    }
    if theirs == base {
        return ours.clone();
    }
    match strategy {
        MergeStrategy::Ours => ours.clone(),
        MergeStrategy::Theirs => theirs.clone(),
        MergeStrategy::Fail => {
            conflicts.push(MergeConflict {
                kind: "meta".into(),
                target: field.into(),
                base: fmt(base),
                ours: fmt(ours),
                theirs: fmt(theirs),
            });
            ours.clone()
        }
    }
}

pub fn three_way_merge_drafts(
    base: Option<&DraftPack>,
    ours: &DraftPack,
    theirs: &DraftPack,
    strategy: MergeStrategy,
) -> (DraftPack, Vec<MergeConflict>) {
    let mut conflicts = Vec::new();
    let empty = DraftPack {
        name: ours.name.clone(),
        minecraft: None,
        loader: None,
        description: None,
        clean: Vec::new(),
        expires_days: None,
        files: Vec::new(),
        variants: BTreeMap::new(),
    };
    let b = base.unwrap_or(&empty);

    let minecraft = merge_opt_field(
        "minecraft",
        &b.minecraft,
        &ours.minecraft,
        &theirs.minecraft,
        Clone::clone,
        strategy,
        &mut conflicts,
    );
    let loader = merge_opt_field(
        "loader",
        &b.loader,
        &ours.loader,
        &theirs.loader,
        Clone::clone,
        strategy,
        &mut conflicts,
    );
    let description = merge_opt_field(
        "description",
        &b.description,
        &ours.description,
        &theirs.description,
        Clone::clone,
        strategy,
        &mut conflicts,
    );
    let expires_days = merge_opt_field(
        "expires_days",
        &b.expires_days,
        &ours.expires_days,
        &theirs.expires_days,
        |v| v.map(|n| n.to_string()),
        strategy,
        &mut conflicts,
    );
    let clean = if ours.clean == theirs.clean {
        ours.clean.clone()
    } else if ours.clean == b.clean {
        theirs.clean.clone()
    } else if theirs.clean == b.clean {
        ours.clean.clone()
    } else {
        match strategy {
            MergeStrategy::Ours => ours.clean.clone(),
            MergeStrategy::Theirs => theirs.clean.clone(),
            MergeStrategy::Fail => {
                conflicts.push(MergeConflict {
                    kind: "meta".into(),
                    target: "clean".into(),
                    base: Some(b.clean.join(", ")),
                    ours: Some(ours.clean.join(", ")),
                    theirs: Some(theirs.clean.join(", ")),
                });
                ours.clean.clone()
            }
        }
    };

    let b_files: BTreeMap<String, &DraftFile> = b
        .files
        .iter()
        .map(|f| (f.path.to_ascii_lowercase(), f))
        .collect();
    let o_files: BTreeMap<String, &DraftFile> = ours
        .files
        .iter()
        .map(|f| (f.path.to_ascii_lowercase(), f))
        .collect();
    let t_files: BTreeMap<String, &DraftFile> = theirs
        .files
        .iter()
        .map(|f| (f.path.to_ascii_lowercase(), f))
        .collect();

    let all_keys: BTreeSet<String> = b_files
        .keys()
        .chain(o_files.keys())
        .chain(t_files.keys())
        .cloned()
        .collect();

    let mut merged_files = Vec::new();
    let opt_eq = |x: Option<&&DraftFile>, y: Option<&&DraftFile>| match (x, y) {
        (None, None) => true,
        (Some(a), Some(c)) => draft_file_eq(a, c),
        _ => false,
    };
    let fmt_f = |x: Option<&&DraftFile>| {
        x.map(|f| format!("{} ({})", f.path, &f.sha256[..12.min(f.sha256.len())]))
    };

    for k in all_keys {
        let bf = b_files.get(&k);
        let of = o_files.get(&k);
        let tf = t_files.get(&k);
        let chosen: Option<&DraftFile> = if opt_eq(of, tf) {
            of.copied()
        } else if opt_eq(of, bf) {
            tf.copied()
        } else if opt_eq(tf, bf) {
            of.copied()
        } else {
            match strategy {
                MergeStrategy::Ours => of.copied(),
                MergeStrategy::Theirs => tf.copied(),
                MergeStrategy::Fail => {
                    let path_display = of
                        .or(tf)
                        .or(bf)
                        .map(|f| f.path.clone())
                        .unwrap_or_else(|| k.clone());
                    conflicts.push(MergeConflict {
                        kind: "file".into(),
                        target: path_display,
                        base: fmt_f(bf),
                        ours: fmt_f(of),
                        theirs: fmt_f(tf),
                    });
                    of.copied()
                }
            }
        };
        if let Some(f) = chosen {
            merged_files.push(f.clone());
        }
    }
    merged_files.sort_by(|a, b| a.path.cmp(&b.path));

    let all_vars: BTreeSet<String> = b
        .variants
        .keys()
        .chain(ours.variants.keys())
        .chain(theirs.variants.keys())
        .cloned()
        .collect();
    let v_eq = |x: Option<&DraftVariant>, y: Option<&DraftVariant>| match (x, y) {
        (None, None) => true,
        (Some(a), Some(c)) => draft_variant_eq(a, c),
        _ => false,
    };
    let mut merged_vars = BTreeMap::new();
    for vn in all_vars {
        let bv = b.variants.get(&vn);
        let ov = ours.variants.get(&vn);
        let tv = theirs.variants.get(&vn);
        let chosen: Option<&DraftVariant> = if v_eq(ov, tv) {
            ov
        } else if v_eq(ov, bv) {
            tv
        } else if v_eq(tv, bv) {
            ov
        } else {
            match strategy {
                MergeStrategy::Ours => ov,
                MergeStrategy::Theirs => tv,
                MergeStrategy::Fail => {
                    conflicts.push(MergeConflict {
                        kind: "variant".into(),
                        target: vn.clone(),
                        base: bv.map(|v| format!("{} excl, {} overlays", v.exclude.len(), v.overlays.len())),
                        ours: ov.map(|v| format!("{} excl, {} overlays", v.exclude.len(), v.overlays.len())),
                        theirs: tv.map(|v| format!("{} excl, {} overlays", v.exclude.len(), v.overlays.len())),
                    });
                    ov
                }
            }
        };
        if let Some(v) = chosen {
            merged_vars.insert(vn, v.clone());
        }
    }

    (
        DraftPack {
            name: ours.name.clone(),
            minecraft,
            loader,
            description,
            clean,
            expires_days,
            files: merged_files,
            variants: merged_vars,
        },
        conflicts,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn merge_into_branch(
    conn: &Connection,
    data_dir: &Path,
    pack: &str,
    source_spec: &str,
    target_branch: &str,
    author: &str,
    message: Option<&str>,
    strategy: MergeStrategy,
    insecure_dev: bool,
) -> Result<MergeResult, String> {
    if !is_valid_pack_name(pack) {
        return Err(format!("invalid pack name '{pack}'"));
    }
    if target_branch == DEFAULT_BRANCH {
        return Err(
            "cannot merge directly into 'main' without offline signing; use export-merge to generate a signed release proposal"
                .into(),
        );
    }
    let _ = ensure_live_packs_seeded_with_conn(conn, data_dir);

    let target_cid = get_ref_commit(conn, pack, "branch", target_branch)?
        .ok_or_else(|| format!("target branch '{target_branch}' not found on pack '{pack}'"))?;
    let source_cid = resolve_ref(conn, pack, source_spec)?;

    if target_cid == source_cid {
        return Ok(MergeResult {
            merged: true,
            fast_forward: true,
            base_commit: Some(target_cid.clone()),
            source_commit: source_cid,
            target_commit: target_cid,
            new_commit: None,
            conflicts: Vec::new(),
        });
    }

    let lca = find_lca(conn, pack, &target_cid, &source_cid)?;

    if lca.as_deref() == Some(source_cid.as_str()) {
        return Ok(MergeResult {
            merged: true,
            fast_forward: true,
            base_commit: lca,
            source_commit: source_cid,
            target_commit: target_cid,
            new_commit: None,
            conflicts: Vec::new(),
        });
    }

    let (_, target_snap) = load_commit_row(conn, pack, &target_cid)?;
    let (_, source_snap) = load_commit_row(conn, pack, &source_cid)?;
    if source_snap.unpublished {
        return Err("cannot merge an unpublish tombstone commit".into());
    }
    if target_snap.unpublished {
        return Err(format!(
            "cannot merge into unpublish tombstone on branch '{target_branch}'; restore or commit a pack snapshot first"
        ));
    }

    let fast_forward = lca.as_deref() == Some(target_cid.as_str());
    let (mut merged_draft, conflicts) = if fast_forward {
        (source_snap.draft.clone(), Vec::new())
    } else {
        let base_snap = match lca.as_deref() {
            Some(bid) => Some(load_commit_row(conn, pack, bid)?.1),
            None => None,
        };
        let (mut merged, conflicts) = three_way_merge_drafts(
            base_snap.as_ref().map(|s| &s.draft),
            &target_snap.draft,
            &source_snap.draft,
            strategy,
        );
        if conflicts.is_empty() {
            let active_published_variants = load_active_published_variants(conn, pack);
            rebase_untouched_side_variants_after_merge(
                base_snap.as_ref(),
                &target_snap,
                &source_snap,
                &active_published_variants,
                &mut merged,
            );
        }
        (merged, conflicts)
    };

    if !conflicts.is_empty() {
        return Ok(MergeResult {
            merged: false,
            fast_forward: false,
            base_commit: lca,
            source_commit: source_cid,
            target_commit: target_cid,
            new_commit: None,
            conflicts,
        });
    }

    // Ensure target branch name consistency
    merged_draft.name = pack.to_string();
    validate_draft_basic(&merged_draft, insecure_dev)
        .map_err(|e| format!("merged snapshot is invalid: {e}"))?;
    let resolved_after = resolve_draft_effective_variants(&merged_draft)
        .map_err(|e| format!("merged snapshot variants are invalid: {e}"))?;
    for (vn, (files, clean)) in &resolved_after {
        if files.is_empty() && !clean.is_empty() {
            return Err(format!(
                "cannot merge: variant \'{vn}\' has 0 files while \"clean\" is set ({clean:?})"
            ));
        }
    }

    let snapshot = PackSnapshot {
        schema: 1,
        draft: merged_draft,
        manifests: BTreeMap::new(),
        unpublished: false,
    };
    let missing = collect_missing_local_blobs(data_dir, &snapshot);
    if !missing.is_empty() {
        return Err(format!(
            "cannot merge: {} referenced local blob(s) are missing on server storage",
            missing.len()
        ));
    }

    let default_msg = format!("Merge '{source_spec}' into '{target_branch}'");
    let msg = message
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&default_msg);
    let now = Utc::now().timestamp();

    let new_cid = insert_commit_and_update_ref(
        conn,
        &NewCommitParams {
            pack,
            parent_id: Some(&target_cid),
            second_parent_id: Some(&source_cid),
            restored_from: None,
            kind: "merge",
            branch_hint: Some(target_branch),
            published_rev: None,
            author,
            signer_key_id: None,
            message: msg,
            created_at: now,
            pinned: false,
            snapshot: &snapshot,
        },
        Some(target_branch),
        None,
        Some(Some(target_cid.as_str())),
    )?;

    let (row, snap) = load_commit_row(conn, pack, &new_cid)?;
    let (protected_commit_ids, _) =
        collect_protected_commit_ids_with_conn(conn, HistoryRetentionPolicy::from_env(), Some(pack))?;
    let refs_map = load_refs_by_commit(conn, pack)?;
    let summary = build_commit_summary(
        conn,
        data_dir,
        &row,
        &snap,
        &refs_map,
        &protected_commit_ids,
    );

    Ok(MergeResult {
        merged: true,
        fast_forward,
        base_commit: lca,
        source_commit: source_cid,
        target_commit: target_cid,
        new_commit: Some(summary),
        conflicts: Vec::new(),
    })
}

// =============================================================================
// Unsigned Release Proposal Generators (Zero Client Changes, Offline-Signed)
// =============================================================================

pub fn export_unsigned_restore(
    conn: &Connection,
    data_dir: &Path,
    pack: &str,
    target_spec: &str,
    public_base_url: &str,
    actor_user: &str,
    insecure_dev: bool,
    message: Option<&str>,
) -> Result<ExportUnsignedResponse, String> {
    if !is_valid_pack_name(pack) {
        return Err(format!("invalid pack name '{pack}'"));
    }
    let _ = ensure_live_packs_seeded_with_conn(conn, data_dir);
    let target_cid = resolve_ref(conn, pack, target_spec)?;
    let (target_row, target_snap) = load_commit_row(conn, pack, &target_cid)?;
    if target_snap.unpublished {
        return Err("cannot restore an unpublish tombstone commit (use unpublish instead)".into());
    }

    let missing = collect_missing_local_blobs(data_dir, &target_snap);
    if !missing.is_empty() {
        let preview_paths: Vec<String> = missing
            .iter()
            .take(5)
            .map(|m| format!("{} ({})", m.paths.join(", "), &m.sha256[..12]))
            .collect();
        return Err(format!(
            "cannot restore commit {} directly: {} local blob(s) were pruned by GC ({}). Load it into Pack Builder to re-upload or omit missing files.",
            &target_cid[..10.min(target_cid.len())],
            missing.len(),
            preview_paths.join("; ")
        ));
    }

    let hist_revs = max_historical_variant_revisions(conn, pack)?;
    let hist_pins = max_historical_freeze_pins(conn, pack)?;
    let mut resp = export_unsigned_from_draft_with_history(
        &target_snap.draft,
        data_dir,
        public_base_url,
        actor_user,
        insecure_dev,
        Some(&hist_revs),
        Some(hist_pins),
    )?;

    let short = &target_cid[..10.min(target_cid.len())];
    let default_msg = match target_row.published_rev {
        Some(r) => format!("Restore rev {r} ({short})"),
        None => format!("Restore commit {short}"),
    };
    resp.filename = format!("{pack}-restore-{short}.psunsigned");
    resp.proposal.version_meta = Some(VersionCommitMeta {
        message: Some(
            message
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&default_msg)
                .to_string(),
        ),
        restored_from: Some(target_cid),
        source_branch: None,
        source_commit: None,
        published_variant: None,
    });
    Ok(resp)
}

fn load_active_published_variants(conn: &Connection, pack: &str) -> HashSet<String> {
    conn.prepare(
        "SELECT published_variant FROM pack_refs
         WHERE pack = ?1 AND ref_type = 'branch' AND published_variant IS NOT NULL",
    )
    .ok()
    .and_then(|mut st| {
        st.query_map(params![pack], |r| r.get::<_, String>(0))
            .ok()
            .map(|rows| rows.flatten().collect())
    })
    .unwrap_or_default()
}

fn rebase_variant_from_effective(
    base_files: &[DraftFile],
    base_clean: &[String],
    eff_files: &[DraftFile],
    eff_clean: &[String],
) -> DraftVariant {
    let base_map: BTreeMap<String, &DraftFile> = base_files
        .iter()
        .map(|f| (f.path.to_ascii_lowercase(), f))
        .collect();
    let eff_map: BTreeMap<String, &DraftFile> = eff_files
        .iter()
        .map(|f| (f.path.to_ascii_lowercase(), f))
        .collect();
    let mut exclude = Vec::new();
    let mut overlays = Vec::new();
    for (k, bf) in &base_map {
        match eff_map.get(k) {
            None => exclude.push(bf.path.clone()),
            Some(entry) if !draft_file_eq(entry, bf) => {
                overlays.push((*entry).clone());
            }
            _ => {}
        }
    }
    for (k, entry) in &eff_map {
        if !base_map.contains_key(k) {
            overlays.push((*entry).clone());
        }
    }
    exclude.sort();
    overlays.sort_by(|a, b| a.path.cmp(&b.path));
    DraftVariant {
        extends: None,
        exclude,
        overlays,
        clean: if eff_clean == base_clean {
            None
        } else {
            Some(eff_clean.to_vec())
        },
    }
}

fn rebase_variant_from_manifest(
    base_files: &[DraftFile],
    base_clean: &[String],
    mf: &ManifestPayload,
) -> DraftVariant {
    let eff_files: Vec<DraftFile> = mf.files.iter().map(to_draft_file_from_manifest).collect();
    rebase_variant_from_effective(base_files, base_clean, &eff_files, &mf.clean)
}

/// Rebases live-recorded / branch-published side variants against `merged.files` & `merged.clean`
/// whenever the opposing branch did not explicitly modify that variant relative to `base_snap`.
/// Prevents side variants from silently gaining or losing base mods during 3-way merges in either
/// direction (`main -> branch` or `branch -> main`).
fn rebase_untouched_side_variants_after_merge(
    base_snap: Option<&PackSnapshot>,
    ours_snap: &PackSnapshot,
    theirs_snap: &PackSnapshot,
    active_published_variants: &HashSet<String>,
    merged: &mut DraftPack,
) {
    let base_vars = base_snap.map(|s| &s.draft.variants);
    let opt_var_eq = |a: Option<&DraftVariant>, b: Option<&DraftVariant>| match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => draft_variant_eq(x, y),
        _ => false,
    };

    let mut rebase_from_side = |side_snap: &PackSnapshot, other_snap: &PackSnapshot| {
        for (vn, live_mf) in &side_snap.manifests {
            if !merged.variants.contains_key(vn) {
                continue;
            }
            let base_v = base_vars.and_then(|m| m.get(vn));
            let other_v = other_snap.draft.variants.get(vn);
            let added_only_on_side = base_v.is_none() && other_v.is_none();
            let active_and_untouched_by_other =
                active_published_variants.contains(vn) && opt_var_eq(base_v, other_v);
            if added_only_on_side || active_and_untouched_by_other {
                merged.variants.insert(
                    vn.clone(),
                    rebase_variant_from_manifest(&merged.files, &merged.clean, live_mf),
                );
            }
        }
    };

    rebase_from_side(ours_snap, theirs_snap);
    rebase_from_side(theirs_snap, ours_snap);
}

pub fn export_unsigned_publish_branch_to_main(
    conn: &Connection,
    data_dir: &Path,
    pack: &str,
    source_spec: &str,
    public_base_url: &str,
    actor_user: &str,
    insecure_dev: bool,
    message: Option<&str>,
    three_way: bool,
    strategy: MergeStrategy,
) -> Result<(Option<ExportUnsignedResponse>, Vec<MergeConflict>), String> {
    if !is_valid_pack_name(pack) {
        return Err(format!("invalid pack name '{pack}'"));
    }
    let source_spec = source_spec.trim();
    let _ = ensure_live_packs_seeded_with_conn(conn, data_dir);
    let source_cid = resolve_ref(conn, pack, source_spec)?;
    let (_, source_snap) = load_commit_row(conn, pack, &source_cid)?;
    if source_snap.unpublished {
        return Err("cannot publish an unpublish tombstone commit".into());
    }

    let source_branch = if get_ref_commit(conn, pack, "branch", source_spec)?.is_some() {
        Some(source_spec.to_string())
    } else {
        None
    };

    let draft_to_export = if three_way {
        if let Some(main_cid) = get_ref_commit(conn, pack, "branch", DEFAULT_BRANCH)? {
            let (_, main_snap) = load_commit_row(conn, pack, &main_cid)?;
            if main_snap.unpublished {
                source_snap.draft.clone()
            } else if main_cid == source_cid {
                return Err(format!(
                    "main is already at '{source_spec}' (nothing to merge)"
                ));
            } else {
                let lca = find_lca(conn, pack, &main_cid, &source_cid)?;
                if lca.as_deref() == Some(source_cid.as_str()) {
                    return Err(format!(
                        "main already includes '{source_spec}' (nothing to merge)"
                    ));
                } else if lca.as_deref() == Some(main_cid.as_str()) {
                    // Fast-forward: if `source` branched after an active side variant was published
                    // on `main` and left that variant's definition untouched while editing base files,
                    // rebase the side variant against `source`'s base files so it keeps its live files.
                    let mut ff = source_snap.draft.clone();
                    let active_published_variants = load_active_published_variants(conn, pack);
                    for (vn, live_mf) in &main_snap.manifests {
                        if !active_published_variants.contains(vn) {
                            continue;
                        }
                        if let (Some(mv), Some(sv)) =
                            (main_snap.draft.variants.get(vn), ff.variants.get(vn))
                            && draft_variant_eq(mv, sv)
                        {
                            ff.variants.insert(
                                vn.clone(),
                                rebase_variant_from_manifest(&ff.files, &ff.clean, live_mf),
                            );
                        }
                    }
                    ff
                } else {
                    let base_snap = match lca.as_deref() {
                        Some(bid) => Some(load_commit_row(conn, pack, bid)?.1),
                        None => None,
                    };
                    let (mut merged, conflicts) = three_way_merge_drafts(
                        base_snap.as_ref().map(|s| &s.draft),
                        &main_snap.draft,
                        &source_snap.draft,
                        strategy,
                    );
                    if !conflicts.is_empty() {
                        return Ok((None, conflicts));
                    }
                    let active_published_variants = load_active_published_variants(conn, pack);
                    rebase_untouched_side_variants_after_merge(
                        base_snap.as_ref(),
                        &main_snap,
                        &source_snap,
                        &active_published_variants,
                        &mut merged,
                    );
                    merged
                }
            }
        } else {
            source_snap.draft.clone()
        }
    } else {
        source_snap.draft.clone()
    };

    let hist_revs = max_historical_variant_revisions(conn, pack)?;
    let hist_pins = max_historical_freeze_pins(conn, pack)?;
    let mut resp = export_unsigned_from_draft_with_history(
        &draft_to_export,
        data_dir,
        public_base_url,
        actor_user,
        insecure_dev,
        Some(&hist_revs),
        Some(hist_pins),
    )?;

    let short = &source_cid[..10.min(source_cid.len())];
    let default_msg = match source_branch.as_deref() {
        Some(b) => format!("Publish branch '{b}' ({short}) to main"),
        None => format!("Publish commit {short} to main"),
    };
    resp.filename = format!(
        "{pack}-{}.psunsigned",
        suggest_variant_name_for_branch(source_branch.as_deref().unwrap_or(short))
    );
    resp.proposal.version_meta = Some(VersionCommitMeta {
        message: Some(
            message
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&default_msg)
                .to_string(),
        ),
        restored_from: None,
        source_branch,
        source_commit: Some(source_cid),
        published_variant: None,
    });
    Ok((Some(resp), Vec::new()))
}

pub fn export_unsigned_branch_as_variant(
    conn: &Connection,
    data_dir: &Path,
    pack: &str,
    source_spec: &str,
    source_variant: Option<&str>,
    target_variant: &str,
    public_base_url: &str,
    actor_user: &str,
    insecure_dev: bool,
    message: Option<&str>,
) -> Result<ExportUnsignedResponse, String> {
    if !is_valid_pack_name(pack) {
        return Err(format!("invalid pack name '{pack}'"));
    }
    if !is_valid_variant_name(target_variant) {
        return Err(format!(
            "invalid target variant name '{target_variant}' (use lowercase alphanumeric, '_', '-')"
        ));
    }
    let base_url = validate_public_base_url(public_base_url, insecure_dev)?;
    let source_spec = source_spec.trim();
    let _ = ensure_live_packs_seeded_with_conn(conn, data_dir);

    let source_cid = resolve_ref(conn, pack, source_spec)?;
    let (_, source_snap) = load_commit_row(conn, pack, &source_cid)?;
    if source_snap.unpublished {
        return Err("cannot publish an unpublish tombstone commit as a variant".into());
    }
    validate_draft_basic(&source_snap.draft, insecure_dev)?;

    let source_branch = if get_ref_commit(conn, pack, "branch", source_spec)?.is_some() {
        Some(source_spec.to_string())
    } else {
        None
    };

    let resolved = resolve_draft_effective_variants(&source_snap.draft)?;
    let src_vn = match source_variant.map(str::trim).filter(|s| !s.is_empty()) {
        Some(v) => {
            if !resolved.contains_key(v) {
                return Err(format!(
                    "source variant '{v}' not found in '{source_spec}' (available: {})",
                    resolved.keys().cloned().collect::<Vec<_>>().join(", ")
                ));
            }
            v.to_string()
        }
        None => {
            if resolved.contains_key("full") {
                "full".to_string()
            } else {
                resolved
                    .iter()
                    .max_by_key(|(_, (files, _))| files.len())
                    .map(|(k, _)| k.clone())
                    .ok_or_else(|| "branch snapshot has no variants".to_string())?
            }
        }
    };

    let (eff_files, eff_clean) = &resolved[&src_vn];
    if eff_files.is_empty() && !eff_clean.is_empty() {
        return Err(format!(
            "[{src_vn}] variant has 0 files while \"clean\" is set ({eff_clean:?})"
        ));
    }

    let blobs_dir = data_dir.join("blobs");
    let draft_blobs_dir = data_dir.join(DRAFT_BLOBS_DIR);
    let packs_dir = data_dir.join("packs");

    let mut entries = Vec::with_capacity(eff_files.len());
    for f in eff_files {
        let is_local_url = f
            .url
            .as_deref()
            .map(|u| u.is_empty() || u.ends_with(&format!("/files/{}", f.sha256)))
            .unwrap_or(true);
        let url = if is_local_url {
            let bpath = blobs_dir.join(&f.sha256);
            let dpath = draft_blobs_dir.join(&f.sha256);
            let meta = fs::metadata(&bpath)
                .ok()
                .filter(|m| m.is_file())
                .or_else(|| fs::metadata(&dpath).ok().filter(|m| m.is_file()))
                .ok_or_else(|| {
                    format!(
                        "local blob {} for '{}' is missing from server storage; re-upload it",
                        f.sha256, f.path
                    )
                })?;
            if meta.len() != f.size {
                return Err(format!(
                    "local blob {} for '{}' size mismatch on disk ({} != {})",
                    f.sha256,
                    f.path,
                    meta.len(),
                    f.size
                ));
            }
            match f.url.as_deref().filter(|u| !u.is_empty()) {
                Some(u) => u.to_string(),
                None => format!("{base_url}/files/{}", f.sha256),
            }
        } else {
            f.url.clone().unwrap()
        };
        entries.push(ManifestFileEntry {
            path: f.path.clone(),
            sha256: f.sha256.clone(),
            size: f.size,
            url,
        });
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));

    let (generated, expires) = iso_now_plus_days(source_snap.draft.expires_days)?;
    let old_index = read_existing_index(&packs_dir.join("index.json"));
    let old_mf = read_existing_manifest(
        &packs_dir
            .join(pack)
            .join(target_variant)
            .join("manifest.json"),
    );
    let hist_revs = max_historical_variant_revisions(conn, pack)?;
    let hist_rev = hist_revs.get(target_variant).copied().unwrap_or(0);
    let next_rev = old_mf
        .as_ref()
        .map(|m| m.revision)
        .unwrap_or(0)
        .max(hist_rev)
        + 1;
    let total_bytes: u64 = entries.iter().map(|e| e.size).sum();

    // Inherit freeze-defense pins from target_variant's existing manifest, or if creating/restoring
    // a side variant, from the highest pin across sibling live manifests and historical commits.
    let (fallback_min_keys, fallback_min_client) = if old_mf.is_some() {
        (None, None)
    } else {
        let (mut mk, mut mc) = max_historical_freeze_pins(conn, pack)?;
        if let Some(op) = old_index
            .as_ref()
            .and_then(|oi| oi.packs.iter().find(|p| p.name == pack))
        {
            for vn in op.variants.keys() {
                if let Some(m) = read_existing_manifest(&packs_dir.join(pack).join(vn).join("manifest.json")) {
                    if let Some(v) = m.min_keys_revision.filter(|&v| v >= 1) {
                        mk = Some(mk.map_or(v, |cur| cur.max(v)));
                    }
                    if let Some(v) = m.min_client_revision.filter(|&v| v >= 1) {
                        mc = Some(mc.map_or(v, |cur| cur.max(v)));
                    }
                }
            }
        }
        (mk, mc)
    };

    let payload = ManifestPayload {
        schema: 2,
        pack: pack.to_string(),
        variant: target_variant.to_string(),
        revision: next_rev,
        generated: generated.clone(),
        expires,
        files: entries,
        clean: eff_clean.clone(),
        min_keys_revision: old_mf
            .as_ref()
            .and_then(|m| m.min_keys_revision)
            .filter(|&v| v >= 1)
            .or(fallback_min_keys),
        min_client_revision: old_mf
            .as_ref()
            .and_then(|m| m.min_client_revision)
            .filter(|&v| v >= 1)
            .or(fallback_min_client),
    };
    let payload_bytes = serde_json::to_vec_pretty(&payload)
        .map_err(|e| format!("serialize manifest {pack}/{target_variant}: {e}"))?;
    let manifest_sha256 = hex::encode(Sha256::digest(&payload_bytes));
    let prev_vi = old_index
        .as_ref()
        .and_then(|oi| oi.packs.iter().find(|p| p.name == pack))
        .filter(|op| {
            op.minecraft == source_snap.draft.minecraft && op.loader == source_snap.draft.loader
        })
        .and_then(|op| op.variants.get(target_variant));
    let (mrpack, mrpack_sha256) = match prev_vi {
        Some(pv)
            if pv.mrpack.is_some()
                && pv.mrpack_sha256.is_some()
                && packs_dir
                    .join(pack)
                    .join(target_variant)
                    .join("pack.mrpack")
                    .is_file() =>
        {
            (pv.mrpack.clone(), pv.mrpack_sha256.clone())
        }
        _ => (None, None),
    };
    let (prism, prism_sha256) = match prev_vi {
        Some(pv)
            if pv.prism.is_some()
                && pv.prism_sha256.is_some()
                && packs_dir
                    .join(pack)
                    .join(target_variant)
                    .join("prism.zip")
                    .is_file() =>
        {
            (pv.prism.clone(), pv.prism_sha256.clone())
        }
        _ => (None, None),
    };

    let new_var_info = IndexVariantInfo {
        url: format!("{base_url}/packs/{pack}/{target_variant}/manifest.json"),
        files: payload.files.len(),
        bytes: total_bytes,
        revision: Some(next_rev),
        manifest_sha256: Some(manifest_sha256),
        mrpack,
        mrpack_sha256,
        prism,
        prism_sha256,
    };
    let mut merged_packs: BTreeMap<String, IndexPackInfo> = old_index
        .as_ref()
        .map(|oi| {
            oi.packs
                .iter()
                .map(|p| (p.name.clone(), p.clone()))
                .collect()
        })
        .unwrap_or_default();

    let pack_entry = merged_packs
        .entry(pack.to_string())
        .or_insert_with(|| IndexPackInfo {
            name: pack.to_string(),
            minecraft: source_snap.draft.minecraft.clone(),
            loader: source_snap.draft.loader.clone(),
            description: source_snap.draft.description.clone(),
            variants: BTreeMap::new(),
        });
    pack_entry
        .variants
        .insert(target_variant.to_string(), new_var_info);

    let next_idx_rev = old_index.as_ref().map(|oi| oi.revision + 1).unwrap_or(1);
    let index_payload = IndexPayload {
        schema: 2,
        revision: next_idx_rev,
        generated: generated.clone(),
        expires: old_index.as_ref().and_then(|oi| oi.expires.clone()),
        installer: old_index.as_ref().and_then(|oi| oi.installer.clone()),
        installer_sha256: old_index
            .as_ref()
            .and_then(|oi| oi.installer_sha256.clone()),
        packs: merged_packs.into_values().collect(),
    };

    let short = &source_cid[..10.min(source_cid.len())];
    let default_msg = match source_branch.as_deref() {
        Some(b) => format!("Publish branch '{b}' ({short}) as variant '{target_variant}'"),
        None => format!("Publish commit {short} as variant '{target_variant}'"),
    };

    let filename = format!("{pack}-variant-{target_variant}-rev{next_rev}.psunsigned");
    let proposal = UnsignedReleaseProposal {
        format: UNSIGNED_FORMAT.to_string(),
        action: "publish".to_string(),
        base_url,
        created_by: actor_user.to_string(),
        created_at: generated,
        index_payload,
        manifests: vec![UnsignedManifestProposal {
            pack: pack.to_string(),
            variant: target_variant.to_string(),
            payload,
        }],
        removed_variants: Vec::new(),
        removed_packs: Vec::new(),
        version_meta: Some(VersionCommitMeta {
            message: Some(
                message
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&default_msg)
                    .to_string(),
            ),
            restored_from: None,
            source_branch,
            source_commit: Some(source_cid),
            published_variant: Some(target_variant.to_string()),
        }),
    };

    Ok(ExportUnsignedResponse {
        filename,
        warnings: Vec::new(),
        proposal,
    })
}

pub fn export_unsigned_remove_variant(
    data_dir: &Path,
    pack: &str,
    variant: &str,
    public_base_url: &str,
    actor_user: &str,
    insecure_dev: bool,
) -> Result<ExportUnsignedResponse, String> {
    if !is_valid_pack_name(pack) {
        return Err(format!("invalid pack name '{pack}'"));
    }
    if !is_valid_variant_name(variant) {
        return Err(format!("invalid variant name '{variant}'"));
    }
    let base_url = validate_public_base_url(public_base_url, insecure_dev)?;
    let mut idx = read_existing_index(&data_dir.join("packs/index.json"))
        .ok_or_else(|| "No published packs/index.json found".to_string())?;
    let pinfo = idx
        .packs
        .iter_mut()
        .find(|p| p.name == pack)
        .ok_or_else(|| format!("Pack '{pack}' is not published"))?;
    if !pinfo.variants.contains_key(variant) {
        return Err(format!("Variant '{pack}/{variant}' is not published"));
    }
    if pinfo.variants.len() <= 1 {
        return Err(format!(
            "Cannot remove the last remaining variant '{variant}' of '{pack}' (use Unpublish Pack instead)"
        ));
    }
    pinfo.variants.remove(variant);
    idx.revision += 1;
    let now = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    idx.generated = now.clone();

    let proposal = UnsignedReleaseProposal {
        format: UNSIGNED_FORMAT.to_string(),
        action: "publish".to_string(),
        base_url,
        created_by: actor_user.to_string(),
        created_at: now,
        index_payload: idx,
        manifests: Vec::new(),
        removed_variants: vec![(pack.to_string(), variant.to_string())],
        removed_packs: Vec::new(),
        version_meta: Some(VersionCommitMeta {
            message: Some(format!("Remove live variant '{variant}'")),
            restored_from: None,
            source_branch: None,
            source_commit: None,
            published_variant: None,
        }),
    };

    Ok(ExportUnsignedResponse {
        filename: format!("{pack}-remove-variant-{variant}.psunsigned"),
        warnings: Vec::new(),
        proposal,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::atomic_write_bytes;

    fn mk_file(path: &str, sha: &str, size: u64, url: Option<&str>) -> DraftFile {
        DraftFile {
            path: path.to_string(),
            sha256: sha.to_string(),
            size,
            url: url.map(ToString::to_string),
            source: if url.is_some() {
                "modrinth".into()
            } else {
                "blob".into()
            },
            title: None,
            modrinth_project_id: None,
            modrinth_version_id: None,
            environment: None,
        }
    }

    fn write_blob(dir: &Path, content: &[u8]) -> (String, u64) {
        let sha = hex::encode(Sha256::digest(content));
        atomic_write_bytes(&dir.join("blobs").join(&sha), content).unwrap();
        (sha, content.len() as u64)
    }

    fn mk_draft(name: &str, files: Vec<DraftFile>) -> DraftPack {
        let mut variants = BTreeMap::new();
        variants.insert("full".to_string(), DraftVariant::default());
        DraftPack {
            name: name.to_string(),
            minecraft: Some("1.20.1".into()),
            loader: Some("forge 47.4.0".into()),
            description: Some("test pack".into()),
            clean: vec!["mods".into()],
            expires_days: None,
            files,
            variants,
        }
    }

    #[test]
    fn ref_name_validation_rules() {
        assert!(is_valid_ref_name("main"));
        assert!(is_valid_ref_name("feature/create-6.0"));
        assert!(is_valid_ref_name("v1.0_rc-1"));
        assert!(!is_valid_ref_name(""));
        assert!(!is_valid_ref_name("HEAD"));
        assert!(!is_valid_ref_name("../evil"));
        assert!(!is_valid_ref_name("/leading"));
        assert!(!is_valid_ref_name("trailing/"));
        assert!(!is_valid_ref_name("a//b"));
        assert!(!is_valid_ref_name("has space"));
        assert!(!is_valid_ref_name("--all"));
        assert!(!is_valid_ref_name("ALL"));
        assert!(!is_valid_ref_name("-leading-dash"));
        let suggested = suggest_variant_name_for_branch("feature/create-6.0");
        assert_eq!(suggested, "feature-create-6-0");
        assert!(is_valid_variant_name(&suggested));
        assert!(is_valid_variant_name(&suggest_variant_name_for_branch("v1.2.3")));
    }

    #[test]
    fn branch_commit_restore_undo_and_3way_merge() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path();
        let conn = open_versioning_db(data).unwrap();

        let (sha_a, sz_a) = write_blob(data, b"mod-a-v1");
        let (sha_b, sz_b) = write_blob(data, b"mod-b-v1");
        let (sha_c, sz_c) = write_blob(data, b"mod-c-v1");
        let (sha_a2, sz_a2) = write_blob(data, b"mod-a-v2");

        let d1 = mk_draft("foggia", vec![mk_file("mods/a-1.0.jar", &sha_a, sz_a, None)]);
        let c1 = commit_draft_to_branch(&conn, data, "foggia", "dev", &d1, "alice", "initial dev", true, true).unwrap();
        assert_eq!(c1.file_count, 1);

        let d2 = mk_draft(
            "foggia",
            vec![
                mk_file("mods/a-1.0.jar", &sha_a, sz_a, None),
                mk_file("mods/b-1.0.jar", &sha_b, sz_b, None),
            ],
        );
        let c2 = commit_draft_to_branch(&conn, data, "foggia", "dev", &d2, "alice", "add b", false, true).unwrap();
        assert_eq!(c2.parent_id.as_deref(), Some(c1.commit_id.as_str()));

        let (c3, warns) = restore_branch(&conn, data, "foggia", "dev", &c1.commit_id, "bob", None, false, true).unwrap();
        assert!(warns.is_empty());
        assert_eq!(c3.kind, "restore");
        assert_eq!(c3.restored_from.as_deref(), Some(c1.commit_id.as_str()));
        assert_eq!(c3.parent_id.as_deref(), Some(c2.commit_id.as_str()));
        assert_eq!(c3.file_count, 1);

        let (c4, _) = restore_branch(&conn, data, "foggia", "dev", &c2.commit_id, "bob", Some("undo restore"), false, true).unwrap();
        assert_eq!(c4.restored_from.as_deref(), Some(c2.commit_id.as_str()));
        assert_eq!(c4.file_count, 2);

        create_branch(&conn, data, "foggia", "exp", Some(&c1.commit_id), "alice").unwrap();
        let d_exp = mk_draft(
            "foggia",
            vec![
                mk_file("mods/a-1.0.jar", &sha_a, sz_a, None),
                mk_file("mods/c-1.0.jar", &sha_c, sz_c, None),
            ],
        );
        let c_exp = commit_draft_to_branch(&conn, data, "foggia", "exp", &d_exp, "alice", "add c", false, true).unwrap();
        assert_eq!(c_exp.parent_id.as_deref(), Some(c1.commit_id.as_str()));

        let mres = merge_into_branch(&conn, data, "foggia", "exp", "dev", "alice", None, MergeStrategy::Fail, true).unwrap();
        assert!(mres.merged);
        assert!(mres.conflicts.is_empty());
        let merged_cid = mres.new_commit.as_ref().unwrap().commit_id.clone();
        let detail = get_commit_detail(&conn, data, "foggia", &merged_cid, HistoryRetentionPolicy::default()).unwrap();
        let paths: Vec<&str> = detail.snapshot.draft.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(paths, vec!["mods/a-1.0.jar", "mods/b-1.0.jar", "mods/c-1.0.jar"]);

        let d_dev_conf = mk_draft(
            "foggia",
            vec![
                mk_file("mods/a-1.0.jar", &sha_a2, sz_a2, None),
                mk_file("mods/b-1.0.jar", &sha_b, sz_b, None),
                mk_file("mods/c-1.0.jar", &sha_c, sz_c, None),
            ],
        );
        commit_draft_to_branch(&conn, data, "foggia", "dev", &d_dev_conf, "alice", "dev edits a", false, true).unwrap();

        let (sha_a3, sz_a3) = write_blob(data, b"mod-a-v3");
        let d_exp_conf = mk_draft(
            "foggia",
            vec![
                mk_file("mods/a-1.0.jar", &sha_a3, sz_a3, None),
                mk_file("mods/c-1.0.jar", &sha_c, sz_c, None),
            ],
        );
        commit_draft_to_branch(&conn, data, "foggia", "exp", &d_exp_conf, "bob", "exp edits a", false, true).unwrap();

        let conf_res = merge_into_branch(&conn, data, "foggia", "exp", "dev", "alice", None, MergeStrategy::Fail, true).unwrap();
        assert!(!conf_res.merged);
        assert_eq!(conf_res.conflicts.len(), 1);
        assert_eq!(conf_res.conflicts[0].target, "mods/a-1.0.jar");

        let res_theirs = merge_into_branch(&conn, data, "foggia", "exp", "dev", "alice", None, MergeStrategy::Theirs, true).unwrap();
        assert!(res_theirs.merged);
        let det2 = get_commit_detail(&conn, data, "foggia", "dev", HistoryRetentionPolicy::default()).unwrap();
        let a_entry = det2.snapshot.draft.files.iter().find(|f| f.path == "mods/a-1.0.jar").unwrap();
        assert_eq!(a_entry.sha256, sha_a3);
    }

    #[test]
    fn gc_retention_protects_branch_heads_tags_pins_and_keep_last() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path();
        let conn = open_versioning_db(data).unwrap();

        let mut cids = Vec::new();
        let mut shas = Vec::new();
        for i in 0..5 {
            let (sha, sz) = write_blob(data, format!("blob-{i}").as_bytes());
            let d = mk_draft("pack1", vec![mk_file(&format!("mods/m{i}.jar"), &sha, sz, None)]);
            let c = commit_draft_to_branch(&conn, data, "pack1", "dev", &d, "u", &format!("c{i}"), i == 0, true).unwrap();
            cids.push(c.commit_id);
            shas.push(sha);
        }

        set_commit_pinned(&conn, data, "pack1", &cids[0], true).unwrap();
        create_tag(&conn, data, "pack1", "v1", &cids[1], "u").unwrap();

        let info = collect_protected_history_blobs_with_conn(
            &conn,
            HistoryRetentionPolicy { keep_last: 1, keep_days: 0 },
        ).unwrap();
        assert!(info.protected_commit_ids.contains(&cids[0]));
        assert!(info.protected_commit_ids.contains(&cids[1]));
        assert!(!info.protected_commit_ids.contains(&cids[2]));
        assert!(!info.protected_commit_ids.contains(&cids[3]));
        assert!(info.protected_commit_ids.contains(&cids[4]));

        assert!(info.protected_local_blobs.contains(&shas[0]));
        assert!(info.protected_local_blobs.contains(&shas[1]));
        assert!(!info.protected_local_blobs.contains(&shas[2]));
        assert!(!info.protected_local_blobs.contains(&shas[3]));
        assert!(info.protected_local_blobs.contains(&shas[4]));
    }

    #[test]
    fn e2e_signed_live_restore_undo_branch_as_variant_and_gc_archiving() {
        use crate::crypto::{CTX_INDEX, CTX_MANIFEST, HybridKeyPair, sign_envelope};
        use crate::remote::{PublishCommitRequest, SignedManifestCommit, apply_commit_request};
        use crate::storage::{
            atomic_write_json_private, gc_data_report_with_retention, verify_data_report_with_root,
        };

        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path();
        let kp = HybridKeyPair::generate(Some("tester".into())).unwrap();
        let pk = kp.to_public().unwrap();
        let base_url = "https://packs.example.com";

        let sign_and_apply = |prop: UnsignedReleaseProposal| {
            let idx_bytes = serde_json::to_vec_pretty(&prop.index_payload).unwrap();
            let idx_env = sign_envelope(&idx_bytes, CTX_INDEX, &[&kp]).unwrap();
            let vm_env = prop.version_meta.as_ref().map(|vm| {
                sign_version_meta_envelope(&idx_bytes, prop.index_payload.revision, vm, &[&kp]).unwrap()
            });
            let mut manifests = Vec::new();
            for m in prop.manifests {
                let mb = serde_json::to_vec_pretty(&m.payload).unwrap();
                let env = sign_envelope(&mb, CTX_MANIFEST, &[&kp]).unwrap();
                manifests.push(SignedManifestCommit {
                    pack: m.pack,
                    variant: m.variant,
                    envelope: env,
                });
            }
            let req = PublishCommitRequest {
                action: prop.action,
                index_envelope: idx_env,
                manifests,
                removed_variants: prop.removed_variants,
                removed_packs: prop.removed_packs,
                version_meta_envelope: vm_env,
            };
            apply_commit_request(req, data, &[pk.clone()], None, "alice", "test", false).unwrap()
        };

        let (sha1, sz1) = write_blob(data, b"mod-v1-bytes");
        let (sha2, sz2) = write_blob(data, b"mod-v2-bytes");
        let (sha3, sz3) = write_blob(data, b"mod-beta-only-bytes");

        // Publish rev 1 (mod-v1)
        let d1 = mk_draft("foggia", vec![mk_file("mods/cool-1.0.jar", &sha1, sz1, None)]);
        let exp1 = export_unsigned_from_draft_with_history(&d1, data, base_url, "alice", false, None, None).unwrap();
        sign_and_apply(exp1.proposal);

        // Publish rev 2 (mod-v2 replaces mod-v1)
        let d2 = mk_draft("foggia", vec![mk_file("mods/cool-2.0.jar", &sha2, sz2, None)]);
        let exp2 = export_unsigned_from_draft_with_history(&d2, data, base_url, "alice", false, None, None).unwrap();
        sign_and_apply(exp2.proposal);

        let conn = open_versioning_db(data).unwrap();
        let log2 = get_commit_log(&conn, data, "foggia", Some("main"), 20, 0, HistoryRetentionPolicy::default()).unwrap();
        assert_eq!(log2.commits.len(), 2);
        assert_eq!(log2.commits[0].published_rev, Some(2));
        assert_eq!(log2.commits[1].published_rev, Some(1));
        let rev1_cid = log2.commits[1].commit_id.clone();
        let rev2_cid = log2.commits[0].commit_id.clone();

        // Restore rev 1 onto live main -> produces monotonic rev 3 with restored_from = rev1_cid!
        let exp_restore = export_unsigned_restore(&conn, data, "foggia", "rev:1", base_url, "alice", false, None).unwrap();
        assert_eq!(exp_restore.proposal.manifests[0].payload.revision, 3);
        assert_eq!(
            exp_restore.proposal.version_meta.as_ref().and_then(|m| m.restored_from.as_deref()),
            Some(rev1_cid.as_str())
        );
        sign_and_apply(exp_restore.proposal);

        let mf3 = read_existing_manifest(&data.join("packs/foggia/full/manifest.json")).unwrap();
        assert_eq!(mf3.revision, 3);
        assert_eq!(mf3.files[0].path, "mods/cool-1.0.jar");

        // Undo the restore -> restore rev2_cid -> produces monotonic rev 4 matching rev 2!
        let exp_undo = export_unsigned_restore(&conn, data, "foggia", &rev2_cid, base_url, "alice", false, Some("undo restore")).unwrap();
        assert_eq!(exp_undo.proposal.manifests[0].payload.revision, 4);
        sign_and_apply(exp_undo.proposal);

        let mf4 = read_existing_manifest(&data.join("packs/foggia/full/manifest.json")).unwrap();
        assert_eq!(mf4.revision, 4);
        assert_eq!(mf4.files[0].path, "mods/cool-2.0.jar");

        // Create branch `beta`, upload a private staged blob in draft-blobs/, commit on `beta`, and publish `beta` as live variant `beta`!
        create_branch(&conn, data, "foggia", "beta", Some("main"), "alice").unwrap();
        // Put sha3 ONLY in private draft-blobs/ to verify it stays private until published & is promoted on publish!
        fs::remove_file(data.join("blobs").join(&sha3)).unwrap();
        atomic_write_bytes(&data.join(DRAFT_BLOBS_DIR).join(&sha3), b"mod-beta-only-bytes").unwrap();
        assert!(!data.join("blobs").join(&sha3).exists());

        let d_beta = mk_draft(
            "foggia",
            vec![
                mk_file("mods/cool-2.0.jar", &sha2, sz2, None),
                mk_file("mods/beta-exp-1.0.jar", &sha3, sz3, None),
            ],
        );
        commit_draft_to_branch(&conn, data, "foggia", "beta", &d_beta, "alice", "add beta mod", false, false).unwrap();

        // While unpublished, sha3 is still private in draft-blobs/ and protected by GC!
        assert!(!data.join("blobs").join(&sha3).exists());
        assert!(data.join(DRAFT_BLOBS_DIR).join(&sha3).is_file());

        // Export & publish branch `beta` as live variant `beta` (leaving `full` untouched!)
        let exp_var = export_unsigned_branch_as_variant(
            &conn, data, "foggia", "beta", None, "beta", base_url, "alice", false, None,
        ).unwrap();
        assert_eq!(exp_var.proposal.manifests.len(), 1);
        assert_eq!(exp_var.proposal.manifests[0].variant, "beta");
        assert!(exp_var.proposal.index_payload.packs[0].variants.contains_key("full"));
        assert!(exp_var.proposal.index_payload.packs[0].variants.contains_key("beta"));
        sign_and_apply(exp_var.proposal);

        // Now sha3 was promoted to public blobs/ and both full & beta manifests exist!
        assert!(data.join("blobs").join(&sha3).is_file());
        let mf_beta = read_existing_manifest(&data.join("packs/foggia/beta/manifest.json")).unwrap();
        assert_eq!(mf_beta.files.len(), 2);
        let refs = list_pack_refs(&conn, data, "foggia").unwrap();
        let beta_br = refs.branches.iter().find(|b| b.name == "beta").unwrap();
        assert_eq!(beta_br.published_variant.as_deref(), Some("beta"));

        // Retire live variant `beta` cleanly
        let exp_rem = export_unsigned_remove_variant(data, "foggia", "beta", base_url, "alice", false).unwrap();
        sign_and_apply(exp_rem.proposal);
        assert!(!data.join("packs/foggia/beta/manifest.json").exists());
        assert!(data.join("packs/foggia/full/manifest.json").is_file());

        // Delete branch `beta` so sha1 & sha3 are ONLY in older unpinned commits
        delete_branch(&conn, "foggia", "beta").unwrap();

        // Backdate .gc-state.json so any unreferenced blobs are past grace period
        let old_ts = "2020-01-01T00:00:00Z";
        atomic_write_json_private(
            &data.join(".gc-state.json"),
            &serde_json::json!({
                "first_unreferenced_at": {
                    sha1.clone(): old_ts,
                    sha3.clone(): old_ts
                },
                "first_unreferenced_draft_blobs": {}
            }),
        ).unwrap();

        // With default retention (keep_last = 20), sha1 & sha3 MUST be protected!
        let gc_keep = gc_data_report_with_retention(
            data,
            3600,
            false,
            HistoryRetentionPolicy { keep_last: 20, keep_days: 30 },
        ).unwrap();
        assert!(gc_keep.deleted_blobs.is_empty());
        assert!(data.join("blobs").join(&sha1).is_file());
        assert!(gc_keep.history_only_blob_count >= 1);

        // Pin rev1_cid (which uses sha1), then shrink retention to keep_last = 1, keep_days = 0!
        // Re-backdate .gc-state.json and run GC: sha1 stays (pinned!), sha3 gets pruned!
        set_commit_pinned(&conn, data, "foggia", &rev1_cid, true).unwrap();
        atomic_write_json_private(
            &data.join(".gc-state.json"),
            &serde_json::json!({
                "first_unreferenced_at": {
                    sha1.clone(): old_ts,
                    sha3.clone(): old_ts
                },
                "first_unreferenced_draft_blobs": {}
            }),
        ).unwrap();
        let gc_prune = gc_data_report_with_retention(
            data,
            3600,
            false,
            HistoryRetentionPolicy { keep_last: 1, keep_days: 0 },
        ).unwrap();
        assert!(data.join("blobs").join(&sha1).is_file(), "pinned rev1 blob must survive GC");
        assert!(!data.join("blobs").join(&sha3).exists(), "unpinned archived blob sha3 should be GC'd");
        assert!(gc_prune.deleted_blobs.contains(&sha3));

        // Verify passes even though archived commit lost sha3 (only protected commits require blobs)!
        // Note: verify uses env policy; verify directly with keep_last=1, keep_days=0 via verify_protected_commits
        let rep = verify_data_report_with_root(data, None, None, false).unwrap();
        // With default env policy (keep_last=20), verify_protected_commits checks all 6 commits and flags sha3 missing;
        // whereas with keep_last=1, keep_days=0 (matching the GC policy), verify_protected_commits reports 0 errors!
        let pub_blobs: HashSet<String> = [sha1.clone(), sha2.clone()].into_iter().collect();
        let (prot_n, arch_n, herrs) = verify_protected_commits(
            data,
            &pub_blobs,
            &HashSet::new(),
            HistoryRetentionPolicy { keep_last: 1, keep_days: 0 },
        );
        assert!(herrs.is_empty(), "expected 0 verify errors under matching retention policy, got {herrs:?}");
        assert!(prot_n >= 2);
        assert!(arch_n >= 1);
        assert!(rep.ok, "verify should pass after intentional GC archiving: {:?}", rep.errors);
    }

    #[test]
    fn side_variant_publish_does_not_poison_merge_lca() {
        use crate::crypto::{CTX_INDEX, CTX_MANIFEST, HybridKeyPair, sign_envelope};
        use crate::remote::{PublishCommitRequest, SignedManifestCommit, apply_commit_request};

        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path();
        let kp = HybridKeyPair::generate(Some("tester".into())).unwrap();
        let pk = kp.to_public().unwrap();
        let base_url = "https://packs.example.com";

        let sign_and_apply = |prop: UnsignedReleaseProposal| {
            let idx_bytes = serde_json::to_vec_pretty(&prop.index_payload).unwrap();
            let idx_env = sign_envelope(&idx_bytes, CTX_INDEX, &[&kp]).unwrap();
            let vm_env = prop.version_meta.as_ref().map(|vm| {
                sign_version_meta_envelope(&idx_bytes, prop.index_payload.revision, vm, &[&kp]).unwrap()
            });
            let manifests = prop
                .manifests
                .into_iter()
                .map(|m| {
                    let mb = serde_json::to_vec_pretty(&m.payload).unwrap();
                    SignedManifestCommit {
                        pack: m.pack,
                        variant: m.variant,
                        envelope: sign_envelope(&mb, CTX_MANIFEST, &[&kp]).unwrap(),
                    }
                })
                .collect();
            let req = PublishCommitRequest {
                action: prop.action,
                index_envelope: idx_env,
                manifests,
                removed_variants: prop.removed_variants,
                removed_packs: prop.removed_packs,
                version_meta_envelope: vm_env,
            };
            apply_commit_request(req, data, &[pk.clone()], None, "alice", "test", false).unwrap()
        };

        let (sha1, sz1) = write_blob(data, b"base-mod");
        let (sha_beta, sz_beta) = write_blob(data, b"beta-mod");

        let d1 = mk_draft("foggia", vec![mk_file("mods/base-1.0.jar", &sha1, sz1, None)]);
        sign_and_apply(
            export_unsigned_from_draft_with_history(&d1, data, base_url, "alice", false, None, None)
                .unwrap()
                .proposal,
        );

        let conn = open_versioning_db(data).unwrap();
        create_branch(&conn, data, "foggia", "beta", Some("main"), "alice").unwrap();
        let d_beta = mk_draft(
            "foggia",
            vec![
                mk_file("mods/base-1.0.jar", &sha1, sz1, None),
                mk_file("mods/beta-1.0.jar", &sha_beta, sz_beta, None),
            ],
        );
        let b1 = commit_draft_to_branch(&conn, data, "foggia", "beta", &d_beta, "alice", "add beta mod", false, false).unwrap();

        // Publish `beta` as live side variant `beta`
        let exp_var = export_unsigned_branch_as_variant(
            &conn, data, "foggia", "beta", None, "beta", base_url, "alice", false, None,
        ).unwrap();
        sign_and_apply(exp_var.proposal);

        // `main` commit must NOT have `second_parent_id = b1` or kind == "merge", and `diff_stats.variants_changed >= 1`
        let log = get_commit_log(&conn, data, "foggia", Some("main"), 10, 0, HistoryRetentionPolicy::default()).unwrap();
        assert_eq!(log.commits[0].kind, "publish");
        assert!(log.commits[0].second_parent_id.is_none());
        assert!(log.commits[0].diff_stats.as_ref().unwrap().variants_changed >= 1);

        // `beta` must STILL be 1 commit ahead of `main`
        let refs = list_pack_refs(&conn, data, "foggia").unwrap();
        let beta_ref = refs.branches.iter().find(|b| b.name == "beta").unwrap();
        assert_eq!(beta_ref.ahead_of_main, 1);
        assert_eq!(beta_ref.published_variant.as_deref(), Some("beta"));

        // Now merge `beta` into `main`: `full` MUST receive `mods/beta-1.0.jar`!
        let (exp_merge_opt, conflicts) = export_unsigned_publish_branch_to_main(
            &conn, data, "foggia", "beta", base_url, "alice", false, None, true, MergeStrategy::Fail,
        ).unwrap();
        assert!(conflicts.is_empty());
        let exp_merge = exp_merge_opt.unwrap();
        let full_mf = exp_merge.proposal.manifests.iter().find(|m| m.variant == "full").unwrap();
        assert!(
            full_mf.payload.files.iter().any(|f| f.path == "mods/beta-1.0.jar"),
            "beta mod must not be dropped when merging beta into main after side-variant publish"
        );
        sign_and_apply(exp_merge.proposal);

        // After merging to main, `main` HEAD is now a real merge commit with second_parent_id = b1
        let log_after = get_commit_log(&conn, data, "foggia", Some("main"), 10, 0, HistoryRetentionPolicy::default()).unwrap();
        assert_eq!(log_after.commits[0].kind, "merge");
        assert_eq!(log_after.commits[0].second_parent_id.as_deref(), Some(b1.commit_id.as_str()));

        // Re-merging an already-merged branch into main must be rejected cleanly (no no-op bump)
        let dup_err = export_unsigned_publish_branch_to_main(
            &conn, data, "foggia", "beta", base_url, "alice", false, None, true, MergeStrategy::Fail,
        )
        .unwrap_err();
        assert!(dup_err.contains("already includes"), "{dup_err}");
    }

    #[test]
    fn redundant_draft_blob_gc_does_not_mark_live_commit_pruned() {
        use crate::crypto::{CTX_INDEX, CTX_MANIFEST, HybridKeyPair, sign_envelope};
        use crate::remote::{PublishCommitRequest, SignedManifestCommit, apply_commit_request};
        use crate::storage::{
            atomic_write_json_private, gc_data_report_with_retention, verify_data_report_with_root,
        };

        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path();
        let kp = HybridKeyPair::generate(Some("tester".into())).unwrap();
        let pk = kp.to_public().unwrap();
        let base_url = "https://packs.example.com";

        let (sha1, sz1) = write_blob(data, b"live-mod-bytes");
        let d1 = mk_draft("foggia", vec![mk_file("mods/live-1.0.jar", &sha1, sz1, None)]);
        let exp1 = export_unsigned_from_draft_with_history(&d1, data, base_url, "alice", false, None, None).unwrap();
        let idx_env = sign_envelope(&serde_json::to_vec_pretty(&exp1.proposal.index_payload).unwrap(), CTX_INDEX, &[&kp]).unwrap();
        let mf_env = sign_envelope(&serde_json::to_vec_pretty(&exp1.proposal.manifests[0].payload).unwrap(), CTX_MANIFEST, &[&kp]).unwrap();
        apply_commit_request(
            PublishCommitRequest {
                action: "publish".into(),
                index_envelope: idx_env,
                manifests: vec![SignedManifestCommit { pack: "foggia".into(), variant: "full".into(), envelope: mf_env }],
                removed_variants: vec![],
                removed_packs: vec![],
                version_meta_envelope: None,
            },
            data, &[pk], None, "alice", "test", false,
        ).unwrap();

        // Place a redundant duplicate of sha1 in draft-blobs/ and expire its GC grace period
        atomic_write_bytes(&data.join(DRAFT_BLOBS_DIR).join(&sha1), b"live-mod-bytes").unwrap();
        atomic_write_json_private(
            &data.join(".gc-state.json"),
            &serde_json::json!({
                "first_unreferenced_at": {},
                "first_unreferenced_draft_blobs": { sha1.clone(): "2020-01-01T00:00:00Z" }
            }),
        ).unwrap();

        let gc = gc_data_report_with_retention(data, 3600, false, HistoryRetentionPolicy::default()).unwrap();
        assert!(!data.join(DRAFT_BLOBS_DIR).join(&sha1).exists(), "redundant draft copy should be cleaned");
        assert!(data.join("blobs").join(&sha1).is_file(), "public live blob must remain");
        assert_eq!(gc.deleted_blobs, vec![format!("{DRAFT_BLOBS_DIR}/{sha1}")]);

        // Live main commit must NOT be marked pruned_by_gc = 1!
        let conn = open_versioning_db(data).unwrap();
        let pruned_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM pack_commit_blobs WHERE pruned_by_gc != 0", [], |r| r.get(0))
            .unwrap();
        assert_eq!(pruned_count, 0, "live commit must not be marked pruned_by_gc when public blob exists");

        let vrep = verify_data_report_with_root(data, None, None, false).unwrap();
        assert!(vrep.ok);
        assert_eq!(vrep.protected_commits_verified, 1);
        assert_eq!(vrep.archived_commits, 0);

        // If public blob is later lost unexpectedly, verify_protected_commits MUST catch it!
        let (_, _, errs) = verify_protected_commits(data, &HashSet::new(), &HashSet::new(), HistoryRetentionPolicy::default());
        assert!(!errs.is_empty(), "verify must detect missing blob on live commit");
    }

    #[test]
    fn monotonic_revisions_preserved_across_unpublish_restore_and_variant_retirement() {
        use crate::crypto::{CTX_INDEX, CTX_MANIFEST, HybridKeyPair, sign_envelope};
        use crate::remote::{PublishCommitRequest, SignedManifestCommit, apply_commit_request};

        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path();
        let kp = HybridKeyPair::generate(Some("tester".into())).unwrap();
        let pk = kp.to_public().unwrap();
        let base_url = "https://packs.example.com";

        let sign_and_apply = |prop: UnsignedReleaseProposal| {
            let idx_bytes = serde_json::to_vec_pretty(&prop.index_payload).unwrap();
            let idx_env = sign_envelope(&idx_bytes, CTX_INDEX, &[&kp]).unwrap();
            let vm_env = prop.version_meta.as_ref().map(|vm| {
                sign_version_meta_envelope(&idx_bytes, prop.index_payload.revision, vm, &[&kp]).unwrap()
            });
            let manifests = prop.manifests.into_iter().map(|m| {
                let mb = serde_json::to_vec_pretty(&m.payload).unwrap();
                SignedManifestCommit {
                    pack: m.pack,
                    variant: m.variant,
                    envelope: sign_envelope(&mb, CTX_MANIFEST, &[&kp]).unwrap(),
                }
            }).collect();
            apply_commit_request(
                PublishCommitRequest {
                    action: prop.action,
                    index_envelope: idx_env,
                    manifests,
                    removed_variants: prop.removed_variants,
                    removed_packs: prop.removed_packs,
                    version_meta_envelope: vm_env,
                },
                data, &[pk.clone()], None, "alice", "test", false,
            ).unwrap()
        };

        let (sha1, sz1) = write_blob(data, b"mod-v1");
        let (sha2, sz2) = write_blob(data, b"mod-v2");

        // Publish full rev 1, then rev 2
        let d1 = mk_draft("foggia", vec![mk_file("mods/a-1.0.jar", &sha1, sz1, None)]);
        sign_and_apply(export_unsigned_from_draft_with_history(&d1, data, base_url, "alice", false, None, None).unwrap().proposal);
        let d2 = mk_draft("foggia", vec![mk_file("mods/a-2.0.jar", &sha2, sz2, None)]);
        sign_and_apply(export_unsigned_from_draft_with_history(&d2, data, base_url, "alice", false, None, None).unwrap().proposal);

        // Publish branch `beta` as variant `beta` (rev 1), update to rev 2, then retire it
        let conn = open_versioning_db(data).unwrap();
        create_branch(&conn, data, "foggia", "beta", Some("main"), "alice").unwrap();
        let exp_b1 = export_unsigned_branch_as_variant(&conn, data, "foggia", "beta", None, "beta", base_url, "alice", false, None).unwrap();
        assert_eq!(exp_b1.proposal.manifests[0].payload.revision, 1);
        sign_and_apply(exp_b1.proposal);
        let exp_b2 = export_unsigned_branch_as_variant(&conn, data, "foggia", "beta", None, "beta", base_url, "alice", false, None).unwrap();
        assert_eq!(exp_b2.proposal.manifests[0].payload.revision, 2);
        sign_and_apply(exp_b2.proposal);

        // Also place fake mrpack/prism on disk + index to verify preservation on update
        atomic_write_bytes(&data.join("packs/foggia/beta/pack.mrpack"), b"mrpack").unwrap();
        atomic_write_bytes(&data.join("packs/foggia/beta/prism.zip"), b"prism").unwrap();

        let exp_rem = export_unsigned_remove_variant(data, "foggia", "beta", base_url, "alice", false).unwrap();
        sign_and_apply(exp_rem.proposal);
        assert!(!data.join("packs/foggia/beta").exists());

        // Re-publishing retired variant `beta` MUST jump to rev 3 (not reset to 1!)
        let exp_b3 = export_unsigned_branch_as_variant(&conn, data, "foggia", "beta", None, "beta", base_url, "alice", false, None).unwrap();
        assert_eq!(exp_b3.proposal.manifests[0].payload.revision, 3);

        // Unpublish entire pack `foggia`
        let exp_unpub = crate::builder::export_unsigned_unpublish("foggia", data, base_url, "alice").unwrap();
        sign_and_apply(exp_unpub.proposal);
        assert!(!data.join("packs/foggia").exists());

        // Restoring rev:2 onto unpublished pack MUST produce full rev 3 (not reset to 1!)
        let exp_res = export_unsigned_restore(&conn, data, "foggia", "rev:2", base_url, "alice", false, None).unwrap();
        let full_res = exp_res.proposal.manifests.iter().find(|m| m.variant == "full").unwrap();
        assert_eq!(full_res.payload.revision, 3);

        // Merging branch `beta` onto unpublished `main` tombstone must keep all branch files & use rev 3
        let (exp_m, confs) = export_unsigned_publish_branch_to_main(
            &conn, data, "foggia", "beta", base_url, "alice", false, None, true, MergeStrategy::Fail,
        ).unwrap();
        assert!(confs.is_empty());
        let full_m = exp_m.unwrap().proposal.manifests.into_iter().find(|m| m.variant == "full").unwrap();
        assert_eq!(full_m.payload.revision, 3);
        assert_eq!(full_m.payload.files.len(), 1);
    }

    #[test]
    fn gc_and_verify_fail_closed_on_corrupt_db_and_saturate_keep_days() {
        use crate::storage::gc_data_report_with_retention;

        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path();
        let conn = open_versioning_db(data).unwrap();
        let (sha, sz) = write_blob(data, b"keep-days-test");
        let d = mk_draft("pack1", vec![mk_file("mods/x.jar", &sha, sz, None)]);
        let c = commit_draft_to_branch(&conn, data, "pack1", "dev", &d, "u", "c1", true, true).unwrap();

        // Huge keep_days must saturate instead of wrapping negative
        let info = collect_protected_history_blobs_with_conn(
            &conn,
            HistoryRetentionPolicy { keep_last: 0, keep_days: u64::MAX },
        ).unwrap();
        assert!(info.protected_commit_ids.contains(&c.commit_id));
        drop(conn);

        // Corrupt .packsync.db -> both GC and verify must fail closed
        fs::write(data.join(".packsync.db"), b"not-a-valid-sqlite-database").unwrap();
        let gc_res = gc_data_report_with_retention(data, 3600, true, HistoryRetentionPolicy::default());
        assert!(gc_res.is_err(), "GC must fail closed when .packsync.db is unreadable/corrupt");

        let (_, _, errs) = verify_protected_commits(data, &HashSet::new(), &HashSet::new(), HistoryRetentionPolicy::default());
        assert!(!errs.is_empty(), "verify must report an error when .packsync.db is unreadable/corrupt");
    }

    #[test]
    fn unsigned_version_meta_spoofing_rejected_and_silent_unpublish_recorded() {
        use crate::crypto::{CTX_INDEX, CTX_MANIFEST, HybridKeyPair, sign_envelope};
        use crate::remote::{PublishCommitRequest, SignedManifestCommit, apply_commit_request};

        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path();
        let kp = HybridKeyPair::generate(Some("tester".into())).unwrap();
        let pk = kp.to_public().unwrap();
        let base_url = "https://packs.example.com";

        let (sha1, sz1) = write_blob(data, b"v1");
        let (sha2, sz2) = write_blob(data, b"v2");
        let (sha3, sz3) = write_blob(data, b"v3");

        let publish_draft = |d: &DraftPack, vmeta: Option<VersionCommitMeta>| {
            let exp = export_unsigned_from_draft_with_history(d, data, base_url, "alice", false, None, None).unwrap();
            let idx_bytes = serde_json::to_vec_pretty(&exp.proposal.index_payload).unwrap();
            let idx_env = sign_envelope(&idx_bytes, CTX_INDEX, &[&kp]).unwrap();
            let vm_env = vmeta.as_ref().map(|vm| {
                sign_version_meta_envelope(&idx_bytes, exp.proposal.index_payload.revision, vm, &[&kp]).unwrap()
            });
            let mf_env = sign_envelope(&serde_json::to_vec_pretty(&exp.proposal.manifests[0].payload).unwrap(), CTX_MANIFEST, &[&kp]).unwrap();
            apply_commit_request(
                PublishCommitRequest {
                    action: "publish".into(),
                    index_envelope: idx_env,
                    manifests: vec![SignedManifestCommit { pack: d.name.clone(), variant: "full".into(), envelope: mf_env }],
                    removed_variants: vec![],
                    removed_packs: vec![],
                    version_meta_envelope: vm_env,
                },
                data, &[pk.clone()], None, "alice", "test", false,
            ).unwrap();
        };

        let d1 = mk_draft("foggia", vec![mk_file("mods/a-1.jar", &sha1, sz1, None)]);
        publish_draft(&d1, None);
        let d2 = mk_draft("foggia", vec![mk_file("mods/a-2.jar", &sha2, sz2, None)]);
        publish_draft(&d2, None);

        let conn = open_versioning_db(data).unwrap();
        let log2 = get_commit_log(&conn, data, "foggia", Some("main"), 10, 0, HistoryRetentionPolicy::default()).unwrap();
        let rev1_cid = log2.commits[1].commit_id.clone();
        create_branch(&conn, data, "foggia", "beta", Some(&rev1_cid), "alice").unwrap();

        // Attempt to spoof restored_from=rev1_cid, source_commit=rev1_cid, and published_variant="nonexistent" on a rev 3 publish
        let d3 = mk_draft("foggia", vec![mk_file("mods/a-3.jar", &sha3, sz3, None)]);
        publish_draft(
            &d3,
            Some(VersionCommitMeta {
                message: Some("legit rev 3".into()),
                restored_from: Some(rev1_cid.clone()),
                source_branch: Some("beta".into()),
                source_commit: Some(rev1_cid.clone()),
                published_variant: Some("other".into()),
            }),
        );

        let log3 = get_commit_log(&conn, data, "foggia", Some("main"), 10, 0, HistoryRetentionPolicy::default()).unwrap();
        assert_eq!(log3.commits[0].kind, "publish");
        assert!(log3.commits[0].restored_from.is_none(), "forged restored_from must be rejected");
        assert!(log3.commits[0].second_parent_id.is_none(), "ancestor source_commit must not become merge parent");
        let refs = list_pack_refs(&conn, data, "foggia").unwrap();
        let beta = refs.branches.iter().find(|b| b.name == "beta").unwrap();
        assert!(beta.published_variant.is_none());

        // Now submit a signed index dropping `foggia` WITHOUT listing it in `removed_packs`
        let old_idx = read_existing_index(&data.join("packs/index.json")).unwrap();
        let empty_idx = IndexPayload {
            schema: 2,
            revision: old_idx.revision + 1,
            generated: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            expires: None,
            installer: None,
            installer_sha256: None,
            packs: vec![],
        };
        let idx_env = sign_envelope(&serde_json::to_vec_pretty(&empty_idx).unwrap(), CTX_INDEX, &[&kp]).unwrap();
        apply_commit_request(
            PublishCommitRequest {
                action: "publish".into(),
                index_envelope: idx_env,
                manifests: vec![],
                removed_variants: vec![],
                removed_packs: vec![], // intentionally omitted!
                version_meta_envelope: None,
            },
            data, &[pk], None, "alice", "test", false,
        ).unwrap();

        let log4 = get_commit_log(&conn, data, "foggia", Some("main"), 10, 0, HistoryRetentionPolicy::default()).unwrap();
        assert_eq!(log4.commits[0].kind, "unpublish");
        assert!(log4.commits[0].unpublished);
    }

    #[test]
    fn merge_validation_rejects_prefix_collision_extends_cycle_and_branch_tag_collision() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path();
        let conn = open_versioning_db(data).unwrap();

        let (sha1, sz1) = write_blob(data, b"f1");
        let (sha2, sz2) = write_blob(data, b"f2");
        let (sha3, sz3) = write_blob(data, b"f3");

        // Normalized url None vs Some("") must NOT cause a false merge conflict
        let base_d = mk_draft("pack1", vec![mk_file("mods/base.jar", &sha1, sz1, None)]);
        let mut ours_d = base_d.clone();
        ours_d.files[0].url = Some(String::new());
        let mut theirs_d = base_d.clone();
        theirs_d.files[0].url = None;
        let (_, confs) = three_way_merge_drafts(Some(&base_d), &ours_d, &theirs_d, MergeStrategy::Fail);
        assert!(confs.is_empty(), "None vs empty url must not conflict");

        // Branch/tag name collision rejection
        let c1 = commit_draft_to_branch(&conn, data, "pack1", "dev", &base_d, "alice", "init", true, true).unwrap();
        assert!(create_tag(&conn, data, "pack1", "dev", &c1.commit_id, "alice").is_err());
        create_tag(&conn, data, "pack1", "v1", &c1.commit_id, "alice").unwrap();
        assert!(create_branch(&conn, data, "pack1", "v1", Some(&c1.commit_id), "alice").is_err());

        // Prefix collision introduced only by merging two individually-valid branches
        create_branch(&conn, data, "pack1", "b_dir", Some(&c1.commit_id), "alice").unwrap();
        let mut d_file = base_d.clone();
        d_file.files.push(mk_file("mods/foo", &sha2, sz2, None));
        commit_draft_to_branch(&conn, data, "pack1", "dev", &d_file, "alice", "add file mods/foo", false, true).unwrap();

        let mut d_dir = base_d.clone();
        d_dir.files.push(mk_file("mods/foo/bar.jar", &sha3, sz3, None));
        commit_draft_to_branch(&conn, data, "pack1", "b_dir", &d_dir, "alice", "add mods/foo/bar.jar", false, true).unwrap();

        let err = merge_into_branch(&conn, data, "pack1", "b_dir", "dev", "alice", None, MergeStrategy::Fail, true).unwrap_err();
        assert!(err.contains("merged snapshot is invalid"), "{err}");

        // Extends cycle introduced only by merging two individually-valid branches
        create_branch(&conn, data, "pack1", "cyc_a", Some(&c1.commit_id), "alice").unwrap();
        create_branch(&conn, data, "pack1", "cyc_b", Some(&c1.commit_id), "alice").unwrap();
        let mut da = base_d.clone();
        da.variants.insert("v1".into(), DraftVariant { extends: Some("full".into()), ..Default::default() });
        da.variants.insert("v2".into(), DraftVariant { extends: Some("v1".into()), ..Default::default() });
        commit_draft_to_branch(&conn, data, "pack1", "cyc_a", &da, "alice", "v2->v1", false, true).unwrap();

        let mut db = base_d.clone();
        db.variants.insert("v1".into(), DraftVariant { extends: Some("v2".into()), ..Default::default() });
        db.variants.insert("v2".into(), DraftVariant { extends: Some("full".into()), ..Default::default() });
        commit_draft_to_branch(&conn, data, "pack1", "cyc_b", &db, "alice", "v1->v2", false, true).unwrap();

        // Resolving variant conflicts with `ours` or `theirs`? Actually v1 & v2 both changed -> test dangling extends without conflict:
        create_branch(&conn, data, "pack1", "dang_a", Some(&c1.commit_id), "alice").unwrap();
        create_branch(&conn, data, "pack1", "dang_b", Some(&c1.commit_id), "alice").unwrap();
        let mut d_base_v = base_d.clone();
        d_base_v.variants.insert("v1".into(), DraftVariant::default());
        let cv = commit_draft_to_branch(&conn, data, "pack1", "dang_a", &d_base_v, "alice", "add v1", false, true).unwrap();
        create_branch(&conn, data, "pack1", "dang_c", Some(&cv.commit_id), "alice").unwrap();
        // dang_a removes v1; dang_c adds v2 extending v1
        let d_rm_v1 = base_d.clone();
        commit_draft_to_branch(&conn, data, "pack1", "dang_a", &d_rm_v1, "alice", "rm v1", false, true).unwrap();
        let mut d_add_v2 = d_base_v.clone();
        d_add_v2.variants.insert("v2".into(), DraftVariant { extends: Some("v1".into()), ..Default::default() });
        commit_draft_to_branch(&conn, data, "pack1", "dang_c", &d_add_v2, "alice", "v2 extends v1", false, true).unwrap();

        let err2 = merge_into_branch(&conn, data, "pack1", "dang_c", "dang_a", "alice", None, MergeStrategy::Fail, true).unwrap_err();
        assert!(err2.contains("merged snapshot variants are invalid"), "{err2}");
    }

    #[test]
    fn signed_version_meta_rejects_tampering_replay_and_cross_context() {
        use crate::crypto::{CTX_INDEX, CTX_MANIFEST, HybridKeyPair, sign_envelope};
        use crate::remote::{PublishCommitRequest, SignedManifestCommit, apply_commit_request};

        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path();
        let kp = HybridKeyPair::generate(Some("alice".into())).unwrap();
        let pk = kp.to_public().unwrap();
        let rogue = HybridKeyPair::generate(Some("rogue".into())).unwrap();
        let base_url = "https://packs.example.com";

        let (sha1, sz1) = write_blob(data, b"m1");
        let (sha2, sz2) = write_blob(data, b"m2");

        let d1 = mk_draft("foggia", vec![mk_file("mods/a-1.jar", &sha1, sz1, None)]);
        let exp1 = export_unsigned_from_draft_with_history(&d1, data, base_url, "alice", false, None, None).unwrap();
        let idx1_bytes = serde_json::to_vec_pretty(&exp1.proposal.index_payload).unwrap();
        let idx1_env = sign_envelope(&idx1_bytes, CTX_INDEX, &[&kp]).unwrap();
        let mf1_env = sign_envelope(&serde_json::to_vec_pretty(&exp1.proposal.manifests[0].payload).unwrap(), CTX_MANIFEST, &[&kp]).unwrap();
        let vm1 = VersionCommitMeta { message: Some("rev1 signed msg".into()), ..Default::default() };
        let vm1_env = sign_version_meta_envelope(&idx1_bytes, exp1.proposal.index_payload.revision, &vm1, &[&kp]).unwrap();

        // Rogue-signed version_meta_envelope must be REJECTED
        let rogue_vm = sign_version_meta_envelope(&idx1_bytes, exp1.proposal.index_payload.revision, &vm1, &[&rogue]).unwrap();
        let err_rogue = apply_commit_request(
            PublishCommitRequest {
                action: "publish".into(),
                index_envelope: idx1_env.clone(),
                manifests: vec![SignedManifestCommit { pack: "foggia".into(), variant: "full".into(), envelope: mf1_env.clone() }],
                removed_variants: vec![],
                removed_packs: vec![],
                version_meta_envelope: Some(rogue_vm),
            },
            data, &[pk.clone()], None, "alice", "test", false,
        ).unwrap_err();
        assert!(err_rogue.contains("version_meta_envelope signature INVALID"), "{err_rogue}");

        // Cross-context replay (CTX_INDEX envelope submitted as version_meta_envelope) must be REJECTED
        let err_ctx = apply_commit_request(
            PublishCommitRequest {
                action: "publish".into(),
                index_envelope: idx1_env.clone(),
                manifests: vec![SignedManifestCommit { pack: "foggia".into(), variant: "full".into(), envelope: mf1_env.clone() }],
                removed_variants: vec![],
                removed_packs: vec![],
                version_meta_envelope: Some(idx1_env.clone()),
            },
            data, &[pk.clone()], None, "alice", "test", false,
        ).unwrap_err();
        assert!(err_ctx.contains("version_meta_envelope signature INVALID"), "{err_ctx}");

        // Legitimate signed version_meta_envelope succeeds and records signed message
        apply_commit_request(
            PublishCommitRequest {
                action: "publish".into(),
                index_envelope: idx1_env,
                manifests: vec![SignedManifestCommit { pack: "foggia".into(), variant: "full".into(), envelope: mf1_env }],
                removed_variants: vec![],
                removed_packs: vec![],
                version_meta_envelope: Some(vm1_env.clone()),
            },
            data, &[pk.clone()], None, "alice", "test", false,
        ).unwrap();

        let conn = open_versioning_db(data).unwrap();
        let log1 = get_commit_log(&conn, data, "foggia", Some("main"), 10, 0, HistoryRetentionPolicy::default()).unwrap();
        assert_eq!(log1.commits[0].message, "rev1 signed msg");

        // Replaying vm1_env onto rev 2 must be REJECTED (index_revision / index_sha256 mismatch)
        let d2 = mk_draft("foggia", vec![mk_file("mods/a-2.jar", &sha2, sz2, None)]);
        let exp2 = export_unsigned_from_draft_with_history(&d2, data, base_url, "alice", false, None, None).unwrap();
        let idx2_bytes = serde_json::to_vec_pretty(&exp2.proposal.index_payload).unwrap();
        let idx2_env = sign_envelope(&idx2_bytes, CTX_INDEX, &[&kp]).unwrap();
        let mf2_env = sign_envelope(&serde_json::to_vec_pretty(&exp2.proposal.manifests[0].payload).unwrap(), CTX_MANIFEST, &[&kp]).unwrap();
        let err_replay = apply_commit_request(
            PublishCommitRequest {
                action: "publish".into(),
                index_envelope: idx2_env,
                manifests: vec![SignedManifestCommit { pack: "foggia".into(), variant: "full".into(), envelope: mf2_env }],
                removed_variants: vec![],
                removed_packs: vec![],
                version_meta_envelope: Some(vm1_env),
            },
            data, &[pk], None, "alice", "test", false,
        ).unwrap_err();
        assert!(err_replay.contains("does not match signed index.json"), "{err_replay}");
    }

    #[test]
    fn per_blob_pruned_by_gc_catches_surviving_blob_loss_and_clears_on_reupload() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path();
        let conn = open_versioning_db(data).unwrap();

        let (sha1, sz1) = write_blob(data, b"blob-one");
        let (sha2, sz2) = write_blob(data, b"blob-two");
        let d = mk_draft("pack1", vec![
            mk_file("mods/one.jar", &sha1, sz1, None),
            mk_file("mods/two.jar", &sha2, sz2, None),
        ]);
        let c = commit_draft_to_branch(&conn, data, "pack1", "dev", &d, "u", "two blobs", true, true).unwrap();

        // Simulate GC deleting ONLY sha1 (leaving sha2 intact on disk)
        fs::remove_file(data.join("blobs").join(&sha1)).unwrap();
        mark_commits_pruned_for_blobs(data, &[sha1.clone()]).unwrap();

        // With sha2 verified and sha1 marked pruned_by_gc=1, verify passes!
        let mut verified_pub: HashSet<String> = [sha2.clone()].into_iter().collect();
        let (_, _, errs_ok) = verify_protected_commits(data, &verified_pub, &HashSet::new(), HistoryRetentionPolicy::default());
        assert!(errs_ok.is_empty(), "expected no errors when only GC-pruned sha1 is missing: {errs_ok:?}");

        // If surviving blob sha2 is ALSO lost/corrupt, verify MUST catch sha2 (not blinded by sha1's prune!)
        let (_, _, errs_b2) = verify_protected_commits(data, &HashSet::new(), &HashSet::new(), HistoryRetentionPolicy::default());
        assert_eq!(errs_b2.len(), 1, "must report missing surviving blob sha2: {errs_b2:?}");
        assert!(errs_b2[0].contains(&sha2), "{errs_b2:?}");

        // If sha1 is re-uploaded and cleared, future unexpected loss of sha1 MUST be caught again!
        write_blob(data, b"blob-one");
        clear_pruned_flag_for_blobs(data, &[sha1.clone()]);
        verified_pub.insert(sha2.clone());
        let (_, _, errs_re) = verify_protected_commits(data, &verified_pub, &HashSet::new(), HistoryRetentionPolicy::default());
        assert_eq!(errs_re.len(), 1, "after clear_pruned_flag_for_blobs, missing sha1 must be caught: {errs_re:?}");
        assert!(errs_re[0].contains(&sha1), "{errs_re:?}");
        assert!(!c.commit_id.is_empty());
    }

    #[test]
    fn merge_rebases_side_variant_preserves_freeze_pins_and_validates_partial_restore() {
        use crate::crypto::{CTX_INDEX, CTX_MANIFEST, HybridKeyPair, sign_envelope};
        use crate::remote::{PublishCommitRequest, SignedManifestCommit, apply_commit_request};

        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path();
        let kp = HybridKeyPair::generate(Some("tester".into())).unwrap();
        let pk = kp.to_public().unwrap();
        let base_url = "https://packs.example.com";

        let sign_and_apply = |prop: UnsignedReleaseProposal| {
            let idx_bytes = serde_json::to_vec_pretty(&prop.index_payload).unwrap();
            let idx_env = sign_envelope(&idx_bytes, CTX_INDEX, &[&kp]).unwrap();
            let vm_env = prop.version_meta.as_ref().map(|vm| {
                sign_version_meta_envelope(&idx_bytes, prop.index_payload.revision, vm, &[&kp]).unwrap()
            });
            let manifests = prop.manifests.into_iter().map(|m| {
                let mb = serde_json::to_vec_pretty(&m.payload).unwrap();
                SignedManifestCommit {
                    pack: m.pack,
                    variant: m.variant,
                    envelope: sign_envelope(&mb, CTX_MANIFEST, &[&kp]).unwrap(),
                }
            }).collect();
            apply_commit_request(
                PublishCommitRequest {
                    action: prop.action,
                    index_envelope: idx_env,
                    manifests,
                    removed_variants: prop.removed_variants,
                    removed_packs: prop.removed_packs,
                    version_meta_envelope: vm_env,
                },
                data, &[pk.clone()], None, "alice", "test", false,
            ).unwrap()
        };

        let (sha1, sz1) = write_blob(data, b"base-v1");
        let (sha2, sz2) = write_blob(data, b"beta-mod");
        let (sha3, sz3) = write_blob(data, b"feat-mod");

        // Publish rev 1 with freeze-defense pins set on `full`
        let d1 = mk_draft("foggia", vec![mk_file("mods/base-1.0.jar", &sha1, sz1, None)]);
        let mut exp1 = export_unsigned_from_draft_with_history(&d1, data, base_url, "alice", false, None, None).unwrap();
        exp1.proposal.manifests[0].payload.min_keys_revision = Some(4);
        exp1.proposal.manifests[0].payload.min_client_revision = Some(7);
        let mf1_bytes = serde_json::to_vec_pretty(&exp1.proposal.manifests[0].payload).unwrap();
        exp1.proposal.index_payload.packs[0].variants.get_mut("full").unwrap().manifest_sha256 =
            Some(hex::encode(Sha256::digest(&mf1_bytes)));
        sign_and_apply(exp1.proposal);

        let conn = open_versioning_db(data).unwrap();
        create_branch(&conn, data, "foggia", "beta", Some("main"), "alice").unwrap();
        create_branch(&conn, data, "foggia", "feat", Some("main"), "alice").unwrap();

        let d_beta = mk_draft("foggia", vec![
            mk_file("mods/base-1.0.jar", &sha1, sz1, None),
            mk_file("mods/beta-1.0.jar", &sha2, sz2, None),
        ]);
        commit_draft_to_branch(&conn, data, "foggia", "beta", &d_beta, "alice", "add beta mod", false, false).unwrap();

        // Publish `beta` as side variant -> MUST inherit freeze pins (min_keys_revision=4, min_client_revision=7)!
        let exp_beta = export_unsigned_branch_as_variant(
            &conn, data, "foggia", "beta", None, "beta", base_url, "alice", false, None,
        ).unwrap();
        assert_eq!(exp_beta.proposal.manifests[0].payload.min_keys_revision, Some(4));
        assert_eq!(exp_beta.proposal.manifests[0].payload.min_client_revision, Some(7));
        sign_and_apply(exp_beta.proposal);

        // Commit `feat` adding feat-1.0, then 3-way merge `feat` into `main`
        let d_feat = mk_draft("foggia", vec![
            mk_file("mods/base-1.0.jar", &sha1, sz1, None),
            mk_file("mods/feat-1.0.jar", &sha3, sz3, None),
        ]);
        commit_draft_to_branch(&conn, data, "foggia", "feat", &d_feat, "alice", "add feat mod", false, false).unwrap();
        let (exp_merge, confs) = export_unsigned_publish_branch_to_main(
            &conn, data, "foggia", "feat", base_url, "alice", false, None, true, MergeStrategy::Fail,
        ).unwrap();
        assert!(confs.is_empty());
        let merge_prop = exp_merge.unwrap().proposal;
        let full_mf = merge_prop.manifests.iter().find(|m| m.variant == "full").unwrap();
        let beta_mf = merge_prop.manifests.iter().find(|m| m.variant == "beta").unwrap();
        let full_paths: Vec<&str> = full_mf.payload.files.iter().map(|f| f.path.as_str()).collect();
        let beta_paths: Vec<&str> = beta_mf.payload.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(full_paths, vec!["mods/base-1.0.jar", "mods/feat-1.0.jar"]);
        // Side variant `beta` MUST keep its exact live files and NOT leak `mods/feat-1.0.jar`!
        assert_eq!(beta_paths, vec!["mods/base-1.0.jar", "mods/beta-1.0.jar"]);

        // Test restore_branch clears stale manifests AND rejects partial restore leaving 0 files with clean set
        let (sha_only, sz_only) = write_blob(data, b"only-mod");
        let d_only = mk_draft("pack2", vec![mk_file("mods/only.jar", &sha_only, sz_only, None)]);
        let c_only = commit_draft_to_branch(&conn, data, "pack2", "dev", &d_only, "alice", "only", true, true).unwrap();
        let d_only2 = mk_draft("pack2", vec![mk_file("mods/base-1.0.jar", &sha1, sz1, None)]);
        commit_draft_to_branch(&conn, data, "pack2", "dev", &d_only2, "alice", "other", false, true).unwrap();
        fs::remove_file(data.join("blobs").join(&sha_only)).unwrap();
        let err_empty = restore_branch(&conn, data, "pack2", "dev", &c_only.commit_id, "alice", None, true, true).unwrap_err();
        assert!(err_empty.contains("0 surviving files"), "{err_empty}");

        // Test restore_branch clears stale manifests on intact restore of a published commit
        let log_f = get_commit_log(&conn, data, "foggia", Some("main"), 5, 0, HistoryRetentionPolicy::default()).unwrap();
        let live_cid = log_f.commits[0].commit_id.clone();
        let (restored_br, _) = restore_branch(&conn, data, "foggia", "beta", &live_cid, "alice", None, false, false).unwrap();
        let det_br = get_commit_detail(&conn, data, "foggia", &restored_br.commit_id, HistoryRetentionPolicy::default()).unwrap();
        assert!(det_br.snapshot.manifests.is_empty(), "non-main branch restore must clear stale live manifests");

        // Test parent_unpublished flag after unpublish -> restore
        let exp_unpub = crate::builder::export_unsigned_unpublish("foggia", data, base_url, "alice").unwrap();
        sign_and_apply(exp_unpub.proposal);
        let exp_res = export_unsigned_restore(&conn, data, "foggia", "rev:1", base_url, "alice", false, None).unwrap();
        sign_and_apply(exp_res.proposal);
        let log = get_commit_log(&conn, data, "foggia", Some("main"), 5, 0, HistoryRetentionPolicy::default()).unwrap();
        assert_eq!(log.commits[0].kind, "restore");
        assert!(log.commits[0].parent_unpublished, "restore after unpublish must flag parent_unpublished=true");
    }

    #[test]
    fn cli_publish_unpublish_resign_preserve_history_and_monotonic_revisions() {
        use crate::crypto::HybridKeyPair;
        use crate::publish::{PublishOptions, run_publish, run_resign, run_unpublish};

        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path().join("data");
        let kp = HybridKeyPair::generate(Some("cli".into())).unwrap();
        let pk = kp.to_public().unwrap();
        let base_url = "https://packs.example.com";

        let src = tmp.path().join("src").join("foggia");
        fs::create_dir_all(src.join("mods")).unwrap();
        fs::write(src.join("mods/mod-a.jar"), b"mod-a-v1").unwrap();
        fs::write(
            src.join("pack.json"),
            serde_json::json!({
                "name": "foggia",
                "minecraft": "1.20.1",
                "loader": "forge 47.4.0",
                "include": ["mods"],
                "clean": ["mods"],
                "variants": { "full": {} }
            })
            .to_string(),
        )
        .unwrap();

        // Publish rev 1, then remove .packsync.db to simulate upgrading an existing live server!
        run_publish(PublishOptions {
            sources: vec![src.clone()],
            data_dir: data.clone(),
            public_base_url: base_url.into(),
            signers: vec![&kp],
            trusted_keys: Some(&[pk.clone()]),
            client_jar: None,
            insecure_dev: false,
            dry_run: false,
            index_expires_days: None,
        })
        .unwrap();
        let _ = fs::remove_file(data.join(".packsync.db"));

        // Resign advances manifest to rev 2 AND must seed rev 1 first + record rev 2 in history!
        run_resign(&data, &[&kp], Some(&[pk.clone()]), None).unwrap();
        let conn = open_versioning_db(&data).unwrap();
        let log_resign = get_commit_log(&conn, &data, "foggia", Some("main"), 10, 0, HistoryRetentionPolicy::default()).unwrap();
        assert_eq!(log_resign.commits.len(), 2);
        assert_eq!(log_resign.commits[0].published_rev, Some(2));
        assert_eq!(log_resign.commits[1].published_rev, Some(1));
        assert_eq!(log_resign.commits[1].kind, "seed");

        // Unpublish pack, then CLI re-publish MUST advance monotonically to rev 3 (not reset to 1!)
        run_unpublish(&data, "foggia", &[&kp], Some(&[pk.clone()])).unwrap();
        run_publish(PublishOptions {
            sources: vec![src],
            data_dir: data.clone(),
            public_base_url: base_url.into(),
            signers: vec![&kp],
            trusted_keys: Some(&[pk]),
            client_jar: None,
            insecure_dev: false,
            dry_run: false,
            index_expires_days: None,
        })
        .unwrap();
        let mf = read_existing_manifest(&data.join("packs/foggia/full/manifest.json")).unwrap();
        assert_eq!(mf.revision, 3, "CLI re-publish after unpublish must advance to rev 3");
    }

    #[test]
    fn server_enforces_historical_revision_monotonicity_for_retired_variants_and_unpublished_packs() {
        use crate::crypto::{CTX_INDEX, CTX_MANIFEST, HybridKeyPair, sign_envelope};
        use crate::remote::{
            BUNDLE_FORMAT, BundleMeta, PublishCommitRequest, SignedManifestCommit,
            apply_commit_request, apply_psbundle_file,
        };
        use std::io::Write;
        use zip::write::SimpleFileOptions;

        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path();
        let kp = HybridKeyPair::generate(Some("tester".into())).unwrap();
        let pk = kp.to_public().unwrap();
        let base_url = "https://packs.example.com";

        let sign_commit = |prop: &UnsignedReleaseProposal| -> PublishCommitRequest {
            let idx_bytes = serde_json::to_vec_pretty(&prop.index_payload).unwrap();
            let idx_env = sign_envelope(&idx_bytes, CTX_INDEX, &[&kp]).unwrap();
            let vm_env = prop.version_meta.as_ref().map(|vm| {
                sign_version_meta_envelope(&idx_bytes, prop.index_payload.revision, vm, &[&kp]).unwrap()
            });
            let mut manifests = Vec::new();
            for m in &prop.manifests {
                let mb = serde_json::to_vec_pretty(&m.payload).unwrap();
                let env = sign_envelope(&mb, CTX_MANIFEST, &[&kp]).unwrap();
                manifests.push(SignedManifestCommit {
                    pack: m.pack.clone(),
                    variant: m.variant.clone(),
                    envelope: env,
                });
            }
            PublishCommitRequest {
                action: prop.action.clone(),
                index_envelope: idx_env,
                manifests,
                removed_variants: prop.removed_variants.clone(),
                removed_packs: prop.removed_packs.clone(),
                version_meta_envelope: vm_env,
            }
        };

        let (sha1, sz1) = write_blob(data, b"mod-mono-v1");
        let (sha2, sz2) = write_blob(data, b"mod-mono-v2");

        // Publish rev 1 and rev 2
        let d1 = mk_draft("foggia", vec![mk_file("mods/a-1.jar", &sha1, sz1, None)]);
        let exp1 = export_unsigned_from_draft_with_history(&d1, data, base_url, "alice", false, None, None).unwrap();
        apply_commit_request(sign_commit(&exp1.proposal), data, &[pk.clone()], None, "alice", "test", false).unwrap();

        let d2 = mk_draft("foggia", vec![mk_file("mods/a-2.jar", &sha2, sz2, None)]);
        let exp2 = export_unsigned_from_draft_with_history(&d2, data, base_url, "alice", false, None, None).unwrap();
        apply_commit_request(sign_commit(&exp2.proposal), data, &[pk.clone()], None, "alice", "test", false).unwrap();

        // Unpublish pack (removes packs/foggia/ from disk)
        let unpub = crate::builder::export_unsigned_unpublish("foggia", data, base_url, "alice").unwrap();
        apply_commit_request(sign_commit(&unpub.proposal), data, &[pk.clone()], None, "alice", "test", false).unwrap();

        // Attempt to re-publish foggia/full at rev 1 (simulating remote CLI push/bundle that saw 404)
        let mut stale_prop = export_unsigned_from_draft_with_history(&d2, data, base_url, "alice", false, None, None)
            .unwrap()
            .proposal;
        assert_eq!(stale_prop.manifests[0].payload.revision, 3);
        stale_prop.manifests[0].payload.revision = 1;
        let stale_mb = serde_json::to_vec_pretty(&stale_prop.manifests[0].payload).unwrap();
        let stale_msha = hex::encode(Sha256::digest(&stale_mb));
        let vi = stale_prop
            .index_payload
            .packs
            .iter_mut()
            .find(|p| p.name == "foggia")
            .unwrap()
            .variants
            .get_mut("full")
            .unwrap();
        vi.revision = Some(1);
        vi.manifest_sha256 = Some(stale_msha);

        // 1) Push/commit endpoint must REJECT rev 1 against historical max rev 2
        let err_push = apply_commit_request(
            sign_commit(&stale_prop),
            data,
            &[pk.clone()],
            None,
            "alice",
            "test",
            false,
        )
        .unwrap_err();
        assert!(
            err_push.contains("non-monotonic revision 1") && err_push.contains("historical max revision is 2"),
            "unexpected push error: {err_push}"
        );

        // 2) .psbundle apply path must ALSO REJECT rev 1 against historical max rev 2
        let bundle_path = tmp.path().join("stale-rev1.psbundle");
        {
            let req = sign_commit(&stale_prop);
            let meta = BundleMeta {
                format: BUNDLE_FORMAT.to_string(),
                action: "publish".to_string(),
                base_url: base_url.to_string(),
                created_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
                removed_variants: vec![],
                removed_packs: vec![],
                version_meta_envelope: None,
            };
            let mut zw = zip::ZipWriter::new(fs::File::create(&bundle_path).unwrap());
            let opts = SimpleFileOptions::default();
            zw.start_file("bundle.json", opts).unwrap();
            zw.write_all(&serde_json::to_vec_pretty(&meta).unwrap()).unwrap();
            zw.start_file("packs/index.json", opts).unwrap();
            zw.write_all(&serde_json::to_vec_pretty(&req.index_envelope).unwrap()).unwrap();
            zw.start_file("packs/foggia/full/manifest.json", opts).unwrap();
            zw.write_all(&serde_json::to_vec_pretty(&req.manifests[0].envelope).unwrap()).unwrap();
            zw.finish().unwrap();
        }
        let err_bundle = apply_psbundle_file(&bundle_path, data, &[pk.clone()], None, "alice", "test", false).unwrap_err();
        assert!(
            err_bundle.contains("non-monotonic revision 1") && err_bundle.contains("historical max revision is 2"),
            "unexpected bundle error: {err_bundle}"
        );

        // 3) Legitimate rev 3 re-publish succeeds
        let good = export_unsigned_from_draft_with_history(&d2, data, base_url, "alice", false, None, None).unwrap();
        apply_commit_request(sign_commit(&good.proposal), data, &[pk], None, "alice", "test", false).unwrap();
        assert_eq!(
            read_existing_manifest(&data.join("packs/foggia/full/manifest.json"))
                .unwrap()
                .revision,
            3
        );
    }

    #[test]
    fn side_variant_preserved_on_merge_into_branch_and_post_side_variant_forks() {
        use crate::crypto::{CTX_INDEX, CTX_MANIFEST, HybridKeyPair, sign_envelope};
        use crate::remote::{PublishCommitRequest, SignedManifestCommit, apply_commit_request};

        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path();
        let kp = HybridKeyPair::generate(Some("tester".into())).unwrap();
        let pk = kp.to_public().unwrap();
        let base_url = "https://packs.example.com";

        let sign_and_apply = |prop: UnsignedReleaseProposal| {
            let idx_bytes = serde_json::to_vec_pretty(&prop.index_payload).unwrap();
            let idx_env = sign_envelope(&idx_bytes, CTX_INDEX, &[&kp]).unwrap();
            let vm_env = prop.version_meta.as_ref().map(|vm| {
                sign_version_meta_envelope(&idx_bytes, prop.index_payload.revision, vm, &[&kp]).unwrap()
            });
            let manifests = prop
                .manifests
                .into_iter()
                .map(|m| {
                    let mb = serde_json::to_vec_pretty(&m.payload).unwrap();
                    SignedManifestCommit {
                        pack: m.pack,
                        variant: m.variant,
                        envelope: sign_envelope(&mb, CTX_MANIFEST, &[&kp]).unwrap(),
                    }
                })
                .collect();
            apply_commit_request(
                PublishCommitRequest {
                    action: prop.action,
                    index_envelope: idx_env,
                    manifests,
                    removed_variants: prop.removed_variants,
                    removed_packs: prop.removed_packs,
                    version_meta_envelope: vm_env,
                },
                data,
                &[pk.clone()],
                None,
                "alice",
                "test",
                false,
            )
            .unwrap()
        };

        let (sha_a, sz_a) = write_blob(data, b"sv-mod-a");
        let (sha_b, sz_b) = write_blob(data, b"sv-mod-b");
        let (sha_c, sz_c) = write_blob(data, b"sv-mod-c");
        let (sha_d, sz_d) = write_blob(data, b"sv-mod-d");
        let (sha_beta, sz_beta) = write_blob(data, b"sv-mod-beta");

        // M1: full = [a, b]
        let d1 = mk_draft(
            "foggia",
            vec![
                mk_file("mods/a.jar", &sha_a, sz_a, None),
                mk_file("mods/b.jar", &sha_b, sz_b, None),
            ],
        );
        let exp1 = export_unsigned_from_draft_with_history(&d1, data, base_url, "alice", false, None, None).unwrap();
        sign_and_apply(exp1.proposal);

        let conn = open_versioning_db(data).unwrap();

        // Branch `feat` forks from M1, deletes b.jar, adds c.jar
        create_branch(&conn, data, "foggia", "feat", Some("main"), "alice").unwrap();
        let d_feat = mk_draft(
            "foggia",
            vec![
                mk_file("mods/a.jar", &sha_a, sz_a, None),
                mk_file("mods/c.jar", &sha_c, sz_c, None),
            ],
        );
        commit_draft_to_branch(&conn, data, "foggia", "feat", &d_feat, "alice", "feat edits", false, false).unwrap();

        // Branch `beta-br` forks from M1, adds beta.jar (keeping a & b), and publishes as live variant `beta` -> M2
        create_branch(&conn, data, "foggia", "beta-br", Some("main"), "alice").unwrap();
        let d_beta = mk_draft(
            "foggia",
            vec![
                mk_file("mods/a.jar", &sha_a, sz_a, None),
                mk_file("mods/b.jar", &sha_b, sz_b, None),
                mk_file("mods/beta.jar", &sha_beta, sz_beta, None),
            ],
        );
        commit_draft_to_branch(&conn, data, "foggia", "beta-br", &d_beta, "alice", "beta mod", false, false).unwrap();
        let exp_beta = export_unsigned_branch_as_variant(
            &conn,
            data,
            "foggia",
            "  beta-br  ",
            None,
            "beta",
            base_url,
            "alice",
            false,
            None,
        )
        .unwrap();
        // Verify trimmed source_spec still populates source_branch
        assert_eq!(
            exp_beta.proposal.version_meta.as_ref().and_then(|m| m.source_branch.as_deref()),
            Some("beta-br")
        );
        sign_and_apply(exp_beta.proposal);

        // Path A: Merge `main` (M2, with live `beta`) into `feat` via merge_into_branch
        let mres = merge_into_branch(&conn, data, "foggia", "main", "feat", "alice", None, MergeStrategy::Fail, false).unwrap();
        assert!(mres.merged, "main -> feat merge should succeed cleanly");
        let feat_det = get_commit_detail(&conn, data, "foggia", "feat", HistoryRetentionPolicy::default()).unwrap();
        let feat_vars = resolve_draft_effective_variants(&feat_det.snapshot.draft).unwrap();
        let beta_paths_in_feat: Vec<&str> = feat_vars["beta"].0.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(
            beta_paths_in_feat,
            vec!["mods/a.jar", "mods/b.jar", "mods/beta.jar"],
            "merge_into_branch must preserve beta's exact files (keep b.jar, exclude c.jar)"
        );

        // Fast-forwarding `feat` onto `main` must keep `beta` exact while updating `full` to [a, c]
        let (exp_ff, confs_ff) = export_unsigned_publish_branch_to_main(
            &conn,
            data,
            "foggia",
            "feat",
            base_url,
            "alice",
            false,
            None,
            true,
            MergeStrategy::Fail,
        )
        .unwrap();
        assert!(confs_ff.is_empty());
        let prop_ff = exp_ff.unwrap().proposal;
        let full_ff: Vec<&str> = prop_ff
            .manifests
            .iter()
            .find(|m| m.variant == "full")
            .unwrap()
            .payload
            .files
            .iter()
            .map(|f| f.path.as_str())
            .collect();
        let beta_ff: Vec<&str> = prop_ff
            .manifests
            .iter()
            .find(|m| m.variant == "beta")
            .unwrap()
            .payload
            .files
            .iter()
            .map(|f| f.path.as_str())
            .collect();
        assert_eq!(full_ff, vec!["mods/a.jar", "mods/c.jar"]);
        assert_eq!(beta_ff, vec!["mods/a.jar", "mods/b.jar", "mods/beta.jar"]);

        // Path B: Branch `feat2` forks from M2 (inheriting `beta` in draft.variants), adds d.jar to base files
        // without touching `beta`'s DraftVariant definition. Fast-forward to main must still keep `beta` exact!
        create_branch(&conn, data, "foggia", "feat2", Some("main"), "alice").unwrap();
        let mut d_feat2 = get_commit_detail(&conn, data, "foggia", "main", HistoryRetentionPolicy::default())
            .unwrap()
            .snapshot
            .draft;
        d_feat2.files.push(mk_file("mods/d.jar", &sha_d, sz_d, None));
        commit_draft_to_branch(&conn, data, "foggia", "feat2", &d_feat2, "alice", "add d on feat2", false, false).unwrap();

        let (exp_ff2, confs_ff2) = export_unsigned_publish_branch_to_main(
            &conn,
            data,
            "foggia",
            "  feat2 ",
            base_url,
            "alice",
            false,
            None,
            true,
            MergeStrategy::Fail,
        )
        .unwrap();
        assert!(confs_ff2.is_empty());
        let prop_ff2 = exp_ff2.unwrap().proposal;
        assert_eq!(
            prop_ff2.version_meta.as_ref().and_then(|m| m.source_branch.as_deref()),
            Some("feat2")
        );
        let beta_ff2: Vec<&str> = prop_ff2
            .manifests
            .iter()
            .find(|m| m.variant == "beta")
            .unwrap()
            .payload
            .files
            .iter()
            .map(|f| f.path.as_str())
            .collect();
        assert_eq!(
            beta_ff2,
            vec!["mods/a.jar", "mods/b.jar", "mods/beta.jar"],
            "fast-forward from post-beta fork must not leak d.jar into untouched active side variant beta"
        );

        // Now advance main via `feat` (so M3 has full=[a,c], beta=[a,b,beta]), then 3-way merge `feat2` into M3
        sign_and_apply(prop_ff);
        let (exp_3w, confs_3w) = export_unsigned_publish_branch_to_main(
            &conn,
            data,
            "foggia",
            "feat2",
            base_url,
            "alice",
            false,
            None,
            true,
            MergeStrategy::Fail,
        )
        .unwrap();
        assert!(confs_3w.is_empty());
        let prop_3w = exp_3w.unwrap().proposal;
        let beta_3w: Vec<&str> = prop_3w
            .manifests
            .iter()
            .find(|m| m.variant == "beta")
            .unwrap()
            .payload
            .files
            .iter()
            .map(|f| f.path.as_str())
            .collect();
        assert_eq!(
            beta_3w,
            vec!["mods/a.jar", "mods/b.jar", "mods/beta.jar"],
            "3-way merge from post-beta fork must rebase untouched active side variant beta"
        );
    }

    #[test]
    fn unpublished_restore_preserves_freeze_pins_and_published_variant_is_exclusive() {
        use crate::crypto::{CTX_INDEX, CTX_MANIFEST, HybridKeyPair, sign_envelope};
        use crate::remote::{PublishCommitRequest, SignedManifestCommit, apply_commit_request};

        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path();
        let kp = HybridKeyPair::generate(Some("tester".into())).unwrap();
        let pk = kp.to_public().unwrap();
        let base_url = "https://packs.example.com";

        let sign_and_apply = |prop: UnsignedReleaseProposal| {
            let idx_bytes = serde_json::to_vec_pretty(&prop.index_payload).unwrap();
            let idx_env = sign_envelope(&idx_bytes, CTX_INDEX, &[&kp]).unwrap();
            let vm_env = prop.version_meta.as_ref().map(|vm| {
                sign_version_meta_envelope(&idx_bytes, prop.index_payload.revision, vm, &[&kp]).unwrap()
            });
            let manifests = prop
                .manifests
                .into_iter()
                .map(|m| {
                    let mb = serde_json::to_vec_pretty(&m.payload).unwrap();
                    SignedManifestCommit {
                        pack: m.pack,
                        variant: m.variant,
                        envelope: sign_envelope(&mb, CTX_MANIFEST, &[&kp]).unwrap(),
                    }
                })
                .collect();
            apply_commit_request(
                PublishCommitRequest {
                    action: prop.action,
                    index_envelope: idx_env,
                    manifests,
                    removed_variants: prop.removed_variants,
                    removed_packs: prop.removed_packs,
                    version_meta_envelope: vm_env,
                },
                data,
                &[pk.clone()],
                None,
                "alice",
                "test",
                false,
            )
            .unwrap()
        };

        let (sha1, sz1) = write_blob(data, b"pin-mod-1");
        let (sha2, sz2) = write_blob(data, b"pin-mod-2");

        // Publish rev 1 with freeze-defense pins (min_keys_revision = 5, min_client_revision = 3)
        let d1 = mk_draft("foggia", vec![mk_file("mods/a.jar", &sha1, sz1, None)]);
        let mut exp1 = export_unsigned_from_draft_with_history(&d1, data, base_url, "alice", false, None, None).unwrap();
        exp1.proposal.manifests[0].payload.min_keys_revision = Some(5);
        exp1.proposal.manifests[0].payload.min_client_revision = Some(3);
        let mb = serde_json::to_vec_pretty(&exp1.proposal.manifests[0].payload).unwrap();
        exp1.proposal.index_payload.packs[0]
            .variants
            .get_mut("full")
            .unwrap()
            .manifest_sha256 = Some(hex::encode(Sha256::digest(&mb)));
        sign_and_apply(exp1.proposal);

        let conn = open_versioning_db(data).unwrap();
        let c1_id = get_ref_commit(&conn, "foggia", "branch", "main").unwrap().unwrap();

        // Publish branch A as variant `beta`, then branch B as variant `beta`: A must lose `published_variant`!
        create_branch(&conn, data, "foggia", "br-a", Some("main"), "alice").unwrap();
        create_branch(&conn, data, "foggia", "br-b", Some("main"), "alice").unwrap();
        let d2 = mk_draft("foggia", vec![mk_file("mods/b.jar", &sha2, sz2, None)]);
        commit_draft_to_branch(&conn, data, "foggia", "br-b", &d2, "alice", "b mod", false, false).unwrap();

        let exp_a = export_unsigned_branch_as_variant(&conn, data, "foggia", "br-a", None, "beta", base_url, "alice", false, None).unwrap();
        sign_and_apply(exp_a.proposal);
        let exp_b = export_unsigned_branch_as_variant(&conn, data, "foggia", "br-b", None, "beta", base_url, "alice", false, None).unwrap();
        sign_and_apply(exp_b.proposal);

        let refs = list_pack_refs(&conn, data, "foggia").unwrap();
        let br_a = refs.branches.iter().find(|b| b.name == "br-a").unwrap();
        let br_b = refs.branches.iter().find(|b| b.name == "br-b").unwrap();
        assert_eq!(br_a.published_variant, None, "br-a must be cleared when br-b takes over variant 'beta'");
        assert_eq!(br_b.published_variant.as_deref(), Some("beta"));

        // Unpublish pack completely
        let unpub = crate::builder::export_unsigned_unpublish("foggia", data, base_url, "alice").unwrap();
        sign_and_apply(unpub.proposal);

        // Creating a branch directly off the unpublish tombstone must be rejected
        let err_br = create_branch(&conn, data, "foggia", "bad-from-tombstone", Some("main"), "alice").unwrap_err();
        assert!(err_br.contains("unpublish tombstone"), "{err_br}");

        // Restoring unpublished pack MUST preserve historical freeze-defense pins (5 and 3)
        let exp_rest = export_unsigned_restore(&conn, data, "foggia", &c1_id, base_url, "alice", false, None).unwrap();
        assert_eq!(exp_rest.proposal.manifests[0].payload.min_keys_revision, Some(5));
        assert_eq!(exp_rest.proposal.manifests[0].payload.min_client_revision, Some(3));

        // Re-publishing via branch-as-variant on unpublished pack MUST also preserve historical pins
        let exp_revar = export_unsigned_branch_as_variant(&conn, data, "foggia", "br-b", None, "beta", base_url, "alice", false, None).unwrap();
        assert_eq!(exp_revar.proposal.manifests[0].payload.min_keys_revision, Some(5));
        assert_eq!(exp_revar.proposal.manifests[0].payload.min_client_revision, Some(3));
    }

    #[test]
    fn explicit_local_files_url_checked_on_export_and_merge_rejects_empty_clean_and_gc_fails_closed_on_corrupt_draft() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path();
        let conn = open_versioning_db(data).unwrap();
        crate::builder::init_drafts_table(&conn).unwrap();

        let (sha_a, sz_a) = write_blob(data, b"exp-local-a");
        let (sha_b, sz_b) = write_blob(data, b"exp-local-b");
        let missing_sha = "f".repeat(64);
        let base_url = "https://packs.example.com";

        // 1) Explicit /files/<sha256> URL pointing to missing blob must fail on draft export & variant export
        let d_missing = mk_draft(
            "foggia",
            vec![mk_file(
                "mods/missing.jar",
                &missing_sha,
                123,
                Some(&format!("{base_url}/files/{missing_sha}")),
            )],
        );
        let err_exp = export_unsigned_from_draft_with_history(&d_missing, data, base_url, "alice", false, None, None)
            .unwrap_err();
        assert!(err_exp.contains("missing from server storage"), "{err_exp}");

        // Wrong size for an existing blob via explicit /files/<sha> URL must fail too
        let d_bad_sz = mk_draft(
            "foggia",
            vec![mk_file(
                "mods/a.jar",
                &sha_a,
                sz_a + 99,
                Some(&format!("{base_url}/files/{sha_a}")),
            )],
        );
        let err_sz = export_unsigned_from_draft_with_history(&d_bad_sz, data, base_url, "alice", false, None, None)
            .unwrap_err();
        assert!(err_sz.contains("size mismatch on disk"), "{err_sz}");
        commit_draft_to_branch(&conn, data, "foggia", "bad-sz", &d_bad_sz, "alice", "bad sz", true, false).unwrap();
        let err_vsz = export_unsigned_branch_as_variant(&conn, data, "foggia", "bad-sz", None, "beta", base_url, "alice", false, None)
            .unwrap_err();
        assert!(err_vsz.contains("size mismatch on disk"), "{err_vsz}");

        // 2) merge_into_branch must reject a merge producing 0 files in a variant with non-empty clean
        let mut d_base = mk_draft(
            "pack2",
            vec![
                mk_file("mods/a.jar", &sha_a, sz_a, None),
                mk_file("mods/b.jar", &sha_b, sz_b, None),
            ],
        );
        d_base.variants.insert("lite".into(), DraftVariant::default());
        commit_draft_to_branch(&conn, data, "pack2", "dev", &d_base, "alice", "base", true, false).unwrap();
        create_branch(&conn, data, "pack2", "side", Some("dev"), "alice").unwrap();

        // dev deletes a.jar (so full & lite both have [b.jar])
        let mut d_dev = d_base.clone();
        d_dev.files.retain(|f| f.path != "mods/a.jar");
        commit_draft_to_branch(&conn, data, "pack2", "dev", &d_dev, "alice", "drop a", false, false).unwrap();

        // side excludes b.jar in lite (so lite has [a.jar])
        let mut d_side = d_base.clone();
        d_side.variants.get_mut("lite").unwrap().exclude.push("mods/b.jar".into());
        commit_draft_to_branch(&conn, data, "pack2", "side", &d_side, "alice", "lite excludes b", false, false).unwrap();

        // Merging side into dev leaves lite with 0 files and clean=["mods"] -> MUST fail!
        let err_empty = merge_into_branch(&conn, data, "pack2", "side", "dev", "alice", None, MergeStrategy::Fail, false)
            .unwrap_err();
        assert!(err_empty.contains("has 0 files while \"clean\" is set"), "{err_empty}");

        // 3) compute_snapshot_diff detects variant-level clean changes even when files are identical
        let mut d_clean2 = d_base.clone();
        d_clean2.variants.get_mut("lite").unwrap().clean = Some(vec!["mods".into(), "config".into()]);
        let snap1 = PackSnapshot { schema: 1, draft: d_base, manifests: BTreeMap::new(), unpublished: false };
        let snap2 = PackSnapshot { schema: 1, draft: d_clean2, manifests: BTreeMap::new(), unpublished: false };
        let diff = compute_snapshot_diff(Some("c1"), Some(&snap1), "c2", &snap2);
        assert!(diff.has_changes, "variant clean change must mark diff.has_changes");
        assert!(diff.variants.iter().any(|v| v.variant == "lite" && v.status == "modified"));

        // 4) storage::collect_draft_referenced_blobs fails closed on corrupt pack_drafts JSON
        conn.execute(
            "INSERT INTO pack_drafts (name, config_json, updated_at, updated_by) VALUES ('corrupt', '{not-json', 1, 'alice')",
            [],
        )
        .unwrap();
        let err_gc = crate::storage::collect_draft_referenced_blobs(data).unwrap_err();
        assert!(err_gc.contains("failing closed"), "{err_gc}");
    }
}
