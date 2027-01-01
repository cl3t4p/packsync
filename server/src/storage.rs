use crate::crypto::SignedEnvelope;
use crate::validate::{SHA256_RE, is_valid_pack_name, is_valid_variant_name};
use rusqlite::{Connection, OpenFlags};

/// Private staging directory for unpublished draft and pre-commit push blobs (never served at `/files/*`).
pub const DRAFT_BLOBS_DIR: &str = "draft-blobs";
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

/// Exclusive POSIX flock guard on `data/.publish.lock`.
pub struct PublishLock {
    _file: File,
}

impl PublishLock {
    pub fn acquire(data_dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(data_dir)
            .map_err(|e| format!("create data dir {}: {e}", data_dir.display()))?;
        let lock_path = data_dir.join(".publish.lock");
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| format!("open lockfile {}: {e}", lock_path.display()))?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(format!(
                "failed to acquire lock {}: {}",
                lock_path.display(),
                io::Error::last_os_error()
            ));
        }
        Ok(Self { _file: file })
    }
}

pub fn fsync_dir(dir: &Path) -> Result<(), String> {
    let f = File::open(dir).map_err(|e| format!("open dir {} for fsync: {e}", dir.display()))?;
    f.sync_all()
        .map_err(|e| format!("fsync dir {}: {e}", dir.display()))
}

fn parent_dir_or_dot(dest: &Path) -> Result<&Path, String> {
    match dest.parent() {
        Some(p) if p.as_os_str().is_empty() => Ok(Path::new(".")),
        Some(p) => Ok(p),
        None => Err(format!("destination {} has no parent", dest.display())),
    }
}

pub fn atomic_write_bytes(dest: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = parent_dir_or_dot(dest)?;
    fs::create_dir_all(parent)
        .map_err(|e| format!("create dir {}: {e}", parent.display()))?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".tmp-")
        .tempfile_in(parent)
        .map_err(|e| format!("create temp file in {}: {e}", parent.display()))?;
    tmp.write_all(bytes)
        .and_then(|_| tmp.as_file().sync_all())
        .map_err(|e| format!("write/fsync temp for {}: {e}", dest.display()))?;
    tmp.persist(dest)
        .map_err(|e| format!("atomic rename to {}: {}", dest.display(), e.error))?;
    fsync_dir(parent)?;
    Ok(())
}

pub fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("create dir {}: {e}", dir.display()))?;
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    Ok(())
}

pub fn set_mode_0600(path: &Path) {
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

pub fn atomic_write_bytes_private(dest: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = parent_dir_or_dot(dest)?;
    fs::create_dir_all(parent)
        .map_err(|e| format!("create dir {}: {e}", parent.display()))?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".tmp-")
        .tempfile_in(parent)
        .map_err(|e| format!("create temp file in {}: {e}", parent.display()))?;
    let _ = tmp.as_file().set_permissions(fs::Permissions::from_mode(0o600));
    tmp.write_all(bytes)
        .and_then(|_| tmp.as_file().sync_all())
        .map_err(|e| format!("write/fsync temp for {}: {e}", dest.display()))?;
    tmp.persist(dest)
        .map_err(|e| format!("atomic rename to {}: {}", dest.display(), e.error))?;
    set_mode_0600(dest);
    fsync_dir(parent)?;
    Ok(())
}

pub fn atomic_write_json<T: Serialize>(dest: &Path, value: &T) -> Result<(), String> {
    let mut bytes = serde_json::to_vec_pretty(value)
        .map_err(|e| format!("serialize JSON for {}: {e}", dest.display()))?;
    bytes.push(b'\n');
    atomic_write_bytes(dest, &bytes)
}

pub fn atomic_write_json_private<T: Serialize>(dest: &Path, value: &T) -> Result<(), String> {
    let mut bytes = serde_json::to_vec_pretty(value)
        .map_err(|e| format!("serialize JSON for {}: {e}", dest.display()))?;
    bytes.push(b'\n');
    atomic_write_bytes_private(dest, &bytes)
}

pub fn sha256_file(path: &Path) -> Result<(String, u64), String> {
    let mut f = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        total += n as u64;
    }
    Ok((hex::encode(h.finalize()), total))
}

/// Streams `src` into `tmp_dir`, computes SHA-256 on the fly, fsyncs, and atomically renames into
/// `blobs_dir/<sha256>`. Deduplicates without overwriting existing blobs.
pub fn ingest_blob(src: &Path, blobs_dir: &Path, tmp_dir: &Path) -> Result<(String, u64), String> {
    fs::create_dir_all(blobs_dir)
        .map_err(|e| format!("create blobs dir {}: {e}", blobs_dir.display()))?;
    fs::create_dir_all(tmp_dir)
        .map_err(|e| format!("create tmp dir {}: {e}", tmp_dir.display()))?;

    let mut inp = File::open(src).map_err(|e| format!("open {}: {e}", src.display()))?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".blob-")
        .tempfile_in(tmp_dir)
        .map_err(|e| format!("create temp blob in {}: {e}", tmp_dir.display()))?;

    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        let n = inp
            .read(&mut buf)
            .map_err(|e| format!("read {}: {e}", src.display()))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        tmp.write_all(&buf[..n])
            .map_err(|e| format!("write temp blob: {e}"))?;
        size += n as u64;
    }
    tmp.as_file()
        .sync_all()
        .map_err(|e| format!("fsync temp blob: {e}"))?;

    let sha = hex::encode(h.finalize());
    let dest = blobs_dir.join(&sha);
    if dest.exists() {
        // Already exists; tempfile drops and deletes the temp file cleanly.
        drop(tmp);
    } else {
        // persist_noclobber avoids overwriting if another thread just finished the same blob
        match tmp.persist_noclobber(&dest) {
            Ok(_) => {
                fsync_dir(blobs_dir)?;
            }
            Err(e) if e.error.kind() == io::ErrorKind::AlreadyExists => {
                // Race with concurrent parallel writer of identical content; safe to ignore.
            }
            Err(e) => {
                return Err(format!("rename blob to {}: {}", dest.display(), e.error));
            }
        }
    }
    Ok((sha, size))
}

#[derive(Debug, Serialize)]
pub struct AuditLogEntry {
    pub timestamp: String,
    pub user: String,
    pub action: String,
    pub key_ids: Vec<String>,
    pub details: Value,
}

pub const MAX_AUDIT_LOG_BYTES: u64 = 10 * 1024 * 1024; // 10 MiB per active publish.log
pub const MAX_AUDIT_LOG_BACKUPS: usize = 5;

pub fn append_audit_log(data_dir: &Path, entry: &AuditLogEntry) -> Result<(), String> {
    append_audit_log_with_limit(data_dir, entry, MAX_AUDIT_LOG_BYTES, MAX_AUDIT_LOG_BACKUPS)
}

pub fn append_audit_log_with_limit(
    data_dir: &Path,
    entry: &AuditLogEntry,
    max_bytes: u64,
    max_backups: usize,
) -> Result<(), String> {
    fs::create_dir_all(data_dir)
        .map_err(|e| format!("create data dir {}: {e}", data_dir.display()))?;
    let lock_path = data_dir.join(".publish.log.lock");
    let lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open(&lock_path)
        .map_err(|e| format!("open audit lockfile {}: {e}", lock_path.display()))?;
    set_mode_0600(&lock_path);
    let rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX) };
    if rc != 0 {
        return Err(format!(
            "failed to acquire audit lock {}: {}",
            lock_path.display(),
            io::Error::last_os_error()
        ));
    }

    let path = data_dir.join("publish.log");
    let mut line = serde_json::to_string(entry).map_err(|e| format!("serialize audit log: {e}"))?;
    line.push('\n');

    if max_bytes > 0
        && let Ok(meta) = fs::symlink_metadata(&path)
        && meta.is_file()
        && meta.len() > 0
        && meta.len().saturating_add(line.len() as u64) > max_bytes
    {
        if max_backups == 0 {
            let _ = fs::remove_file(&path);
        } else {
            let oldest = data_dir.join(format!("publish.log.{max_backups}"));
            let _ = fs::remove_file(&oldest);
            for i in (1..max_backups).rev() {
                let src = data_dir.join(format!("publish.log.{i}"));
                let dst = data_dir.join(format!("publish.log.{}", i + 1));
                if src.is_file() {
                    let _ = fs::rename(&src, &dst);
                    set_mode_0600(&dst);
                }
            }
            let first = data_dir.join("publish.log.1");
            if fs::rename(&path, &first).is_ok() {
                set_mode_0600(&first);
            }
        }
        let _ = fsync_dir(data_dir);
    }

    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(&path)
        .map_err(|e| format!("open audit log {}: {e}", path.display()))?;
    set_mode_0600(&path);
    f.write_all(line.as_bytes())
        .and_then(|_| f.sync_all())
        .map_err(|e| format!("write audit log {}: {e}", path.display()))
}

pub fn current_user() -> String {
    std::env::var("SUDO_USER")
        .or_else(|_| std::env::var("USER"))
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| "unknown".to_string())
}

/// Helper to read inner JSON payload of either a signed envelope or legacy unsigned JSON.
pub fn decode_envelope_payload(path: &Path) -> Result<(SignedEnvelope, Value), String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let env: SignedEnvelope =
        serde_json::from_str(&raw).map_err(|e| format!("parse envelope {}: {e}", path.display()))?;
    let payload_bytes = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        &env.payload_b64,
    )
    .map_err(|e| format!("decode payload_b64 in {}: {e}", path.display()))?;
    let val: Value = serde_json::from_slice(&payload_bytes)
        .map_err(|e| format!("parse inner JSON in {}: {e}", path.display()))?;
    Ok((env, val))
}

/// Lists all published manifest paths `(pack, variant, path)` under `data/packs/`.
pub fn list_manifests(data_dir: &Path) -> Result<Vec<(String, String, PathBuf)>, String> {
    let packs_dir = data_dir.join("packs");
    if !packs_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for pentry in fs::read_dir(&packs_dir).map_err(|e| format!("read {}: {e}", packs_dir.display()))? {
        let pentry = pentry.map_err(|e| format!("read dir entry: {e}"))?;
        let ppath = pentry.path();
        if !ppath.is_dir() {
            continue;
        }
        let pack_name = pentry.file_name().to_string_lossy().into_owned();
        if !is_valid_pack_name(&pack_name) {
            continue;
        }
        for ventry in fs::read_dir(&ppath).map_err(|e| format!("read {}: {e}", ppath.display()))? {
            let ventry = ventry.map_err(|e| format!("read dir entry: {e}"))?;
            let vpath = ventry.path();
            if !vpath.is_dir() {
                continue;
            }
            let var_name = ventry.file_name().to_string_lossy().into_owned();
            if !is_valid_variant_name(&var_name) {
                continue;
            }
            let mf = vpath.join("manifest.json");
            if mf.is_file() {
                out.push((pack_name.clone(), var_name, mf));
            }
        }
    }
    out.sort();
    Ok(out)
}

pub const MIN_GC_GRACE_SECS: u64 = 3600;
pub const MAX_GC_GRACE_SECS: u64 = 10 * 365 * 86_400; // 10 years

fn parse_gc_grace(grace_secs: u64) -> Result<Duration, String> {
    if grace_secs < MIN_GC_GRACE_SECS {
        return Err(format!(
            "GC grace period must be at least {MIN_GC_GRACE_SECS} seconds (1 hour)"
        ));
    }
    if grace_secs > MAX_GC_GRACE_SECS {
        return Err(format!(
            "GC grace period exceeds maximum allowed ({MAX_GC_GRACE_SECS} seconds)"
        ));
    }
    let secs = i64::try_from(grace_secs)
        .map_err(|_| "GC grace period out of range".to_string())?;
    Duration::try_seconds(secs).ok_or_else(|| "GC grace period out of range".to_string())
}

/// Removes stale temporary files older than `max_age_secs` from `data/tmp/`.
pub fn cleanup_stale_tmp(data_dir: &Path, max_age_secs: u64) -> usize {
    let tmp_dir = data_dir.join("tmp");
    let Ok(rd) = fs::read_dir(&tmp_dir) else {
        return 0;
    };
    let now = std::time::SystemTime::now();
    let max_age = std::time::Duration::from_secs(max_age_secs);
    let mut removed = 0usize;
    for entry in rd.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let stale = meta
            .modified()
            .ok()
            .and_then(|m| now.duration_since(m).ok())
            .map(|age| age >= max_age)
            .unwrap_or(false);
        if stale && fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Collects all SHA-256 hashes referenced by saved Pack Builder drafts in `data/.packsync.db`.
pub fn collect_draft_referenced_blobs(data_dir: &Path) -> HashSet<String> {
    let mut refs = HashSet::new();
    let db_path = data_dir.join(".packsync.db");
    if !db_path.is_file() {
        return refs;
    }
    let Ok(conn) = Connection::open_with_flags(
        &db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) else {
        return refs;
    };
    let _ = conn.execute_batch("PRAGMA busy_timeout = 5000;");
    let Ok(mut stmt) = conn.prepare("SELECT config_json FROM pack_drafts") else {
        return refs;
    };
    let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) else {
        return refs;
    };
    for raw in rows.flatten() {
        let Ok(val) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        if let Some(files) = val.get("files").and_then(Value::as_array) {
            for f in files {
                if let Some(sha) = f.get("sha256").and_then(Value::as_str)
                    && SHA256_RE.is_match(sha)
                {
                    refs.insert(sha.to_string());
                }
            }
        }
        if let Some(vars) = val.get("variants").and_then(Value::as_object) {
            for v in vars.values() {
                if let Some(ovs) = v.get("overlays").and_then(Value::as_array) {
                    for ov in ovs {
                        if let Some(sha) = ov.get("sha256").and_then(Value::as_str)
                            && SHA256_RE.is_match(sha)
                        {
                            refs.insert(sha.to_string());
                        }
                    }
                }
            }
        }
    }
    refs
}


/// Computes total bytes of regular files directly inside `dir` (returns 0 if dir does not exist).
pub fn dir_total_bytes(dir: &Path) -> u64 {
    let Ok(rd) = fs::read_dir(dir) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in rd.flatten() {
        if let Ok(meta) = entry.metadata()
            && meta.is_file()
        {
            total = total.saturating_add(meta.len());
        }
    }
    total
}

/// Promotes a verified private draft/staged blob (`data/draft-blobs/<sha>`) into the public
/// content-addressed store (`data/blobs/<sha>`). Re-hashes the file before publishing to guarantee
/// integrity. Returns `Ok(true)` if a new public blob was created, `Ok(false)` if already public.
pub fn promote_draft_blob(data_dir: &Path, sha: &str) -> Result<bool, String> {
    if !SHA256_RE.is_match(sha) {
        return Err(format!("invalid sha256 '{sha}'"));
    }
    let blobs_dir = data_dir.join("blobs");
    let draft_dir = data_dir.join(DRAFT_BLOBS_DIR);
    fs::create_dir_all(&blobs_dir)
        .map_err(|e| format!("create blobs dir {}: {e}", blobs_dir.display()))?;
    let pub_path = blobs_dir.join(sha);
    let draft_path = draft_dir.join(sha);

    if pub_path.is_file() {
        if draft_path.is_file() {
            let _ = fs::remove_file(&draft_path);
        }
        return Ok(false);
    }
    if !draft_path.is_file() {
        return Err(format!("missing staged blob {sha}"));
    }
    let (actual, _) = sha256_file(&draft_path)?;
    if actual != sha {
        return Err(format!(
            "CORRUPT STAGED BLOB {sha}: actual sha256 is {actual}"
        ));
    }
    // Atomically move/hard-link into public blobs/
    let promoted = match fs::hard_link(&draft_path, &pub_path) {
        Ok(()) => {
            let _ = fs::remove_file(&draft_path);
            true
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&draft_path);
            false
        }
        Err(_) => {
            if pub_path.is_file() {
                let _ = fs::remove_file(&draft_path);
                false
            } else {
                fs::rename(&draft_path, &pub_path)
                    .map_err(|e| format!("promote staged blob {sha}: {e}"))?;
                true
            }
        }
    };
    if promoted {
        fsync_dir(&blobs_dir)?;
    }
    Ok(promoted)
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct GcState {
    #[serde(default)]
    first_unreferenced_at: BTreeMap<String, String>,
    #[serde(default)]
    first_unreferenced_draft_blobs: BTreeMap<String, String>,
}

#[derive(Debug, Serialize)]
pub struct VerifyReport {
    pub ok: bool,
    pub blobs_verified: usize,
    pub manifests_verified: usize,
    pub signatures_checked: bool,
    pub errors: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct GcReport {
    pub dry_run: bool,
    pub grace_secs: u64,
    pub deleted_blobs: Vec<String>,
    pub freed_bytes: u64,
    pub newly_marked: usize,
    pub waiting_in_grace: usize,
}

/// Garbage-collects blobs unreferenced by any manifest or saved draft for at least `grace_secs` (minimum 3600s).
pub fn run_gc(data_dir: &Path, grace_secs: u64, dry_run: bool) -> Result<(), String> {
    let rep = gc_data_report(data_dir, grace_secs, dry_run)?;
    if dry_run {
        println!(
            "GC dry-run: {} blob(s) eligible for deletion ({} bytes), {} newly unreferenced, {} within grace period",
            rep.deleted_blobs.len(),
            rep.freed_bytes,
            rep.newly_marked,
            rep.waiting_in_grace
        );
        for sha in &rep.deleted_blobs {
            println!("  would delete {sha}");
        }
    } else {
        println!(
            "GC complete: deleted {} blob(s) ({} bytes), {} newly unreferenced (grace {}s), {} still within grace period",
            rep.deleted_blobs.len(),
            rep.freed_bytes,
            rep.newly_marked,
            rep.grace_secs,
            rep.waiting_in_grace
        );
    }
    Ok(())
}

/// Verifies every blob hash on disk (public and staged draft blobs), every manifest's referenced local blobs, and all signatures.
pub fn run_verify(
    data_dir: &Path,
    pinned_root: Option<&Path>,
    insecure_dev: bool,
) -> Result<(), String> {
    let rep = verify_data_report_with_root(data_dir, pinned_root, None, insecure_dev)?;
    if rep.ok {
        println!(
            "VERIFY OK: {} blob(s), {} manifest(s){}",
            rep.blobs_verified,
            rep.manifests_verified,
            if rep.signatures_checked {
                ", all Ed25519 + ML-DSA-87 signatures valid"
            } else {
                " (signature verification skipped; initialize /client/keys.json and pass --root-keys to verify signatures)"
            }
        );
        Ok(())
    } else {
        for e in &rep.errors {
            eprintln!("  ERROR: {e}");
        }
        Err(format!("verification failed with {} error(s)", rep.errors.len()))
    }
}

pub fn verify_data_report_with_root(
    data_dir: &Path,
    pinned_root: Option<&Path>,
    expected_origin: Option<&str>,
    insecure_dev: bool,
) -> Result<VerifyReport, String> {
    let mut errors = Vec::new();
    let blobs_dir = data_dir.join("blobs");
    let mut blob_count = 0usize;
    let mut verified_blobs = HashSet::new();

    if blobs_dir.is_dir() {
        for entry in fs::read_dir(&blobs_dir).map_err(|e| format!("read {}: {e}", blobs_dir.display()))? {
            let entry = entry.map_err(|e| format!("read blob entry: {e}"))?;
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if !path.is_file() {
                continue;
            }
            if !SHA256_RE.is_match(&name) {
                errors.push(format!("unexpected non-sha256 file in blobs/: {name}"));
                continue;
            }
            match sha256_file(&path) {
                Ok((got, _)) => {
                    if got != name {
                        errors.push(format!("CORRUPT BLOB {name}: actual sha256 is {got}"));
                    } else {
                        blob_count += 1;
                        verified_blobs.insert(name);
                    }
                }
                Err(e) => errors.push(format!("cannot hash blob {name}: {e}")),
            }
        }
    }

    // Also verify integrity of private staged draft blobs if present
    let draft_blobs_dir = data_dir.join(DRAFT_BLOBS_DIR);
    if draft_blobs_dir.is_dir() {
        for entry in fs::read_dir(&draft_blobs_dir)
            .map_err(|e| format!("read {}: {e}", draft_blobs_dir.display()))?
        {
            let entry = entry.map_err(|e| format!("read draft blob entry: {e}"))?;
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if !path.is_file() {
                continue;
            }
            if !SHA256_RE.is_match(&name) {
                errors.push(format!("unexpected non-sha256 file in {DRAFT_BLOBS_DIR}/: {name}"));
                continue;
            }
            match sha256_file(&path) {
                Ok((got, _)) => {
                    if got != name {
                        errors.push(format!("CORRUPT DRAFT BLOB {name}: actual sha256 is {got}"));
                    }
                }
                Err(e) => errors.push(format!("cannot hash draft blob {name}: {e}")),
            }
        }
    }

    // Load verified dynamic keyset (if present) so `verify --root-keys` verifies manifests & index with role/pack scope
    let dynamic_keyset = crate::client_trust::load_verified_keyset_only(
        data_dir,
        pinned_root,
        expected_origin,
        true,
        insecure_dev,
    )
    .ok()
    .flatten();

    let mut parsed_index: Option<crate::publish::IndexPayload> = None;
    let index_path = data_dir.join("packs").join("index.json");
    if index_path.is_file() {
        match decode_envelope_payload(&index_path) {
            Ok((env, val)) => {
                if let Some(ref ks) = dynamic_keyset
                    && let Err(e) = ks.verify_index_envelope(&env, None)
                {
                    errors.push(format!("index.json signature INVALID (dynamic keys.json): {e}"));
                }
                match serde_json::from_value::<crate::publish::IndexPayload>(val) {
                    Ok(idx) => {
                        if let Some(ref exp_str) = idx.expires {
                            match DateTime::parse_from_rfc3339(exp_str) {
                                Ok(dt) if Utc::now() > dt.with_timezone(&Utc) => {
                                    errors.push(format!("index.json expired at {exp_str}"));
                                }
                                Err(e) => errors.push(format!("index.json invalid expires timestamp '{exp_str}': {e}")),
                                _ => {}
                            }
                        }
                        if let Some(ref expected_sha) = idx.installer_sha256 {
                            let inst_path = data_dir.join("packsync-installer.jar");
                            if !inst_path.is_file() {
                                errors.push(format!(
                                    "index.json declares installer_sha256 {expected_sha}, but packsync-installer.jar is missing"
                                ));
                            } else {
                                match sha256_file(&inst_path) {
                                    Ok((actual, _)) if !actual.eq_ignore_ascii_case(expected_sha) => {
                                        errors.push(format!(
                                            "CORRUPT packsync-installer.jar: expected {expected_sha}, actual {actual}"
                                        ));
                                    }
                                    Err(e) => errors.push(format!("cannot hash packsync-installer.jar: {e}")),
                                    _ => {}
                                }
                            }
                        }
                        parsed_index = Some(idx);
                    }
                    Err(e) => errors.push(format!("index.json payload malformed: {e}")),
                }
            }
            Err(e) => errors.push(format!("index.json invalid: {e}")),
        }
    }

    let manifests = list_manifests(data_dir)?;
    let mut manifest_meta: std::collections::HashMap<(String, String), (u64, usize, u64, String)> =
        std::collections::HashMap::new();
    for (pack, variant, mf) in &manifests {
        match decode_envelope_payload(mf) {
            Ok((env, val)) => {
                if let Some(ref ks) = dynamic_keyset
                    && let Err(e) = ks.verify_pack_manifest_envelope(&env, pack, None)
                {
                    errors.push(format!("{pack}/{variant} signature INVALID (dynamic keys.json): {e}"));
                }
                if val.get("pack").and_then(Value::as_str) != Some(pack.as_str())
                    || val.get("variant").and_then(Value::as_str) != Some(variant.as_str())
                {
                    errors.push(format!("{pack}/{variant} scope mismatch inside manifest"));
                }
                if let Some(exp_str) = val.get("expires").and_then(Value::as_str) {
                    match DateTime::parse_from_rfc3339(exp_str) {
                        Ok(dt) if Utc::now() > dt.with_timezone(&Utc) => {
                            errors.push(format!("{pack}/{variant} manifest expired at {exp_str}"));
                        }
                        Err(e) => errors.push(format!("{pack}/{variant} invalid expires timestamp '{exp_str}': {e}")),
                        _ => {}
                    }
                }
                let mut min_keys_rev = None;
                if let Some(v) = val.get("min_keys_revision")
                    && !v.is_null()
                {
                    match v.as_u64() {
                        Some(n) => min_keys_rev = Some(n),
                        None => errors.push(format!(
                            "{pack}/{variant} has non-integer min_keys_revision"
                        )),
                    }
                }
                let mut min_client_rev = None;
                if let Some(v) = val.get("min_client_revision")
                    && !v.is_null()
                {
                    match v.as_u64() {
                        Some(n) => min_client_rev = Some(n),
                        None => errors.push(format!(
                            "{pack}/{variant} has non-integer min_client_revision"
                        )),
                    }
                }
                if let Err(e) = crate::publish::validate_min_revisions(min_keys_rev, min_client_rev) {
                    errors.push(format!("{pack}/{variant} {e}"));
                }
                let inferred_base = parsed_index
                    .as_ref()
                    .and_then(|idx| crate::publish::infer_base_url_from_index(idx, pack, variant));
                let mut file_count = 0usize;
                let mut total_bytes = 0u64;
                if let Some(files) = val.get("files").and_then(Value::as_array) {
                    file_count = files.len();
                    let mut entry_paths: Vec<(&str, bool)> = Vec::with_capacity(files.len());
                    for item in files {
                        let sha = item.get("sha256").and_then(Value::as_str).unwrap_or("");
                        let url = item.get("url").and_then(Value::as_str).unwrap_or("");
                        total_bytes = total_bytes.saturating_add(item.get("size").and_then(Value::as_u64).unwrap_or(0));
                        match crate::publish::check_local_blob_url(
                            url,
                            sha,
                            inferred_base.as_deref(),
                            expected_origin,
                        ) {
                            Err(e) => {
                                errors.push(format!(
                                    "{pack}/{variant} local blob URL for '{}' {e}",
                                    item.get("path").and_then(Value::as_str).unwrap_or("<missing>")
                                ));
                            }
                            Ok(true) => {
                                if !verified_blobs.contains(sha) {
                                    errors.push(format!(
                                        "{pack}/{variant} references missing or corrupt local blob {sha}"
                                    ));
                                }
                            }
                            Ok(false) => {}
                        }
                        let path_opt = item.get("path").and_then(Value::as_str);
                        let dis_val = match item.get("disabled") {
                            None => Some(false),
                            Some(Value::Bool(b)) => Some(*b),
                            Some(_) => {
                                errors.push(format!(
                                    "{pack}/{variant} has non-boolean 'disabled' field for '{}'",
                                    path_opt.unwrap_or("<missing>")
                                ));
                                None
                            }
                        };
                        match (path_opt, dis_val) {
                            (Some(path), Some(dis)) => entry_paths.push((path, dis)),
                            (None, _) => errors.push(format!("{pack}/{variant} has file entry missing string 'path'")),
                            _ => {}
                        }
                    }
                    if let Err(e) = crate::validate::check_manifest_entry_paths(entry_paths) {
                        errors.push(format!("{pack}/{variant} invalid file paths: {e}"));
                    }
                }
                let rev = val.get("revision").and_then(Value::as_u64).unwrap_or(0);
                let payload_sha = base64::Engine::decode(
                    &base64::engine::general_purpose::STANDARD,
                    &env.payload_b64,
                )
                .map(|b| hex::encode(Sha256::digest(&b)))
                .unwrap_or_default();
                manifest_meta.insert((pack.clone(), variant.clone()), (rev, file_count, total_bytes, payload_sha));
            }
            Err(e) => errors.push(format!("{pack}/{variant} invalid: {e}")),
        }
    }

    if let Some(ref idx) = parsed_index {
        let packs_dir = data_dir.join("packs");
        for p in &idx.packs {
            for (vn, vi) in &p.variants {
                match manifest_meta.get(&(p.name.clone(), vn.clone())) {
                    None => {
                        errors.push(format!(
                            "index.json lists '{}/{vn}', but its manifest.json is missing on disk",
                            p.name
                        ));
                    }
                    Some((rev, fcount, fbytes, mf_sha)) => {
                        if *fcount != vi.files || *fbytes != vi.bytes {
                            errors.push(format!(
                                "index.json mismatch for '{}/{vn}': index declares {} files / {} bytes, manifest on disk has {fcount} files / {fbytes} bytes",
                                p.name, vi.files, vi.bytes
                            ));
                        }
                        if let Some(exp_rev) = vi.revision
                            && *rev != exp_rev
                        {
                            errors.push(format!(
                                "index.json revision mismatch for '{}/{vn}': index expects rev {exp_rev}, manifest on disk is rev {rev}",
                                p.name
                            ));
                        }
                        if let Some(ref exp_sha) = vi.manifest_sha256
                            && !mf_sha.eq_ignore_ascii_case(exp_sha)
                        {
                            errors.push(format!(
                                "index.json manifest_sha256 mismatch for '{}/{vn}': index expects {exp_sha}, disk manifest payload hashes to {mf_sha}",
                                p.name
                            ));
                        }
                    }
                }
                for (fname, expected_opt) in [
                    ("pack.mrpack", vi.mrpack_sha256.as_deref()),
                    ("prism.zip", vi.prism_sha256.as_deref()),
                ] {
                    if let Some(expected_sha) = expected_opt {
                        let apath = packs_dir.join(&p.name).join(vn).join(fname);
                        if !apath.is_file() {
                            errors.push(format!(
                                "index.json declares {fname} for '{}/{vn}' ({expected_sha}), but file is missing on disk",
                                p.name
                            ));
                        } else {
                            match sha256_file(&apath) {
                                Ok((actual, _)) if !actual.eq_ignore_ascii_case(expected_sha) => {
                                    errors.push(format!(
                                        "CORRUPT {}/{vn}/{fname}: expected {expected_sha}, actual {actual}",
                                        p.name
                                    ));
                                }
                                Err(e) => errors.push(format!("cannot hash {}/{vn}/{fname}: {e}", p.name)),
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
    }

    // Verify TUF-lite client trust chain (/client/root/*, keys.json, release.json, and core blob)
    let client_errs = crate::client_trust::verify_client_trust_on_disk(
        data_dir,
        pinned_root,
        expected_origin,
        insecure_dev,
    );
    errors.extend(client_errs);

    Ok(VerifyReport {
        ok: errors.is_empty(),
        blobs_verified: blob_count,
        manifests_verified: manifests.len(),
        signatures_checked: dynamic_keyset.is_some(),
        errors,
    })
}

pub fn gc_data_report(data_dir: &Path, grace_secs: u64, dry_run: bool) -> Result<GcReport, String> {
    let grace = parse_gc_grace(grace_secs)?;
    let _lock = PublishLock::acquire(data_dir)?;
    let blobs_dir = data_dir.join("blobs");
    let draft_blobs_dir = data_dir.join(DRAFT_BLOBS_DIR);
    if !blobs_dir.is_dir() && !draft_blobs_dir.is_dir() {
        return Ok(GcReport {
            dry_run,
            grace_secs,
            deleted_blobs: Vec::new(),
            freed_bytes: 0,
            newly_marked: 0,
            waiting_in_grace: 0,
        });
    }

    // Blobs referenced by published manifests OR active Pack Builder drafts must be retained.
    let mut manifest_refs: HashSet<String> = HashSet::new();
    for (_, _, mf) in list_manifests(data_dir)? {
        let (_, val) = decode_envelope_payload(&mf)?;
        if let Some(files) = val.get("files").and_then(Value::as_array) {
            for entry in files {
                if let Some(sha) = entry.get("sha256").and_then(Value::as_str) {
                    manifest_refs.insert(sha.to_string());
                }
            }
        }
    }
    let draft_refs = collect_draft_referenced_blobs(data_dir);
    let client_refs = crate::client_trust::collect_client_release_blobs(data_dir);
    manifest_refs.extend(client_refs);

    let state_path = data_dir.join(".gc-state.json");
    let mut state: GcState = if state_path.is_file() {
        let raw = fs::read_to_string(&state_path)
            .map_err(|e| format!("read {}: {e}", state_path.display()))?;
        serde_json::from_str(&raw).unwrap_or_default()
    } else {
        GcState::default()
    };

    let now = Utc::now();
    let mut present_blobs: HashSet<String> = HashSet::new();
    let mut to_delete_pub: Vec<(String, PathBuf, u64)> = Vec::new();
    let mut newly_marked = 0usize;
    let mut waiting = 0usize;

    if blobs_dir.is_dir() {
        for entry in fs::read_dir(&blobs_dir).map_err(|e| format!("read {}: {e}", blobs_dir.display()))? {
            let entry = entry.map_err(|e| format!("read blob entry: {e}"))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path();
            if !path.is_file() || !SHA256_RE.is_match(&name) {
                continue;
            }
            present_blobs.insert(name.clone());
            if manifest_refs.contains(&name) || draft_refs.contains(&name) {
                state.first_unreferenced_at.remove(&name);
                continue;
            }
            if let Some(ts_str) = state.first_unreferenced_at.get(&name)
                && let Ok(first_seen) = DateTime::parse_from_rfc3339(ts_str)
            {
                if now.signed_duration_since(first_seen.with_timezone(&Utc)) >= grace {
                    let sz = entry.metadata().map(|m| m.len()).unwrap_or(0);
                    to_delete_pub.push((name, path, sz));
                } else {
                    waiting += 1;
                }
            } else {
                state.first_unreferenced_at.insert(name, now.to_rfc3339());
                newly_marked += 1;
            }
        }
    }
    state
        .first_unreferenced_at
        .retain(|k, _| present_blobs.contains(k));

    // Also GC unreferenced private draft/staged blobs after the grace period
    let mut present_drafts: HashSet<String> = HashSet::new();
    let mut to_delete_draft: Vec<(String, PathBuf, u64)> = Vec::new();
    if draft_blobs_dir.is_dir() {
        for entry in fs::read_dir(&draft_blobs_dir)
            .map_err(|e| format!("read {}: {e}", draft_blobs_dir.display()))?
        {
            let entry = entry.map_err(|e| format!("read draft blob entry: {e}"))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path();
            if !path.is_file() || !SHA256_RE.is_match(&name) {
                continue;
            }
            present_drafts.insert(name.clone());
            // If already duplicated in public blobs/, it's redundant and safe to collect after grace (or immediately if unused)
            if draft_refs.contains(&name) && !present_blobs.contains(&name) {
                state.first_unreferenced_draft_blobs.remove(&name);
                continue;
            }
            if let Some(ts_str) = state.first_unreferenced_draft_blobs.get(&name)
                && let Ok(first_seen) = DateTime::parse_from_rfc3339(ts_str)
            {
                if now.signed_duration_since(first_seen.with_timezone(&Utc)) >= grace {
                    let sz = entry.metadata().map(|m| m.len()).unwrap_or(0);
                    to_delete_draft.push((name, path, sz));
                } else {
                    waiting += 1;
                }
            } else {
                state
                    .first_unreferenced_draft_blobs
                    .insert(name, now.to_rfc3339());
                newly_marked += 1;
            }
        }
    }
    state
        .first_unreferenced_draft_blobs
        .retain(|k, _| present_drafts.contains(k));

    let freed_bytes: u64 = to_delete_pub
        .iter()
        .chain(to_delete_draft.iter())
        .map(|(_, _, sz)| *sz)
        .sum();
    let mut deleted_blobs: Vec<String> = to_delete_pub.iter().map(|(s, _, _)| s.clone()).collect();
    deleted_blobs.extend(to_delete_draft.iter().map(|(s, _, _)| format!("{DRAFT_BLOBS_DIR}/{s}")));

    if !dry_run {
        for (sha, path, _) in &to_delete_pub {
            fs::remove_file(path).map_err(|e| format!("delete blob {}: {e}", path.display()))?;
            state.first_unreferenced_at.remove(sha);
        }
        if !to_delete_pub.is_empty() && blobs_dir.is_dir() {
            fsync_dir(&blobs_dir)?;
        }
        for (sha, path, _) in &to_delete_draft {
            fs::remove_file(path).map_err(|e| format!("delete draft blob {}: {e}", path.display()))?;
            state.first_unreferenced_draft_blobs.remove(sha);
        }
        if !to_delete_draft.is_empty() && draft_blobs_dir.is_dir() {
            fsync_dir(&draft_blobs_dir)?;
        }
        atomic_write_json_private(&state_path, &state)?;
        let _ = cleanup_stale_tmp(data_dir, MIN_GC_GRACE_SECS);
    }

    Ok(GcReport {
        dry_run,
        grace_secs,
        deleted_blobs,
        freed_bytes,
        newly_marked,
        waiting_in_grace: waiting,
    })
}


// =============================================================================
// Workstation Anti-Rollback Cache for Offline Signer / Remote CLI Commands
// =============================================================================

#[derive(Debug, Default, Serialize, Deserialize)]
struct KnownServerRevisions {
    #[serde(default)]
    index_revision: u64,
    #[serde(default)]
    manifests: BTreeMap<String, u64>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct KnownRevisionsFile {
    #[serde(default)]
    servers: BTreeMap<String, KnownServerRevisions>,
}

pub fn canonical_origin_key(raw_url: &str) -> Option<String> {
    let u = url::Url::parse(raw_url).ok()?;
    let scheme = u.scheme().to_ascii_lowercase();
    let host = u.host_str()?.to_ascii_lowercase();
    let port_part = match u.port() {
        Some(p) if !((scheme == "https" && p == 443) || (scheme == "http" && p == 80)) => {
            format!(":{p}")
        }
        _ => String::new(),
    };
    Some(format!("{scheme}://{host}{port_part}"))
}

fn known_revisions_path() -> Option<PathBuf> {
    if let Ok(override_path) = std::env::var("PACKSYNC_KNOWN_REVISIONS") {
        let trimmed = override_path.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.trim().is_empty()
    {
        return Some(PathBuf::from(xdg).join("packsync").join("known-revisions.json"));
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        return Some(
            PathBuf::from(home)
                .join(".config")
                .join("packsync")
                .join("known-revisions.json"),
        );
    }
    None
}

fn load_known_revisions(path: &Path) -> KnownRevisionsFile {
    fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn save_known_revisions(path: &Path, data: &KnownRevisionsFile) {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = ensure_private_dir(parent);
    }
    let _ = atomic_write_json_private(path, data);
}

pub fn known_index_revision(server_url: &str) -> u64 {
    let Some(origin) = canonical_origin_key(server_url) else {
        return 0;
    };
    let Some(path) = known_revisions_path() else {
        return 0;
    };
    let known = load_known_revisions(&path);
    known.servers.get(&origin).map(|s| s.index_revision).unwrap_or(0)
}

pub fn known_manifest_revision(server_url: &str, pack: &str, variant: &str) -> u64 {
    let Some(origin) = canonical_origin_key(server_url) else {
        return 0;
    };
    let Some(path) = known_revisions_path() else {
        return 0;
    };
    let scope = format!("{pack}/{variant}");
    let known = load_known_revisions(&path);
    known
        .servers
        .get(&origin)
        .and_then(|s| s.manifests.get(&scope))
        .copied()
        .unwrap_or(0)
}

pub fn check_known_index_revision(server_url: &str, rev: u64) -> Result<(), String> {
    let Some(origin) = canonical_origin_key(server_url) else {
        return Ok(());
    };
    let Some(path) = known_revisions_path() else {
        return Ok(());
    };
    let known = load_known_revisions(&path);
    if let Some(s) = known.servers.get(&origin)
        && rev < s.index_revision
    {
        return Err(format!(
            "ROLLBACK DETECTED for {origin} packs/index.json: server offered revision {rev},              but this workstation previously verified revision {}",
            s.index_revision
        ));
    }
    Ok(())
}

/// Records a cryptographically verified, non-rolled-back `index.json` revision and prunes
/// manifest high-water marks for packs/variants that are cryptographically confirmed absent
/// from that signed index (so legitimate unpublish + re-publish does not trigger false rollbacks).
pub fn record_known_index_state(
    server_url: &str,
    rev: u64,
    active_scopes: &HashSet<String>,
) {
    let Some(origin) = canonical_origin_key(server_url) else {
        return;
    };
    let Some(path) = known_revisions_path() else {
        return;
    };
    let mut known = load_known_revisions(&path);
    let entry = known.servers.entry(origin).or_default();
    if rev < entry.index_revision {
        return;
    }
    let before_len = entry.manifests.len();
    entry.manifests.retain(|scope, _| active_scopes.contains(scope));
    if rev > entry.index_revision || entry.manifests.len() != before_len {
        entry.index_revision = rev;
        save_known_revisions(&path, &known);
    }
}

pub fn check_known_manifest_revision(
    server_url: &str,
    pack: &str,
    variant: &str,
    rev: u64,
) -> Result<(), String> {
    let Some(origin) = canonical_origin_key(server_url) else {
        return Ok(());
    };
    let Some(path) = known_revisions_path() else {
        return Ok(());
    };
    let scope = format!("{pack}/{variant}");
    let known = load_known_revisions(&path);
    if let Some(s) = known.servers.get(&origin)
        && let Some(&prev) = s.manifests.get(&scope)
        && rev < prev
    {
        return Err(format!(
            "ROLLBACK DETECTED for {origin} {scope}: server offered revision {rev},              but this workstation previously verified revision {prev}"
        ));
    }
    Ok(())
}

pub fn record_known_manifest_revision(server_url: &str, pack: &str, variant: &str, rev: u64) {
    let Some(origin) = canonical_origin_key(server_url) else {
        return;
    };
    let Some(path) = known_revisions_path() else {
        return;
    };
    let scope = format!("{pack}/{variant}");
    let mut known = load_known_revisions(&path);
    let entry = known.servers.entry(origin).or_default();
    let prev = entry.manifests.get(&scope).copied().unwrap_or(0);
    if rev > prev {
        entry.manifests.insert(scope, rev);
        save_known_revisions(&path, &known);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gc_grace_rejects_underflow_and_overflow() {
        assert!(parse_gc_grace(0).is_err());
        assert!(parse_gc_grace(3599).is_err());
        assert!(parse_gc_grace(3600).is_ok());
        assert!(parse_gc_grace(86400).is_ok());
        assert!(parse_gc_grace(u64::MAX).is_err());
        assert!(parse_gc_grace((i64::MAX as u64) + 1).is_err());
        assert!(parse_gc_grace(10_000_000_000_000_000).is_err());
    }

    #[test]
    fn verify_detects_tampered_installer_jar() {
        let dir = tempfile::tempdir().unwrap();
        let kp = crate::crypto::HybridKeyPair::generate(Some("vtest".into())).unwrap();
        let _pk = kp.to_public().unwrap();

        let good_jar = b"good-installer-jar-bytes";
        let good_sha = hex::encode(Sha256::digest(good_jar));
        fs::write(dir.path().join("packsync-installer.jar"), good_jar).unwrap();

        let idx = crate::publish::IndexPayload {
            schema: 2,
            revision: 1,
            generated: Utc::now().to_rfc3339(),
            expires: None,
            installer: Some("https://packs.example.com/packsync-installer.jar".into()),
            installer_sha256: Some(good_sha),
            packs: vec![],
        };
        let env = crate::crypto::sign_envelope(
            &serde_json::to_vec_pretty(&idx).unwrap(),
            crate::crypto::CTX_INDEX,
            &[&kp],
        )
        .unwrap();
        atomic_write_json(&dir.path().join("packs/index.json"), &env).unwrap();

        let ok_rep = verify_data_report_with_root(dir.path(), None, None, true).unwrap();
        assert!(ok_rep.ok, "expected ok, got: {:?}", ok_rep.errors);

        // Tamper with packsync-installer.jar on disk
        fs::write(dir.path().join("packsync-installer.jar"), b"trojanized-jar").unwrap();
        let bad_rep = verify_data_report_with_root(dir.path(), None, None, true).unwrap();
        assert!(!bad_rep.ok, "expected verify to fail on tampered installer jar");
        assert!(
            bad_rep.errors.iter().any(|e| e.contains("CORRUPT packsync-installer.jar")),
            "got: {:?}",
            bad_rep.errors
        );
    }

    #[test]
    fn audit_log_rotates_and_preserves_0600() {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..8 {
            append_audit_log_with_limit(
                dir.path(),
                &AuditLogEntry {
                    timestamp: format!("2026-12-29T00:00:0{i}Z"),
                    user: "alice".into(),
                    action: "test-rotate".into(),
                    key_ids: vec![],
                    details: serde_json::json!({ "seq": i, "pad": "x".repeat(120) }),
                },
                260,
                3,
            )
            .unwrap();
        }
        assert!(dir.path().join("publish.log").is_file());
        assert!(dir.path().join("publish.log.1").is_file());
        assert!(dir.path().join("publish.log.2").is_file());
        assert!(dir.path().join("publish.log.3").is_file());
        assert!(!dir.path().join("publish.log.4").exists());
        let mode = fs::metadata(dir.path().join("publish.log")).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let mode1 = fs::metadata(dir.path().join("publish.log.1")).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode1, 0o600);
    }

    #[test]
    fn parent_dir_or_dot_handles_bare_filename() {
        assert_eq!(parent_dir_or_dot(Path::new("key.pub.json")).unwrap(), Path::new("."));
        assert_eq!(parent_dir_or_dot(Path::new("./key.pub.json")).unwrap(), Path::new("."));
        assert_eq!(parent_dir_or_dot(Path::new("dir/key.pub.json")).unwrap(), Path::new("dir"));
        assert!(parent_dir_or_dot(Path::new("/")).is_err());
    }

    #[test]
    fn verify_detects_disabled_collision_and_zero_min_client_revision() {
        let dir = tempfile::tempdir().unwrap();
        let kp = crate::crypto::HybridKeyPair::generate(Some("t".into())).unwrap();
        let base_url = "https://packs.example.com";
        let blob_bytes = b"mod-jar";
        let sha = hex::encode(Sha256::digest(blob_bytes));
        fs::create_dir_all(dir.path().join("blobs")).unwrap();
        fs::write(dir.path().join("blobs").join(&sha), blob_bytes).unwrap();

        let bad_mf = serde_json::json!({
            "schema": 2,
            "pack": "demo",
            "variant": "lite",
            "revision": 1,
            "generated": "2026-01-01T00:00:00Z",
            "files": [
                {
                    "path": "mods/iris.jar",
                    "sha256": sha,
                    "size": blob_bytes.len(),
                    "url": format!("{base_url}/files/{sha}"),
                    "disabled": true
                },
                {
                    "path": "mods/iris.jar.disabled",
                    "sha256": sha,
                    "size": blob_bytes.len(),
                    "url": format!("{base_url}/files/{sha}")
                }
            ],
            "clean": ["mods"],
            "min_client_revision": 0
        });
        let mf_bytes = serde_json::to_vec_pretty(&bad_mf).unwrap();
        let mf_env = crate::crypto::sign_envelope(&mf_bytes, crate::crypto::CTX_MANIFEST, &[&kp]).unwrap();
        atomic_write_json(&dir.path().join("packs/demo/lite/manifest.json"), &mf_env).unwrap();

        let rep = verify_data_report_with_root(dir.path(), None, None, true).unwrap();
        assert!(!rep.ok, "expected verify to fail");
        assert!(
            rep.errors.iter().any(|e| e.contains("min_client_revision")),
            "expected min_client_revision error, got: {:?}",
            rep.errors
        );
        assert!(
            rep.errors.iter().any(|e| e.contains("invalid file paths") && e.contains("collides")),
            "expected disabled collision error, got: {:?}",
            rep.errors
        );

        // Also ensure `"disabled": null` is flagged (ManifestFileEntry serde rejects null for bool)
        let null_dis_mf = serde_json::json!({
            "schema": 2,
            "pack": "demo",
            "variant": "full",
            "revision": 1,
            "generated": "2026-01-01T00:00:00Z",
            "files": [
                {
                    "path": "mods/core.jar",
                    "sha256": sha,
                    "size": blob_bytes.len(),
                    "url": format!("{base_url}/files/{sha}"),
                    "disabled": null
                }
            ],
            "clean": ["mods"]
        });
        let null_env = crate::crypto::sign_envelope(
            &serde_json::to_vec_pretty(&null_dis_mf).unwrap(),
            crate::crypto::CTX_MANIFEST,
            &[&kp],
        )
        .unwrap();
        atomic_write_json(&dir.path().join("packs/demo/full/manifest.json"), &null_env).unwrap();
        let rep2 = verify_data_report_with_root(dir.path(), None, None, true).unwrap();
        assert!(
            rep2.errors.iter().any(|e| e.contains("demo/full") && e.contains("non-boolean 'disabled'")),
            "expected non-boolean disabled error for null, got: {:?}",
            rep2.errors
        );
    }

    #[test]
    fn verify_allows_external_files_sha_url_while_still_catching_missing_local_blob() {
        let dir = tempfile::tempdir().unwrap();
        let kp = crate::crypto::HybridKeyPair::generate(Some("t".into())).unwrap();
        let base_url = "https://packs.example.com";
        let local_bytes = b"local-mod-jar";
        let local_sha = hex::encode(Sha256::digest(local_bytes));
        let ext_sha = "e".repeat(64);
        fs::create_dir_all(dir.path().join("blobs")).unwrap();
        fs::write(dir.path().join("blobs").join(&local_sha), local_bytes).unwrap();

        let mf = serde_json::json!({
            "schema": 2,
            "pack": "demo",
            "variant": "lite",
            "revision": 1,
            "generated": "2026-01-01T00:00:00Z",
            "files": [
                {
                    "path": "mods/local.jar",
                    "sha256": local_sha,
                    "size": local_bytes.len(),
                    "url": format!("{base_url}/files/{local_sha}")
                },
                {
                    "path": "mods/ext-mirror.jar",
                    "sha256": ext_sha,
                    "size": 123,
                    "url": format!("https://mirror.example.com/files/{ext_sha}"),
                    "disabled": true
                }
            ],
            "clean": ["mods"]
        });
        let mf_bytes = serde_json::to_vec_pretty(&mf).unwrap();
        let mf_sha = hex::encode(Sha256::digest(&mf_bytes));
        let mf_env = crate::crypto::sign_envelope(&mf_bytes, crate::crypto::CTX_MANIFEST, &[&kp]).unwrap();
        atomic_write_json(&dir.path().join("packs/demo/lite/manifest.json"), &mf_env).unwrap();

        let idx = serde_json::json!({
            "schema": 2,
            "revision": 1,
            "generated": "2026-01-01T00:00:00Z",
            "packs": [{
                "name": "demo",
                "variants": {
                    "lite": {
                        "url": format!("{base_url}/packs/demo/lite/manifest.json"),
                        "files": 2,
                        "bytes": local_bytes.len() + 123,
                        "revision": 1,
                        "manifest_sha256": mf_sha
                    }
                }
            }]
        });
        let idx_bytes = serde_json::to_vec_pretty(&idx).unwrap();
        let idx_env = crate::crypto::sign_envelope(&idx_bytes, crate::crypto::CTX_INDEX, &[&kp]).unwrap();
        atomic_write_json(&dir.path().join("packs/index.json"), &idx_env).unwrap();

        let rep = verify_data_report_with_root(dir.path(), None, None, true).unwrap();
        assert!(rep.ok, "external /files/<sha> mirror URL must not fail verify: {:?}", rep.errors);

        // Deleting the true local blob must still be detected, while external mirror remains accepted
        fs::remove_file(dir.path().join("blobs").join(&local_sha)).unwrap();
        let rep2 = verify_data_report_with_root(dir.path(), None, None, true).unwrap();
        assert!(!rep2.ok);
        assert!(
            rep2.errors.iter().any(|e| e.contains(&local_sha)),
            "expected missing local blob error for {local_sha}, got: {:?}",
            rep2.errors
        );
        assert!(
            !rep2.errors.iter().any(|e| e.contains(&ext_sha)),
            "must not flag external mirror URL {ext_sha} as local blob: {:?}",
            rep2.errors
        );
    }

    #[test]
    fn verify_uses_expected_origin_fallback_when_index_missing_and_normalizes_host_case() {
        let dir = tempfile::tempdir().unwrap();
        let kp = crate::crypto::HybridKeyPair::generate(Some("t".into())).unwrap();
        let local_bytes = b"local-mod";
        let local_sha = hex::encode(Sha256::digest(local_bytes));
        let ext_sha = "f".repeat(64);
        fs::create_dir_all(dir.path().join("blobs")).unwrap();
        fs::write(dir.path().join("blobs").join(&local_sha), local_bytes).unwrap();

        // No packs/index.json on disk; verify must fall back to expected_origin so external
        // `/files/<sha>` mirrors are not flagged as missing local blobs while local blobs are checked.
        let mf = serde_json::json!({
            "schema": 2,
            "pack": "demo",
            "variant": "lite",
            "revision": 1,
            "generated": "2026-01-01T00:00:00Z",
            "files": [
                {
                    "path": "mods/local.jar",
                    "sha256": local_sha,
                    "size": local_bytes.len(),
                    "url": format!("https://PACKS.EXAMPLE.COM:443/files/{local_sha}")
                },
                {
                    "path": "mods/ext.jar",
                    "sha256": ext_sha,
                    "size": 99,
                    "url": format!("https://mirror.example.com/files/{ext_sha}"),
                    "disabled": true
                }
            ],
            "clean": ["mods"]
        });
        let mf_env = crate::crypto::sign_envelope(
            &serde_json::to_vec_pretty(&mf).unwrap(),
            crate::crypto::CTX_MANIFEST,
            &[&kp],
        )
        .unwrap();
        atomic_write_json(&dir.path().join("packs/demo/lite/manifest.json"), &mf_env).unwrap();

        let rep = verify_data_report_with_root(
            dir.path(),
            None,
            Some("https://packs.example.com"),
            true,
        )
        .unwrap();
        assert!(
            rep.ok,
            "external /files/<sha> mirror should be allowed via expected_origin fallback: {:?}",
            rep.errors
        );

        fs::remove_file(dir.path().join("blobs").join(&local_sha)).unwrap();
        let rep2 = verify_data_report_with_root(
            dir.path(),
            None,
            Some("https://packs.example.com"),
            true,
        )
        .unwrap();
        assert!(!rep2.ok);
        assert!(
            rep2.errors.iter().any(|e| e.contains(&local_sha)),
            "missing local blob with uppercase host/:443 must still be caught: {:?}",
            rep2.errors
        );
        assert!(
            !rep2.errors.iter().any(|e| e.contains(&ext_sha)),
            "external mirror must not be flagged as local blob: {:?}",
            rep2.errors
        );
    }

    #[test]
    fn verify_detects_mismatched_local_blob_url_sha_with_index_and_origin_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let kp = crate::crypto::HybridKeyPair::generate(Some("t".into())).unwrap();
        let base_url = "https://packs.example.com";
        let bytes_a = b"mod-a";
        let bytes_b = b"mod-b";
        let sha_a = hex::encode(Sha256::digest(bytes_a));
        let sha_b = hex::encode(Sha256::digest(bytes_b));
        fs::create_dir_all(dir.path().join("blobs")).unwrap();
        fs::write(dir.path().join("blobs").join(&sha_a), bytes_a).unwrap();
        fs::write(dir.path().join("blobs").join(&sha_b), bytes_b).unwrap();

        // Manifest declares sha_a, but URL points to local /files/<sha_b>
        let mf = serde_json::json!({
            "schema": 2,
            "pack": "demo",
            "variant": "lite",
            "revision": 1,
            "generated": "2026-01-01T00:00:00Z",
            "files": [{
                "path": "mods/broken.jar",
                "sha256": sha_a,
                "size": bytes_a.len(),
                "url": format!("{base_url}/files/{sha_b}"),
                "disabled": true
            }],
            "clean": ["mods"]
        });
        let mf_bytes = serde_json::to_vec_pretty(&mf).unwrap();
        let mf_sha = hex::encode(Sha256::digest(&mf_bytes));
        let mf_env = crate::crypto::sign_envelope(&mf_bytes, crate::crypto::CTX_MANIFEST, &[&kp]).unwrap();
        atomic_write_json(&dir.path().join("packs/demo/lite/manifest.json"), &mf_env).unwrap();

        // 1) Without index.json, expected_origin fallback must catch the mismatched local /files/<sha_b>
        let rep_no_idx = verify_data_report_with_root(dir.path(), None, Some(base_url), true).unwrap();
        assert!(!rep_no_idx.ok);
        assert!(
            rep_no_idx.errors.iter().any(|e| e.contains("references sha256") && e.contains(&sha_b) && e.contains(&sha_a)),
            "expected mismatched local blob URL sha error via expected_origin, got: {:?}",
            rep_no_idx.errors
        );

        // 2) With index.json present, inferred base URL must also catch it
        let idx = serde_json::json!({
            "schema": 2,
            "revision": 1,
            "generated": "2026-01-01T00:00:00Z",
            "packs": [{
                "name": "demo",
                "variants": {
                    "lite": {
                        "url": format!("{base_url}/packs/demo/lite/manifest.json"),
                        "files": 1,
                        "bytes": bytes_a.len(),
                        "revision": 1,
                        "manifest_sha256": mf_sha
                    }
                }
            }]
        });
        let idx_env = crate::crypto::sign_envelope(&serde_json::to_vec_pretty(&idx).unwrap(), crate::crypto::CTX_INDEX, &[&kp]).unwrap();
        atomic_write_json(&dir.path().join("packs/index.json"), &idx_env).unwrap();

        let rep_with_idx = verify_data_report_with_root(dir.path(), None, None, true).unwrap();
        assert!(!rep_with_idx.ok);
        assert!(
            rep_with_idx.errors.iter().any(|e| e.contains("references sha256") && e.contains(&sha_b) && e.contains(&sha_a)),
            "expected mismatched local blob URL sha error via index.json, got: {:?}",
            rep_with_idx.errors
        );
    }

    #[test]
    fn verify_rejects_local_blob_url_with_query_or_fragment() {
        let dir = tempfile::tempdir().unwrap();
        let kp = crate::crypto::HybridKeyPair::generate(Some("op".into())).unwrap();
        let base_url = "https://packs.example.com";
        let bytes_a = b"mod-a";
        let sha_a = hex::encode(Sha256::digest(bytes_a));
        let ext_sha = "e".repeat(64);
        fs::create_dir_all(dir.path().join("blobs")).unwrap();
        fs::write(dir.path().join("blobs").join(&sha_a), bytes_a).unwrap();

        let mf = serde_json::json!({
            "schema": 2,
            "pack": "demo",
            "variant": "lite",
            "revision": 1,
            "generated": "2026-01-01T00:00:00Z",
            "files": [
                {
                    "path": "mods/query.jar",
                    "sha256": sha_a,
                    "size": bytes_a.len(),
                    "url": format!("{base_url}/files/{sha_a}?v=1"),
                    "disabled": true
                },
                {
                    "path": "mods/frag.jar",
                    "sha256": sha_a,
                    "size": bytes_a.len(),
                    "url": format!("{base_url}/files/{sha_a}#frag"),
                    "disabled": false
                },
                {
                    "path": "mods/ext.jar",
                    "sha256": ext_sha,
                    "size": 10,
                    "url": format!("https://mirror.example.org/files/{ext_sha}?token=ok"),
                    "disabled": false
                }
            ],
            "clean": ["mods"]
        });
        let mf_bytes = serde_json::to_vec_pretty(&mf).unwrap();
        let mf_sha = hex::encode(Sha256::digest(&mf_bytes));
        let mf_env = crate::crypto::sign_envelope(&mf_bytes, crate::crypto::CTX_MANIFEST, &[&kp]).unwrap();
        atomic_write_json(&dir.path().join("packs/demo/lite/manifest.json"), &mf_env).unwrap();

        // Without index.json (via expected_origin fallback)
        let rep_origin = verify_data_report_with_root(dir.path(), None, Some(base_url), true).unwrap();
        assert!(!rep_origin.ok);
        assert!(
            rep_origin.errors.iter().any(|e| e.contains("mods/query.jar") && e.contains("query parameters or fragments")),
            "expected query rejection via expected_origin, got: {:?}",
            rep_origin.errors
        );
        assert!(
            rep_origin.errors.iter().any(|e| e.contains("mods/frag.jar") && e.contains("query parameters or fragments")),
            "expected fragment rejection via expected_origin, got: {:?}",
            rep_origin.errors
        );
        assert!(
            !rep_origin.errors.iter().any(|e| e.contains("mods/ext.jar")),
            "external mirror URL with query param must remain allowed: {:?}",
            rep_origin.errors
        );

        // With index.json present
        let idx = serde_json::json!({
            "schema": 2,
            "revision": 1,
            "generated": "2026-01-01T00:00:00Z",
            "packs": [{
                "name": "demo",
                "variants": {
                    "lite": {
                        "url": format!("{base_url}/packs/demo/lite/manifest.json"),
                        "files": 3,
                        "bytes": bytes_a.len() * 2 + 10,
                        "revision": 1,
                        "manifest_sha256": mf_sha
                    }
                }
            }]
        });
        let idx_env = crate::crypto::sign_envelope(&serde_json::to_vec_pretty(&idx).unwrap(), crate::crypto::CTX_INDEX, &[&kp]).unwrap();
        atomic_write_json(&dir.path().join("packs/index.json"), &idx_env).unwrap();

        let rep_idx = verify_data_report_with_root(dir.path(), None, None, true).unwrap();
        assert!(!rep_idx.ok);
        assert!(
            rep_idx.errors.iter().any(|e| e.contains("mods/query.jar") && e.contains("query parameters or fragments")),
            "expected query rejection via index.json, got: {:?}",
            rep_idx.errors
        );
        assert!(
            rep_idx.errors.iter().any(|e| e.contains("mods/frag.jar") && e.contains("query parameters or fragments")),
            "expected fragment rejection via index.json, got: {:?}",
            rep_idx.errors
        );
        assert!(
            !rep_idx.errors.iter().any(|e| e.contains("mods/ext.jar")),
            "external mirror URL with query param must remain allowed: {:?}",
            rep_idx.errors
        );
    }
}
