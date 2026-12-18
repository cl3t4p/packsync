use crate::crypto::{CTX_INDEX, CTX_MANIFEST, HybridPublicKey, SignedEnvelope, verify_envelope};
use crate::validate::{PACK_RE, SHA256_RE, VARIANT_RE};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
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

pub fn atomic_write_bytes(dest: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = dest
        .parent()
        .ok_or_else(|| format!("destination {} has no parent", dest.display()))?;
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

pub fn atomic_write_json<T: Serialize>(dest: &Path, value: &T) -> Result<(), String> {
    let mut bytes = serde_json::to_vec_pretty(value)
        .map_err(|e| format!("serialize JSON for {}: {e}", dest.display()))?;
    bytes.push(b'\n');
    atomic_write_bytes(dest, &bytes)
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

pub fn append_audit_log(data_dir: &Path, entry: &AuditLogEntry) -> Result<(), String> {
    let path = data_dir.join("publish.log");
    let mut line = serde_json::to_string(entry).map_err(|e| format!("serialize audit log: {e}"))?;
    line.push('\n');
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| format!("open audit log {}: {e}", path.display()))?;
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
        if !PACK_RE.is_match(&pack_name) {
            continue;
        }
        for ventry in fs::read_dir(&ppath).map_err(|e| format!("read {}: {e}", ppath.display()))? {
            let ventry = ventry.map_err(|e| format!("read dir entry: {e}"))?;
            let vpath = ventry.path();
            if !vpath.is_dir() {
                continue;
            }
            let var_name = ventry.file_name().to_string_lossy().into_owned();
            if !VARIANT_RE.is_match(&var_name) {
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

#[derive(Debug, Default, Serialize, Deserialize)]
struct GcState {
    first_unreferenced_at: BTreeMap<String, String>,
}

/// Garbage-collects blobs unreferenced by any manifest for at least `grace_secs` (minimum 3600s).
pub fn run_gc(data_dir: &Path, grace_secs: u64, dry_run: bool) -> Result<(), String> {
    let grace = parse_gc_grace(grace_secs)?;
    let _lock = PublishLock::acquire(data_dir)?;
    let blobs_dir = data_dir.join("blobs");
    if !blobs_dir.is_dir() {
        println!("No blobs directory at {}; nothing to collect.", blobs_dir.display());
        return Ok(());
    }

    // Collect all referenced hashes across all current manifests
    let mut referenced: HashSet<String> = HashSet::new();
    for (_, _, mf) in list_manifests(data_dir)? {
        let (_, val) = decode_envelope_payload(&mf)?;
        if let Some(files) = val.get("files").and_then(Value::as_array) {
            for entry in files {
                if let Some(sha) = entry.get("sha256").and_then(Value::as_str) {
                    referenced.insert(sha.to_string());
                }
            }
        }
    }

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
    let mut to_delete: Vec<(String, PathBuf, u64)> = Vec::new();
    let mut newly_marked = 0usize;
    let mut waiting = 0usize;

    for entry in fs::read_dir(&blobs_dir).map_err(|e| format!("read {}: {e}", blobs_dir.display()))? {
        let entry = entry.map_err(|e| format!("read blob entry: {e}"))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();
        if !path.is_file() || !SHA256_RE.is_match(&name) {
            continue;
        }
        present_blobs.insert(name.clone());
        if referenced.contains(&name) {
            state.first_unreferenced_at.remove(&name);
            continue;
        }
        if let Some(ts_str) = state.first_unreferenced_at.get(&name)
            && let Ok(first_seen) = DateTime::parse_from_rfc3339(ts_str)
        {
            if now.signed_duration_since(first_seen.with_timezone(&Utc)) >= grace {
                let sz = entry.metadata().map(|m| m.len()).unwrap_or(0);
                to_delete.push((name, path, sz));
            } else {
                waiting += 1;
            }
        } else {
            state
                .first_unreferenced_at
                .insert(name, now.to_rfc3339());
            newly_marked += 1;
        }
    }

    // Drop entries for blobs no longer on disk
    state
        .first_unreferenced_at
        .retain(|k, _| present_blobs.contains(k));

    let total_bytes: u64 = to_delete.iter().map(|(_, _, sz)| *sz).sum();
    if dry_run {
        println!(
            "GC dry-run: {} blob(s) eligible for deletion ({} bytes), {} newly unreferenced, {} within grace period",
            to_delete.len(),
            total_bytes,
            newly_marked,
            waiting
        );
        for (sha, _, sz) in &to_delete {
            println!("  would delete {sha} ({sz} bytes)");
        }
        return Ok(());
    }

    for (sha, path, _) in &to_delete {
        fs::remove_file(path).map_err(|e| format!("delete blob {}: {e}", path.display()))?;
        state.first_unreferenced_at.remove(sha);
    }
    if !to_delete.is_empty() {
        fsync_dir(&blobs_dir)?;
    }
    atomic_write_json(&state_path, &state)?;
    let _ = cleanup_stale_tmp(data_dir, MIN_GC_GRACE_SECS);
    println!(
        "GC complete: deleted {} blob(s) ({} bytes), {} newly unreferenced (grace {}s), {} still within grace period",
        to_delete.len(),
        total_bytes,
        newly_marked,
        grace_secs,
        waiting
    );
    Ok(())
}

/// Verifies every blob hash on disk, every manifest's referenced local blobs, and all signatures.
pub fn run_verify(data_dir: &Path, trusted_keys: Option<&[HybridPublicKey]>) -> Result<(), String> {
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

    // Verify index.json
    let index_path = data_dir.join("packs").join("index.json");
    if index_path.is_file() {
        match decode_envelope_payload(&index_path) {
            Ok((env, _val)) => {
                if let Some(keys) = trusted_keys
                    && let Err(e) = verify_envelope(&env, CTX_INDEX, keys)
                {
                    errors.push(format!("index.json signature INVALID: {e}"));
                }
            }
            Err(e) => errors.push(format!("index.json invalid: {e}")),
        }
    }

    // Verify every manifest
    let manifests = list_manifests(data_dir)?;
    for (pack, variant, mf) in &manifests {
        match decode_envelope_payload(mf) {
            Ok((env, val)) => {
                if let Some(keys) = trusted_keys
                    && let Err(e) = verify_envelope(&env, CTX_MANIFEST, keys)
                {
                    errors.push(format!("{pack}/{variant} signature INVALID: {e}"));
                }
                if val.get("pack").and_then(Value::as_str) != Some(pack.as_str())
                    || val.get("variant").and_then(Value::as_str) != Some(variant.as_str())
                {
                    errors.push(format!("{pack}/{variant} scope mismatch inside manifest"));
                }
                if let Some(files) = val.get("files").and_then(Value::as_array) {
                    for item in files {
                        let sha = item.get("sha256").and_then(Value::as_str).unwrap_or("");
                        let url = item.get("url").and_then(Value::as_str).unwrap_or("");
                        if url.ends_with(&format!("/files/{sha}")) && !verified_blobs.contains(sha) {
                            errors.push(format!(
                                "{pack}/{variant} references missing or corrupt local blob {sha}"
                            ));
                        }
                    }
                }
            }
            Err(e) => errors.push(format!("{pack}/{variant} invalid: {e}")),
        }
    }

    if errors.is_empty() {
        println!(
            "VERIFY OK: {blob_count} blob(s), {} manifest(s){}",
            manifests.len(),
            if trusted_keys.is_some() {
                ", all Ed25519 + ML-DSA-87 signatures valid"
            } else {
                " (signature verification skipped; pass --pub to verify signatures)"
            }
        );
        Ok(())
    } else {
        for e in &errors {
            eprintln!("  ERROR: {e}");
        }
        Err(format!("verification failed with {} error(s)", errors.len()))
    }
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

pub fn verify_data_report(
    data_dir: &Path,
    trusted_keys: Option<&[HybridPublicKey]>,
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

    let index_path = data_dir.join("packs").join("index.json");
    if index_path.is_file() {
        match decode_envelope_payload(&index_path) {
            Ok((env, _val)) => {
                if let Some(keys) = trusted_keys
                    && let Err(e) = verify_envelope(&env, CTX_INDEX, keys)
                {
                    errors.push(format!("index.json signature INVALID: {e}"));
                }
            }
            Err(e) => errors.push(format!("index.json invalid: {e}")),
        }
    }

    let manifests = list_manifests(data_dir)?;
    for (pack, variant, mf) in &manifests {
        match decode_envelope_payload(mf) {
            Ok((env, val)) => {
                if let Some(keys) = trusted_keys
                    && let Err(e) = verify_envelope(&env, CTX_MANIFEST, keys)
                {
                    errors.push(format!("{pack}/{variant} signature INVALID: {e}"));
                }
                if val.get("pack").and_then(Value::as_str) != Some(pack.as_str())
                    || val.get("variant").and_then(Value::as_str) != Some(variant.as_str())
                {
                    errors.push(format!("{pack}/{variant} scope mismatch inside manifest"));
                }
                if let Some(files) = val.get("files").and_then(Value::as_array) {
                    for item in files {
                        let sha = item.get("sha256").and_then(Value::as_str).unwrap_or("");
                        let url = item.get("url").and_then(Value::as_str).unwrap_or("");
                        if url.ends_with(&format!("/files/{sha}")) && !verified_blobs.contains(sha) {
                            errors.push(format!(
                                "{pack}/{variant} references missing or corrupt local blob {sha}"
                            ));
                        }
                    }
                }
            }
            Err(e) => errors.push(format!("{pack}/{variant} invalid: {e}")),
        }
    }

    Ok(VerifyReport {
        ok: errors.is_empty(),
        blobs_verified: blob_count,
        manifests_verified: manifests.len(),
        signatures_checked: trusted_keys.is_some(),
        errors,
    })
}

pub fn gc_data_report(data_dir: &Path, grace_secs: u64, dry_run: bool) -> Result<GcReport, String> {
    let grace = parse_gc_grace(grace_secs)?;
    let _lock = PublishLock::acquire(data_dir)?;
    let blobs_dir = data_dir.join("blobs");
    if !blobs_dir.is_dir() {
        return Ok(GcReport {
            dry_run,
            grace_secs,
            deleted_blobs: Vec::new(),
            freed_bytes: 0,
            newly_marked: 0,
            waiting_in_grace: 0,
        });
    }

    let mut referenced: HashSet<String> = HashSet::new();
    for (_, _, mf) in list_manifests(data_dir)? {
        let (_, val) = decode_envelope_payload(&mf)?;
        if let Some(files) = val.get("files").and_then(Value::as_array) {
            for entry in files {
                if let Some(sha) = entry.get("sha256").and_then(Value::as_str) {
                    referenced.insert(sha.to_string());
                }
            }
        }
    }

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
    let mut to_delete: Vec<(String, PathBuf, u64)> = Vec::new();
    let mut newly_marked = 0usize;
    let mut waiting = 0usize;

    for entry in fs::read_dir(&blobs_dir).map_err(|e| format!("read {}: {e}", blobs_dir.display()))? {
        let entry = entry.map_err(|e| format!("read blob entry: {e}"))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();
        if !path.is_file() || !SHA256_RE.is_match(&name) {
            continue;
        }
        present_blobs.insert(name.clone());
        if referenced.contains(&name) {
            state.first_unreferenced_at.remove(&name);
            continue;
        }
        if let Some(ts_str) = state.first_unreferenced_at.get(&name)
            && let Ok(first_seen) = DateTime::parse_from_rfc3339(ts_str)
        {
            if now.signed_duration_since(first_seen.with_timezone(&Utc)) >= grace {
                let sz = entry.metadata().map(|m| m.len()).unwrap_or(0);
                to_delete.push((name, path, sz));
            } else {
                waiting += 1;
            }
        } else {
            state.first_unreferenced_at.insert(name, now.to_rfc3339());
            newly_marked += 1;
        }
    }

    state.first_unreferenced_at.retain(|k, _| present_blobs.contains(k));
    let freed_bytes: u64 = to_delete.iter().map(|(_, _, sz)| *sz).sum();
    let deleted_blobs: Vec<String> = to_delete.iter().map(|(s, _, _)| s.clone()).collect();

    if !dry_run {
        for (sha, path, _) in &to_delete {
            fs::remove_file(path).map_err(|e| format!("delete blob {}: {e}", path.display()))?;
            state.first_unreferenced_at.remove(sha);
        }
        if !to_delete.is_empty() {
            fsync_dir(&blobs_dir)?;
        }
        atomic_write_json(&state_path, &state)?;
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
}
