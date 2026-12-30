use crate::builder::{self, DraftPack};
use crate::search;
use crate::crypto::{HybridPublicKey, verify_envelope, CTX_INDEX, CTX_MANIFEST};
use crate::oidc::{
    AuthIdentity, AuthManager, CLI_SCOPE_CLIENT_RELEASE, CLI_SCOPE_PACK_PUBLISH,
    CLI_SCOPE_TRUST_ADMIN, constant_time_eq, extract_cookie,
};
use crate::publish::{ManifestPayload, read_existing_index, read_existing_manifest};
use crate::packages::{INDEX_HTML_SCRIPT_CSP_HASH, escape_html, render_index_html};
use crate::remote::{
    PublishCommitRequest, TrustPolicy, apply_commit_request_with_policy,
    apply_psbundle_file_with_policy, preview_psbundle_file_with_policy,
};
use crate::storage::{AuditLogEntry, DRAFT_BLOBS_DIR, PublishLock, append_audit_log, decode_envelope_payload, dir_total_bytes, fsync_dir, gc_data_report_with_retention};
use crate::versioning::{self, HistoryRetentionPolicy, MergeStrategy};
use crate::validate::{SHA256_RE, is_valid_pack_name, is_valid_variant_name};
use axum::{
    Extension, Json, Router,
    body::Body,
    extract::{ConnectInfo, DefaultBodyLimit, Path as AxumPath, Query, State},
    http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Redirect, Response, sse::{Event, KeepAlive, Sse}},
    routing::{delete, get, post, put},
};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio_util::io::ReaderStream;

const ADMIN_UI_HTML: &str = include_str!("admin_ui.html");
const ADMIN_UI_JS: &str = include_str!("admin_ui.js");

const MAX_BUNDLE_UPLOAD_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB
const MAX_PROPOSAL_UPLOAD_BYTES: usize = 96 * 1024 * 1024; // 96 MiB (max 64 MiB base64 core JAR + JSON metadata)
const MAX_BLOB_UPLOAD_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB
const MAX_DRAFT_UPLOAD_BYTES: u64 = 256 * 1024 * 1024; // 256 MiB
const MAX_MRPACK_UPLOAD_BYTES: u64 = 1024 * 1024 * 1024; // 1 GiB
const MAX_BLOB_CHECK_HASHES: usize = 10_000;
const MAX_AUDIT_TAIL_BYTES: u64 = 1024 * 1024; // 1 MiB tail read
const MAX_CONCURRENT_UPLOADS: usize = 4;
const MAX_CONCURRENT_BUNDLES: usize = 2;
const MAX_CONCURRENT_PROPOSALS: usize = 1;
const MAX_CONCURRENT_MODRINTH: usize = 8;
const MAX_CONCURRENT_AUTH_CALLBACKS: usize = 8;
const MAX_CONCURRENT_SSE: usize = 64;
const SSE_EVENT_CHANNEL_CAP: usize = 128;
const VERSIONS_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(900);
const MAX_LOADER_CACHE_ENTRIES: usize = 256;
const UPLOAD_CHUNK_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
const UPLOAD_TOTAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(600);
pub const DEFAULT_MAX_DRAFT_BLOB_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB staging cap
pub const DEFAULT_MAX_TMP_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB temp upload cap
pub const DEFAULT_AUTH_RATE_LIMIT_PER_MIN: u32 = 30;
pub const DEFAULT_ADMIN_RATE_LIMIT_PER_MIN: u32 = 180;
const MAX_RATE_LIMIT_BUCKETS: usize = 8_192;
const RATE_LIMIT_IDLE_EVICT_SECS: u64 = 300;

struct RateBucket {
    tokens: f64,
    last: std::time::Instant,
}

/// Bounded-memory per-IP token-bucket rate limiter (defense-in-depth alongside reverse proxy limits).
struct IpRateLimiter {
    capacity: f64,
    refill_per_sec: f64,
    buckets: std::sync::Mutex<HashMap<IpAddr, RateBucket>>,
}

impl IpRateLimiter {
    fn new(per_min: u32, burst: u32) -> Self {
        if per_min == 0 {
            return Self {
                capacity: 0.0,
                refill_per_sec: 0.0,
                buckets: std::sync::Mutex::new(HashMap::new()),
            };
        }
        Self {
            capacity: burst.max(1) as f64,
            refill_per_sec: (per_min as f64) / 60.0,
            buckets: std::sync::Mutex::new(HashMap::new()),
        }
    }

    fn check(&self, ip: IpAddr) -> Result<(), u64> {
        if self.refill_per_sec <= 0.0 {
            return Ok(());
        }
        let now = std::time::Instant::now();
        let Ok(mut map) = self.buckets.lock() else {
            return Ok(());
        };
        if !map.contains_key(&ip) && map.len() >= MAX_RATE_LIMIT_BUCKETS {
            let idle = std::time::Duration::from_secs(RATE_LIMIT_IDLE_EVICT_SECS);
            map.retain(|_, b| now.saturating_duration_since(b.last) < idle);
            if map.len() >= MAX_RATE_LIMIT_BUCKETS {
                // Evict oldest 10% so an IP-spray cannot OOM the map
                let mut by_age: Vec<(IpAddr, std::time::Instant)> =
                    map.iter().map(|(k, b)| (*k, b.last)).collect();
                by_age.sort_by_key(|(_, ts)| *ts);
                let drop_n = (MAX_RATE_LIMIT_BUCKETS / 10).max(1);
                for (old_ip, _) in by_age.into_iter().take(drop_n) {
                    map.remove(&old_ip);
                }
            }
        }
        let entry = map.entry(ip).or_insert_with(|| RateBucket {
            tokens: self.capacity,
            last: now,
        });
        let elapsed = now.saturating_duration_since(entry.last).as_secs_f64();
        entry.tokens = (entry.tokens + elapsed * self.refill_per_sec).min(self.capacity);
        entry.last = now;
        if entry.tokens >= 1.0 {
            entry.tokens -= 1.0;
            Ok(())
        } else {
            let wait = ((1.0 - entry.tokens) / self.refill_per_sec).ceil().max(1.0) as u64;
            Err(wait)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpCidr {
    V4 { net: u32, mask: u32 },
    V6 { net: u128, mask: u128 },
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    }
}

impl IpCidr {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        let (addr_str, prefix_opt) = match s.split_once('/') {
            Some((a, p)) => (a.trim(), Some(p.trim())),
            None => (s, None),
        };
        let ip = normalize_ip(
            addr_str
                .parse::<IpAddr>()
                .map_err(|_| format!("invalid IP/CIDR '{s}'"))?,
        );
        match ip {
            IpAddr::V4(v4) => {
                let prefix: u32 = match prefix_opt {
                    Some(p) => p.parse::<u32>().map_err(|_| format!("invalid IPv4 prefix in '{s}'"))?,
                    None => 32,
                };
                if prefix > 32 {
                    return Err(format!("IPv4 prefix out of range in '{s}'"));
                }
                let mask = if prefix == 0 { 0 } else { !0u32 << (32 - prefix) };
                Ok(Self::V4 {
                    net: u32::from(v4) & mask,
                    mask,
                })
            }
            IpAddr::V6(v6) => {
                let prefix: u32 = match prefix_opt {
                    Some(p) => p.parse::<u32>().map_err(|_| format!("invalid IPv6 prefix in '{s}'"))?,
                    None => 128,
                };
                if prefix > 128 {
                    return Err(format!("IPv6 prefix out of range in '{s}'"));
                }
                let mask = if prefix == 0 { 0 } else { !0u128 << (128 - prefix) };
                Ok(Self::V6 {
                    net: u128::from(v6) & mask,
                    mask,
                })
            }
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, normalize_ip(ip)) {
            (Self::V4 { net, mask }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == net,
            (Self::V6 { net, mask }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == net,
            _ => false,
        }
    }
}

pub fn parse_trusted_proxies(raw: Option<&str>) -> Result<Vec<IpCidr>, String> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(Vec::new());
    };
    s.split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(IpCidr::parse)
        .collect()
}

fn is_trusted_proxy_peer(ip: IpAddr, allowlist: &[IpCidr]) -> bool {
    let norm = normalize_ip(ip);
    if !allowlist.is_empty() {
        return allowlist.iter().any(|cidr| cidr.contains(norm));
    }
    match norm {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Extracts the client IP for rate limiting & audit logging. Proxy headers (`X-Real-IP`, rightmost
/// `X-Forwarded-For`) are ONLY honored when `trust_proxy` is enabled AND the direct TCP peer matches
/// `trusted_proxies` (or loopback/private when no explicit allowlist is configured).
fn extract_client_ip(
    headers: &HeaderMap,
    peer: Option<IpAddr>,
    trust_proxy: bool,
    trusted_proxies: &[IpCidr],
) -> IpAddr {
    let direct = peer.map(normalize_ip).unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    if trust_proxy && peer.map(|p| is_trusted_proxy_peer(p, trusted_proxies)).unwrap_or(false) {
        if let Some(real_ip) = headers
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
        {
            return normalize_ip(real_ip);
        }
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
            && let Some(rightmost) = xff
                .rsplit(',')
                .map(str::trim)
                .find(|part| !part.is_empty())
                .and_then(|s| s.parse::<IpAddr>().ok())
        {
            return normalize_ip(rightmost);
        }
    }
    direct
}

pub struct ServeConfig {
    pub data_dir: PathBuf,
    pub listen: String,
    pub auth: Option<Arc<AuthManager>>,
    pub pinned_root_path: Option<PathBuf>,
    pub public_origin: Option<String>,
    pub max_draft_blob_bytes: u64,
    pub max_tmp_bytes: u64,
    pub trust_proxy: bool,
    pub trusted_proxies: Vec<IpCidr>,
    pub auth_rate_limit_per_min: u32,
    pub admin_rate_limit_per_min: u32,
    pub insecure_dev: bool,
}

struct AppState {
    data_dir: PathBuf,
    auth: Option<Arc<AuthManager>>,
    trusted_keys: Arc<std::sync::RwLock<Vec<HybridPublicKey>>>,
    active_keyset: Arc<std::sync::RwLock<Option<crate::client_trust::VerifiedKeyset>>>,
    pinned_root_path: Option<PathBuf>,
    public_origin: Option<String>,
    max_draft_blob_bytes: u64,
    max_tmp_bytes: u64,
    trust_proxy: bool,
    trusted_proxies: Vec<IpCidr>,
    insecure_dev: bool,
    mc_versions_cache: std::sync::RwLock<HashMap<bool, (Vec<String>, std::time::Instant)>>,
    loader_versions_cache: std::sync::RwLock<HashMap<(String, String), (Vec<String>, std::time::Instant)>>,
    verify_in_progress: Arc<std::sync::atomic::AtomicBool>,
    upload_semaphore: Arc<tokio::sync::Semaphore>,
    bundle_semaphore: Arc<tokio::sync::Semaphore>,
    proposal_semaphore: Arc<tokio::sync::Semaphore>,
    modrinth_semaphore: Arc<tokio::sync::Semaphore>,
    auth_callback_semaphore: Arc<tokio::sync::Semaphore>,
    auth_rate_limiter: Arc<IpRateLimiter>,
    admin_rate_limiter: Arc<IpRateLimiter>,
    draft_quota_lock: Arc<std::sync::Mutex<()>>,
    draft_reserved_bytes: Arc<std::sync::atomic::AtomicU64>,
    tmp_quota_lock: Arc<std::sync::Mutex<()>>,
    tmp_reserved_bytes: Arc<std::sync::atomic::AtomicU64>,
    events_tx: tokio::sync::broadcast::Sender<AdminEvent>,
    session_revoked_tx: tokio::sync::broadcast::Sender<String>,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
    sse_semaphore: Arc<tokio::sync::Semaphore>,
}

#[derive(Debug, Clone, Serialize)]
struct AdminEvent {
    kind: &'static str,
    action: String,
    actor: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    summary: Option<String>,
    ts: String,
}

impl AppState {
    fn emit_event(
        &self,
        kind: &'static str,
        action: impl Into<String>,
        actor: impl Into<String>,
        target: Option<String>,
        summary: Option<String>,
    ) {
        let _ = self.events_tx.send(AdminEvent {
            kind,
            action: action.into(),
            actor: actor.into(),
            target,
            summary,
            ts: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        });
    }
}

struct TempFileGuard(PathBuf);
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

struct ReservedBytesGuard {
    counter: Arc<std::sync::atomic::AtomicU64>,
    bytes: u64,
}
impl ReservedBytesGuard {
    fn new(counter: Arc<std::sync::atomic::AtomicU64>) -> Self {
        Self { counter, bytes: 0 }
    }
    fn reserve(&mut self, n: u64) -> u64 {
        let prev = self.counter.fetch_add(n, std::sync::atomic::Ordering::AcqRel);
        self.bytes = self.bytes.saturating_add(n);
        prev.saturating_add(n)
    }
}
impl Drop for ReservedBytesGuard {
    fn drop(&mut self) {
        if self.bytes > 0 {
            self.counter
                .fetch_sub(self.bytes, std::sync::atomic::Ordering::AcqRel);
        }
    }
}

struct StreamedTemp {
    file: TempFileGuard,
    _permit: tokio::sync::OwnedSemaphorePermit,
    _tmp_reserved: ReservedBytesGuard,
    _draft_reserved: Option<ReservedBytesGuard>,
    sha256: String,
    size: u64,
}

async fn stream_body_to_temp(
    st: &AppState,
    prefix: &str,
    max_bytes: u64,
    draft_quota: Option<(u64, u64)>,
    body: Body,
) -> Result<StreamedTemp, Response> {
    let permit = match Arc::clone(&st.upload_semaphore).try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            return Err(json_error(
                StatusCode::TOO_MANY_REQUESTS,
                "Too many concurrent uploads; please retry shortly",
            ));
        }
    };
    let tmp_dir = st.data_dir.join("tmp");
    if let Err(e) = tokio::fs::create_dir_all(&tmp_dir).await {
        return Err(json_error(StatusCode::INTERNAL_SERVER_ERROR, format!("mkdir tmp: {e}")));
    }
    // Check temp directory quota before opening a new file
    let tmp_dir_check = tmp_dir.clone();
    let tmp_lock_pre = Arc::clone(&st.tmp_quota_lock);
    let base_tmp = tokio::task::spawn_blocking(move || {
        let _tl = tmp_lock_pre.lock();
        dir_total_bytes(&tmp_dir_check)
    })
    .await
    .unwrap_or(0);
    let max_tmp = st.max_tmp_bytes;
    let tmp_in_flight = st.tmp_reserved_bytes.load(std::sync::atomic::Ordering::Acquire);
    // Avoid double-counting bytes already written to disk by concurrent in-flight uploads:
    // use max(base_tmp, tmp_in_flight) as baseline, and check base_tmp + reserved_now <= max_tmp below.
    if base_tmp >= max_tmp || tmp_in_flight >= max_tmp {
        return Err(json_error(
            StatusCode::INSUFFICIENT_STORAGE,
            format!("Temporary upload storage quota reached ({max_tmp} bytes); retry shortly or run GC"),
        ));
    }

    let tmp_path = tmp_dir.join(format!(".{prefix}-{}", crate::oidc::random_b64url(12)));
    let mut file = match tokio::fs::File::create(&tmp_path).await {
        Ok(f) => f,
        Err(e) => return Err(json_error(StatusCode::INTERNAL_SERVER_ERROR, format!("create tmp: {e}"))),
    };
    let guard = TempFileGuard(tmp_path);

    let mut tmp_guard = ReservedBytesGuard::new(Arc::clone(&st.tmp_reserved_bytes));
    let mut draft_guard = draft_quota.map(|_| ReservedBytesGuard::new(Arc::clone(&st.draft_reserved_bytes)));
    let mut hasher = Sha256::new();
    let mut size = 0u64;
    let deadline = tokio::time::Instant::now() + UPLOAD_TOTAL_TIMEOUT;
    let mut stream = body.into_data_stream();
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(json_error(
                StatusCode::REQUEST_TIMEOUT,
                "Upload timed out (exceeded total upload deadline)",
            ));
        }
        let wait_for = (deadline - now).min(UPLOAD_CHUNK_IDLE_TIMEOUT);
        let next_item = match tokio::time::timeout(wait_for, stream.next()).await {
            Ok(item) => item,
            Err(_) => {
                return Err(json_error(
                    StatusCode::REQUEST_TIMEOUT,
                    "Upload timed out waiting for request body data",
                ));
            }
        };
        let Some(chunk) = next_item else {
            break;
        };
        let bytes = match chunk {
            Ok(b) => b,
            Err(e) => return Err(json_error(StatusCode::BAD_REQUEST, format!("read stream: {e}"))),
        };
        let chunk_len = bytes.len() as u64;
        size = size.saturating_add(chunk_len);
        if size > max_bytes {
            return Err(json_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("Upload exceeds maximum size ({max_bytes} bytes)"),
            ));
        }
        let tmp_reserved_now = tmp_guard.reserve(chunk_len);
        if tmp_reserved_now > max_tmp {
            return Err(json_error(
                StatusCode::INSUFFICIENT_STORAGE,
                format!("Temporary upload storage quota exceeded ({max_tmp} bytes)"),
            ));
        }
        if let (Some((base_staged, max_draft)), Some(dguard)) = (draft_quota, draft_guard.as_mut()) {
            let reserved_now = dguard.reserve(chunk_len);
            if base_staged.saturating_add(reserved_now) > max_draft {
                return Err(json_error(
                    StatusCode::INSUFFICIENT_STORAGE,
                    format!("Staging storage quota exceeded ({max_draft} bytes); publish pending drafts or run GC"),
                ));
            }
        }
        hasher.update(&bytes);
        if let Err(e) = file.write_all(&bytes).await {
            return Err(json_error(StatusCode::INTERNAL_SERVER_ERROR, format!("write tmp: {e}")));
        }
    }
    if let Err(e) = file.sync_all().await {
        return Err(json_error(StatusCode::INTERNAL_SERVER_ERROR, format!("fsync tmp: {e}")));
    }
    // Verify total on-disk data/tmp/ size does not exceed max_tmp (accounts for any stale files on disk)
    let tmp_dir_post = tmp_dir.clone();
    let tmp_lock_post = Arc::clone(&st.tmp_quota_lock);
    let post_tmp = tokio::task::spawn_blocking(move || {
        let _tl = tmp_lock_post.lock();
        dir_total_bytes(&tmp_dir_post)
    })
    .await
    .unwrap_or(0);
    if post_tmp > max_tmp {
        return Err(json_error(
            StatusCode::INSUFFICIENT_STORAGE,
            format!("Temporary upload storage quota exceeded ({max_tmp} bytes); run GC to clean stale temp files"),
        ));
    }
    drop(file);
    Ok(StreamedTemp {
        file: guard,
        _permit: permit,
        _tmp_reserved: tmp_guard,
        _draft_reserved: draft_guard,
        sha256: hex::encode(hasher.finalize()),
        size,
    })
}

impl AppState {
    fn snapshot_keys(&self) -> Vec<HybridPublicKey> {
        self.trusted_keys.read().map(|g| g.clone()).unwrap_or_default()
    }

    fn snapshot_active_keyset(&self) -> Option<crate::client_trust::VerifiedKeyset> {
        self.active_keyset.read().ok().and_then(|g| g.clone())
    }

    fn clear_active_keys_in_memory(&self) {
        if let Ok(mut guard) = self.active_keyset.write() {
            *guard = None;
        }
        if let Ok(mut guard) = self.trusted_keys.write() {
            guard.clear();
        }
    }

    fn refresh_dynamic_keys_from_disk(&self) -> Result<bool, String> {
        let kp = crate::client_trust::keys_path(&self.data_dir);
        if !kp.is_file() {
            return Ok(false);
        }
        // Verify ONLY Root chain + keys.json (never deadlock on an older release.json when revoking keys!).
        // Check expiry live at every request via VerifiedKeyset::check_not_expired().
        // If data/client/keys.json exists on disk but fails verification (e.g., after emergency Root rotation),
        // fail closed by clearing in-memory active_keyset and trusted_keys (never retain stale keys or fall back to static keys).
        let ks = match crate::client_trust::load_verified_keyset_only(
            &self.data_dir,
            self.pinned_root_path.as_deref(),
            self.public_origin.as_deref(),
            false,
            self.insecure_dev,
        ) {
            Ok(Some(ks)) => ks,
            Ok(None) => {
                self.clear_active_keys_in_memory();
                return Ok(false);
            }
            Err(e) => {
                self.clear_active_keys_in_memory();
                return Err(e);
            }
        };
        let mut active: Vec<HybridPublicKey> = Vec::new();
        for (entry, pk) in &ks.keys {
            if entry.has_role("pack") || entry.has_role("index") {
                active.push(pk.clone());
            }
        }
        if active.is_empty() {
            self.clear_active_keys_in_memory();
            return Err("verified keys.json contains no pack/index keys".into());
        }
        if let Ok(mut guard) = self.trusted_keys.write() {
            *guard = active;
        }
        if let Ok(mut guard) = self.active_keyset.write() {
            *guard = Some(ks);
        }
        Ok(true)
    }

    /// Resolves required signing key ID(s) for `ident`.
    /// Prefers signed `/client/keys.json` `principals` when present (so key rotations take effect
    /// without editing `.env` or restarting); otherwise falls back to `PACKSYNC_KEY_BINDINGS`.
    fn resolve_required_keys_for_identity(
        &self,
        auth: &AuthManager,
        ident: &AuthIdentity,
    ) -> Result<Option<Vec<String>>, String> {
        if let Some(ks) = self.snapshot_active_keyset()
            && ks.has_signed_principals()
        {
            return ks.required_keys_for_identity(ident);
        }
        auth.required_key_for_identity(ident)
            .map(|opt| opt.map(|k| vec![k.to_string()]))
    }

    fn bound_keys_for_identity(&self, auth: &AuthManager, ident: &AuthIdentity) -> Vec<String> {
        if let Some(ks) = self.snapshot_active_keyset()
            && ks.has_signed_principals()
        {
            return ks.bound_keys_for_identity(ident);
        }
        auth.bound_key_for_identity(ident)
            .map(|k| vec![k.to_string()])
            .unwrap_or_default()
    }

    fn client_ip(&self, headers: &HeaderMap, peer: Option<IpAddr>) -> IpAddr {
        extract_client_ip(headers, peer, self.trust_proxy, &self.trusted_proxies)
    }
}

fn log_security_audit(
    st: &AppState,
    user: String,
    action: &'static str,
    key_ids: Vec<String>,
    details: Value,
) {
    let data_dir = st.data_dir.clone();
    let tx = st.events_tx.clone();
    tokio::task::spawn_blocking(move || {
        let ts = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let actor = user.clone();
        let _ = append_audit_log(
            &data_dir,
            &AuditLogEntry {
                timestamp: ts.clone(),
                user,
                action: action.to_string(),
                key_ids,
                details,
            },
        );
        let _ = tx.send(AdminEvent {
            kind: "audit",
            action: action.to_string(),
            actor,
            target: None,
            summary: None,
            ts,
        });
    });
}

async fn healthz_handler(State(st): State<Arc<AppState>>, method: Method) -> Response {
    if method != Method::GET && method != Method::HEAD {
        return method_not_allowed();
    }
    let data_dir = st.data_dir.clone();
    let auth_opt = st.auth.clone();
    let ok = tokio::task::spawn_blocking(move || {
        if !data_dir.exists() {
            return false;
        }
        if let Some(auth) = auth_opt {
            return auth
                .with_read_db(|c| {
                    c.query_row("SELECT 1", [], |r| r.get::<_, i64>(0))
                        .map(|_| ())
                        .map_err(|e| e.to_string())
                })
                .is_ok();
        }
        true
    })
    .await
    .unwrap_or(false);

    let (status, body) = if ok {
        (StatusCode::OK, r#"{"status":"ok"}"#)
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, r#"{"status":"unhealthy"}"#)
    };
    let builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    if method == Method::HEAD {
        builder.body(Body::empty()).unwrap()
    } else {
        builder.body(Body::from(body)).unwrap()
    }
}

fn json_error(status: StatusCode, msg: impl Into<String>) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
        Json(json!({ "error": msg.into() })),
    )
        .into_response()
}

fn text_status(status: StatusCode, msg: &'static str) -> Response {
    (
        status,
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        msg,
    )
        .into_response()
}

async fn serve_static_file(
    path: PathBuf,
    content_type: &'static str,
    cache_control: &'static str,
    disposition: Option<String>,
    is_head: bool,
) -> Response {
    let Ok(file) = tokio::fs::File::open(&path).await else {
        return text_status(StatusCode::NOT_FOUND, "Not Found\n");
    };
    let Ok(meta) = file.metadata().await else {
        return text_status(StatusCode::NOT_FOUND, "Not Found\n");
    };
    if !meta.is_file() {
        return text_status(StatusCode::NOT_FOUND, "Not Found\n");
    }
    let len = meta.len();

    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_LENGTH, len.to_string())
        .header(header::CACHE_CONTROL, cache_control)
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff");

    if let Some(d) = disposition {
        builder = builder.header(header::CONTENT_DISPOSITION, d);
    }

    if is_head {
        return builder.body(Body::empty()).unwrap();
    }

    let stream = ReaderStream::with_capacity(file, 64 * 1024);
    builder.body(Body::from_stream(stream)).unwrap()
}

// =============================================================================
// Public read-only endpoints (HTTP §1 contract)
// =============================================================================

async fn public_root(State(st): State<Arc<AppState>>, method: Method) -> Response {
    if method != Method::GET && method != Method::HEAD {
        return method_not_allowed();
    }
    let idx_html = st.data_dir.join("index.html");
    if tokio::fs::metadata(&idx_html)
        .await
        .map(|m| m.is_file())
        .unwrap_or(false)
    {
        return serve_static_file(
            idx_html,
            "text/html; charset=utf-8",
            "no-cache",
            None,
            method == Method::HEAD,
        )
        .await;
    }
    let key_ids: Vec<String> = st.snapshot_keys().into_iter().map(|k| k.key_id).collect();
    let html = render_index_html(&json!({ "packs": [] }), &key_ids);
    let len = html.len();
    let builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CONTENT_LENGTH, len.to_string())
        .header(header::CACHE_CONTROL, "no-cache")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    if method == Method::HEAD {
        builder.body(Body::empty()).unwrap()
    } else {
        builder.body(Body::from(html)).unwrap()
    }
}

async fn public_blob(
    State(st): State<Arc<AppState>>,
    AxumPath(sha): AxumPath<String>,
    method: Method,
) -> Response {
    if method != Method::GET && method != Method::HEAD {
        return method_not_allowed();
    }
    if !SHA256_RE.is_match(&sha) {
        return text_status(StatusCode::NOT_FOUND, "Not Found\n");
    }
    serve_static_file(
        st.data_dir.join("blobs").join(&sha),
        "application/octet-stream",
        "public, max-age=31536000, immutable",
        None,
        method == Method::HEAD,
    )
    .await
}

async fn public_index_json(State(st): State<Arc<AppState>>, method: Method) -> Response {
    if method != Method::GET && method != Method::HEAD {
        return method_not_allowed();
    }
    serve_static_file(
        st.data_dir.join("packs").join("index.json"),
        "application/json; charset=utf-8",
        "no-cache",
        None,
        method == Method::HEAD,
    )
    .await
}

async fn public_client_root(
    State(st): State<Arc<AppState>>,
    AxumPath(file): AxumPath<String>,
    method: Method,
) -> Response {
    if method != Method::GET && method != Method::HEAD {
        return method_not_allowed();
    }
    let Some(stem) = file.strip_suffix(".json") else {
        return text_status(StatusCode::NOT_FOUND, "Not Found\n");
    };
    if stem.is_empty() || !stem.bytes().all(|b| b.is_ascii_digit()) {
        return text_status(StatusCode::NOT_FOUND, "Not Found\n");
    }
    let Ok(ver) = stem.parse::<u64>() else {
        return text_status(StatusCode::NOT_FOUND, "Not Found\n");
    };
    if ver < 1 || stem != ver.to_string() {
        return text_status(StatusCode::NOT_FOUND, "Not Found\n");
    }
    serve_static_file(
        crate::client_trust::root_version_path(&st.data_dir, ver),
        "application/json; charset=utf-8",
        "public, max-age=31536000, immutable",
        None,
        method == Method::HEAD,
    )
    .await
}

async fn public_client_keys(State(st): State<Arc<AppState>>, method: Method) -> Response {
    if method != Method::GET && method != Method::HEAD {
        return method_not_allowed();
    }
    serve_static_file(
        crate::client_trust::keys_path(&st.data_dir),
        "application/json; charset=utf-8",
        "no-cache",
        None,
        method == Method::HEAD,
    )
    .await
}

async fn public_client_release(State(st): State<Arc<AppState>>, method: Method) -> Response {
    if method != Method::GET && method != Method::HEAD {
        return method_not_allowed();
    }
    serve_static_file(
        crate::client_trust::release_path(&st.data_dir),
        "application/json; charset=utf-8",
        "no-cache",
        None,
        method == Method::HEAD,
    )
    .await
}

async fn public_installer_jar(State(st): State<Arc<AppState>>, method: Method) -> Response {
    if method != Method::GET && method != Method::HEAD {
        return method_not_allowed();
    }
    serve_static_file(
        st.data_dir.join("packsync-installer.jar"),
        "application/java-archive",
        "no-cache",
        Some("attachment; filename=\"packsync-installer.jar\"".to_string()),
        method == Method::HEAD,
    )
    .await
}

async fn public_pack_file(
    State(st): State<Arc<AppState>>,
    AxumPath((pack, variant, file)): AxumPath<(String, String, String)>,
    method: Method,
) -> Response {
    if method != Method::GET && method != Method::HEAD {
        return method_not_allowed();
    }
    if !is_valid_pack_name(&pack) || !is_valid_variant_name(&variant) {
        return text_status(StatusCode::NOT_FOUND, "Not Found\n");
    }
    let path = st.data_dir.join("packs").join(&pack).join(&variant).join(&file);
    let is_head = method == Method::HEAD;
    match file.as_str() {
        "manifest.json" => {
            serve_static_file(path, "application/json; charset=utf-8", "no-cache", None, is_head)
                .await
        }
        "pack.mrpack" => {
            serve_static_file(
                path,
                "application/x-modrinth-modpack+zip",
                "no-cache",
                Some(format!("attachment; filename=\"{pack}-{variant}.mrpack\"")),
                is_head,
            )
            .await
        }
        "prism.zip" => {
            serve_static_file(
                path,
                "application/zip",
                "no-cache",
                Some(format!("attachment; filename=\"{pack}-{variant}-prism.zip\"")),
                is_head,
            )
            .await
        }
        _ => text_status(StatusCode::NOT_FOUND, "Not Found\n"),
    }
}

async fn method_not_allowed_handler() -> Response { method_not_allowed() }

fn method_not_allowed() -> Response {
    (
        StatusCode::METHOD_NOT_ALLOWED,
        [
            (header::ALLOW, "GET, HEAD"),
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        "Method Not Allowed\n",
    )
        .into_response()
}

// =============================================================================
// Auth helpers (OIDC session cookie + CSRF OR Bearer CLI token)
// =============================================================================

async fn authenticate(
    st: &AppState,
    headers: &HeaderMap,
    require_csrf_for_cookie: bool,
) -> Result<(Arc<AuthManager>, AuthIdentity), Response> {
    let Some(ref auth) = st.auth else {
        return Err(json_error(
            StatusCode::NOT_FOUND,
            "Admin UI/OIDC is not enabled on this server",
        ));
    };

    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|t| t.trim().to_string());
    let raw_sess = headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|c| extract_cookie(c, auth.session_cookie_name()));
    let csrf_got = headers
        .get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    if bearer.is_none() && raw_sess.is_none() {
        return Err(json_error(StatusCode::UNAUTHORIZED, "Authentication required"));
    }

    let auth_c = Arc::clone(auth);
    let res = tokio::task::spawn_blocking(move || -> Result<AuthIdentity, (StatusCode, &'static str)> {
        // 1. Check Bearer CLI token first
        if let Some(tok) = bearer {
            return auth_c
                .verify_cli_token(&tok)
                .ok_or((StatusCode::UNAUTHORIZED, "Invalid or expired CLI push token"));
        }

        // 2. Check encrypted OIDC session cookie
        if let Some(raw) = raw_sess
            && let Some(sess) = auth_c.verify_session_cookie(&raw)
        {
            if require_csrf_for_cookie
                && !constant_time_eq(csrf_got.as_bytes(), sess.csrf_token.as_bytes())
            {
                return Err((StatusCode::FORBIDDEN, "Missing or invalid CSRF token"));
            }
            return Ok(AuthIdentity {
                sid: Some(sess.sid),
                sub: sess.sub,
                user: sess.user,
                email: sess.email,
                groups: sess.groups,
                csrf_token: Some(sess.csrf_token),
                via_cli_token: false,
                cli_scope: None,
            });
        }

        Err((StatusCode::UNAUTHORIZED, "Authentication required"))
    })
    .await;

    match res {
        Ok(Ok(ident)) => Ok((Arc::clone(auth), ident)),
        Ok(Err((status, msg))) => Err(json_error(status, msg)),
        Err(_) => Err(json_error(StatusCode::INTERNAL_SERVER_ERROR, "Authentication failed")),
    }
}

fn cli_token_allowed(method: &Method, path: &str, scope: &str) -> bool {
    match scope {
        CLI_SCOPE_PACK_PUBLISH => match (method, path) {
            (&Method::GET, "/api/admin/me")
            | (&Method::GET, "/api/admin/status")
            | (&Method::GET, "/api/admin/client/status")
            | (&Method::GET, "/api/admin/packs/search")
            | (&Method::POST, "/api/admin/blobs/check")
            | (&Method::POST, "/api/admin/publish") => true,
            (&Method::PUT, p) if p.starts_with("/api/admin/blobs/") => true,
            _ => false,
        },
        CLI_SCOPE_CLIENT_RELEASE => match (method, path) {
            (&Method::GET, "/api/admin/me")
            | (&Method::GET, "/api/admin/status")
            | (&Method::GET, "/api/admin/client/status")
            | (&Method::POST, "/api/admin/blobs/check")
            | (&Method::POST, "/api/admin/client/proposal/preview")
            | (&Method::POST, "/api/admin/client/proposal/apply") => true,
            (&Method::PUT, p) if p.starts_with("/api/admin/blobs/") => true,
            _ => false,
        },
        CLI_SCOPE_TRUST_ADMIN => match (method, path) {
            (&Method::GET, "/api/admin/me")
            | (&Method::GET, "/api/admin/status")
            | (&Method::GET, "/api/admin/client/status")
            | (&Method::POST, "/api/admin/blobs/check")
            | (&Method::POST, "/api/admin/client/proposal/preview")
            | (&Method::POST, "/api/admin/client/proposal/apply") => true,
            (&Method::PUT, p) if p.starts_with("/api/admin/blobs/") => true,
            _ => false,
        },
        _ => false,
    }
}

fn cli_token_allows_proposal_kind(ident: &AuthIdentity, kind: &str) -> Result<(), String> {
    if !ident.via_cli_token {
        return Ok(());
    }
    let scope = ident.cli_scope.as_deref().unwrap_or(CLI_SCOPE_PACK_PUBLISH);
    match (scope, kind) {
        (CLI_SCOPE_CLIENT_RELEASE, "client") => Ok(()),
        (CLI_SCOPE_TRUST_ADMIN, "root" | "keys" | "client") => Ok(()),
        (CLI_SCOPE_CLIENT_RELEASE, other) => Err(format!(
            "CLI token with scope '{scope}' cannot preview/apply '{other}' proposals (requires '{CLI_SCOPE_TRUST_ADMIN}' scope or OIDC /admin session)"
        )),
        _ => Err(format!(
            "CLI token with scope '{scope}' is not permitted to access client/trust proposals"
        )),
    }
}

async fn auth_rate_limit_middleware(
    State(st): State<Arc<AppState>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|ci| ci.0.ip());
    let ip = st.client_ip(req.headers(), peer);
    if let Err(retry_after) = st.auth_rate_limiter.check(ip) {
        let mut resp = text_status(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many requests; please retry shortly\n",
        );
        if let Ok(v) = HeaderValue::from_str(&retry_after.to_string()) {
            resp.headers_mut().insert(header::RETRY_AFTER, v);
        }
        return resp;
    }
    next.run(req).await
}

async fn admin_rate_limit_middleware(
    State(st): State<Arc<AppState>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|ci| ci.0.ip());
    let ip = st.client_ip(req.headers(), peer);
    if let Err(retry_after) = st.admin_rate_limiter.check(ip) {
        let mut resp = json_error(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many admin API requests; please retry shortly",
        );
        if let Ok(v) = HeaderValue::from_str(&retry_after.to_string()) {
            resp.headers_mut().insert(header::RETRY_AFTER, v);
        }
        return resp;
    }
    next.run(req).await
}

/// Runs BEFORE any Axum body extractor on `/api/admin/*` and `/auth/logout` so unauthenticated
/// or missing-CSRF requests are rejected on headers before buffering a single byte of body.
async fn admin_auth_middleware(
    State(st): State<Arc<AppState>>,
    mut req: Request<Body>,
    next: Next,
) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let require_csrf = !matches!(method, Method::GET | Method::HEAD | Method::OPTIONS);
    let (auth, ident) = match authenticate(&st, req.headers(), require_csrf).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if ident.via_cli_token {
        let scope = ident.cli_scope.as_deref().unwrap_or(CLI_SCOPE_PACK_PUBLISH);
        if !cli_token_allowed(&method, &path, scope) {
            return json_error(
                StatusCode::FORBIDDEN,
                format!("CLI token with scope '{scope}' is not authorized for {method} {path}"),
            );
        }
    }
    req.extensions_mut().insert((auth, ident));
    next.run(req).await
}

async fn security_headers_middleware(req: Request<Body>, next: Next) -> Response {
    let path = req.uri().path().to_string();
    let mut resp = next.run(req).await;
    let hdrs = resp.headers_mut();
    hdrs.entry(header::X_CONTENT_TYPE_OPTIONS)
        .or_insert_with(|| HeaderValue::from_static("nosniff"));
    hdrs.entry(header::X_FRAME_OPTIONS)
        .or_insert_with(|| HeaderValue::from_static("DENY"));
    hdrs.entry(header::REFERRER_POLICY)
        .or_insert_with(|| HeaderValue::from_static("no-referrer"));
    if path.starts_with("/auth/") || path.starts_with("/api/admin/") {
        hdrs.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    if path.starts_with("/auth/") {
        hdrs.entry(header::CONTENT_SECURITY_POLICY).or_insert_with(|| {
            HeaderValue::from_static(
                "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
            )
        });
    } else if path == "/admin" {
        hdrs.entry(header::CONTENT_SECURITY_POLICY).or_insert_with(|| {
            HeaderValue::from_static(
                "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' https://cdn.modrinth.com data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'self'",
            )
        });
    } else if path == "/" {
        let csp = format!(
            "default-src 'self'; script-src {INDEX_HTML_SCRIPT_CSP_HASH}; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'self'"
        );
        if let Ok(val) = HeaderValue::from_str(&csp) {
            hdrs.entry(header::CONTENT_SECURITY_POLICY).or_insert(val);
        }
    } else {
        hdrs.entry(header::CONTENT_SECURITY_POLICY).or_insert_with(|| {
            HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'")
        });
    }
    resp
}

// =============================================================================
// OIDC routes
// =============================================================================

async fn auth_login(State(st): State<Arc<AppState>>) -> Response {
    let Some(ref auth) = st.auth else {
        return text_status(StatusCode::NOT_FOUND, "OIDC not enabled\n");
    };
    let auth_c = Arc::clone(auth);
    let res = tokio::task::spawn_blocking(move || auth_c.start_login()).await;
    match res {
        Ok(Ok((url, tx_cookie))) => {
            let mut resp = Redirect::temporary(&url).into_response();
            resp.headers_mut()
                .append(header::SET_COOKIE, HeaderValue::from_str(&tx_cookie).unwrap());
            resp
        }
        Ok(Err(e)) => {
            eprintln!("OIDC login initiation failed: {e}");
            text_status(StatusCode::BAD_GATEWAY, "OIDC authentication service unavailable\n")
        }
        Err(_) => text_status(StatusCode::INTERNAL_SERVER_ERROR, "Internal error\n"),
    }
}

fn describe_oauth_error(code: &str) -> (&'static str, &'static str) {
    match code {
        "access_denied" => ("access_denied", "Access was denied by the identity provider."),
        "invalid_request" => ("invalid_request", "The authentication request was invalid."),
        "unauthorized_client" => ("unauthorized_client", "This client is not authorized for the requested flow."),
        "unsupported_response_type" => ("unsupported_response_type", "Unsupported authentication response type."),
        "invalid_scope" => ("invalid_scope", "The requested scope is invalid or unknown."),
        "server_error" => ("server_error", "The identity provider encountered an internal error."),
        "temporarily_unavailable" => ("temporarily_unavailable", "The identity provider is temporarily unavailable."),
        "login_required" => ("login_required", "Interactive sign-in is required."),
        "interaction_required" => ("interaction_required", "User interaction is required by the identity provider."),
        "consent_required" => ("consent_required", "User consent is required by the identity provider."),
        _ => ("authentication_error", "Sign-in was rejected by the identity provider."),
    }
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

async fn auth_callback(
    State(st): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let client_ip = st.client_ip(&headers, Some(peer.ip())).to_string();
    let Some(ref auth) = st.auth else {
        return text_status(StatusCode::NOT_FOUND, "OIDC not enabled\n");
    };
    if let Some(err) = q.error {
        let tx_matches = headers
            .get(header::COOKIE)
            .and_then(|v| v.to_str().ok())
            .and_then(|c| extract_cookie(c, auth.oidc_tx_cookie_name()))
            .and_then(|raw| auth.open_json::<crate::oidc::OidcTxState>(b"packsync-oidc-tx", &raw).ok())
            .zip(q.state.as_deref())
            .map(|(tx, st)| {
                chrono::Utc::now().timestamp() <= tx.exp
                    && constant_time_eq(tx.state.as_bytes(), st.as_bytes())
            })
            .unwrap_or(false);
        let (safe_code, safe_desc) = describe_oauth_error(&err);
        if tx_matches {
            log_security_audit(&st,
                "anonymous".to_string(),
                "auth-denied",
                Vec::new(),
                json!({ "ip": client_ip, "reason": safe_code }),
            );
        } else {
            eprintln!("Ignoring unsolicited OAuth error callback ({safe_code}) from {client_ip}");
        }
        let mut resp = (
            StatusCode::FORBIDDEN,
            Html(format!(
                "<!DOCTYPE html><meta charset='utf-8'><h1>Sign-in failed</h1><p>{}: {}</p><p><a href='/auth/login'>Try again</a></p>",
                safe_code, safe_desc
            )),
        )
            .into_response();
        if tx_matches {
            let clear_tx = auth.format_cookie(auth.oidc_tx_cookie_name(), "", 0);
            resp.headers_mut()
                .append(header::SET_COOKIE, HeaderValue::from_str(&clear_tx).unwrap());
        }
        return resp;
    }
    let (Some(code), Some(state)) = (q.code, q.state) else {
        return text_status(StatusCode::BAD_REQUEST, "Missing code or state\n");
    };
    let Some(tx_cookie) = headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|c| extract_cookie(c, auth.oidc_tx_cookie_name()))
    else {
        return text_status(StatusCode::BAD_REQUEST, "Missing OIDC transaction cookie\n");
    };

    let Ok(cb_permit) = Arc::clone(&st.auth_callback_semaphore).try_acquire_owned() else {
        return text_status(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many concurrent sign-in attempts; please retry shortly\n",
        );
    };
    let auth_c = Arc::clone(auth);
    let res = tokio::task::spawn_blocking(move || {
        let _permit = cb_permit;
        auth_c.finish_login(&code, &state, &tx_cookie)
    })
    .await;
    match res {
        Ok(Ok(sess)) => {
            log_security_audit(&st,
                sess.user.clone(),
                "auth-login",
                Vec::new(),
                json!({ "sub": sess.sub, "ip": client_ip }),
            );
            let Ok(sealed) = auth.seal_json(b"packsync-session", &sess) else {
                return text_status(StatusCode::INTERNAL_SERVER_ERROR, "Session seal failed\n");
            };
            let sess_cookie = auth.format_cookie(auth.session_cookie_name(), &sealed, 8 * 3600);
            let clear_tx = auth.format_cookie(auth.oidc_tx_cookie_name(), "", 0);
            let mut resp = Redirect::temporary("/admin").into_response();
            resp.headers_mut()
                .append(header::SET_COOKIE, HeaderValue::from_str(&sess_cookie).unwrap());
            resp.headers_mut()
                .append(header::SET_COOKIE, HeaderValue::from_str(&clear_tx).unwrap());
            resp
        }
        Ok(Err(e)) if e.forbidden => {
            log_security_audit(&st,
                "anonymous".to_string(),
                "auth-denied",
                Vec::new(),
                json!({ "ip": client_ip, "forbidden": true, "reason": e.message }),
            );
            let mut resp = (
                StatusCode::FORBIDDEN,
                Html(format!(
                    "<!DOCTYPE html><meta charset='utf-8'><h1>Access denied</h1><p>{}</p><p><a href='/'>Return to public catalog</a></p>",
                    escape_html(&e.message)
                )),
            )
                .into_response();
            if e.clear_tx {
                let clear_tx = auth.format_cookie(auth.oidc_tx_cookie_name(), "", 0);
                resp.headers_mut()
                    .append(header::SET_COOKIE, HeaderValue::from_str(&clear_tx).unwrap());
            }
            resp
        }
        Ok(Err(e)) => {
            log_security_audit(&st,
                "anonymous".to_string(),
                "auth-denied",
                Vec::new(),
                json!({ "ip": client_ip, "forbidden": false, "reason": e.message }),
            );
            let mut resp = (
                StatusCode::UNAUTHORIZED,
                Html(format!(
                    "<!DOCTYPE html><meta charset='utf-8'><h1>Authentication failed</h1><p>{}</p><p><a href='/auth/login'>Try again</a></p>",
                    escape_html(&e.message)
                )),
            )
                .into_response();
            if e.clear_tx {
                let clear_tx = auth.format_cookie(auth.oidc_tx_cookie_name(), "", 0);
                resp.headers_mut()
                    .append(header::SET_COOKIE, HeaderValue::from_str(&clear_tx).unwrap());
            }
            resp
        }
        Err(_) => text_status(StatusCode::INTERNAL_SERVER_ERROR, "Internal error\n"),
    }
}

async fn auth_logout(
    State(st): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Extension((auth, ident)): Extension<(Arc<AuthManager>, AuthIdentity)>,
) -> Response {
    let client_ip = st.client_ip(&headers, Some(peer.ip())).to_string();
    log_security_audit(&st,
        ident.user.clone(),
        "auth-logout",
        Vec::new(),
        json!({ "sub": ident.sub, "ip": client_ip }),
    );
    let auth_c = Arc::clone(&auth);
    let sid_opt = ident.sid.clone();
    let end_session_url = tokio::task::spawn_blocking(move || {
        if let Some(sid) = sid_opt {
            let _ = auth_c.revoke_session(&sid);
        }
        auth_c.end_session_url()
    })
    .await
    .ok()
    .flatten();
    if let Some(ref sid) = ident.sid {
        let _ = st.session_revoked_tx.send(sid.clone());
    }
    let clear = auth.format_cookie(auth.session_cookie_name(), "", 0);
    let mut resp = Json(json!({ "ok": true, "end_session_url": end_session_url })).into_response();
    resp.headers_mut()
        .append(header::SET_COOKIE, HeaderValue::from_str(&clear).unwrap());
    resp
}

// =============================================================================
// Admin UI & API
// =============================================================================

async fn admin_ui(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if st.auth.is_none() {
        return text_status(StatusCode::NOT_FOUND, "Admin UI is not enabled\n");
    }
    match authenticate(&st, &headers, false).await {
        Ok((_, ident)) if ident.via_cli_token => {
            return json_error(
                StatusCode::FORBIDDEN,
                "CLI tokens cannot access /admin UI; sign in via OIDC",
            );
        }
        Ok(_) => {}
        Err(_) => return Redirect::temporary("/auth/login").into_response(),
    }
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        ADMIN_UI_HTML,
    )
        .into_response()
}

async fn admin_ui_js(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if st.auth.is_none() {
        return text_status(StatusCode::NOT_FOUND, "Admin UI is not enabled\n");
    }
    match authenticate(&st, &headers, false).await {
        Ok((_, ident)) if ident.via_cli_token => {
            return json_error(
                StatusCode::FORBIDDEN,
                "CLI tokens cannot access /admin/app.js; sign in via OIDC",
            );
        }
        Ok(_) => {}
        Err(_) => return text_status(StatusCode::UNAUTHORIZED, "Authentication required\n"),
    }
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        ADMIN_UI_JS,
    )
        .into_response()
}

async fn api_me(
    State(st): State<Arc<AppState>>,
    Extension((auth, ident)): Extension<(Arc<AuthManager>, AuthIdentity)>,
) -> Response {
    let bound_keys = st.bound_keys_for_identity(&auth, &ident);
    let primary_bound = bound_keys.first().cloned();
    Json(json!({
        "user": ident.user,
        "email": ident.email,
        "groups": ident.groups,
        "csrf_token": ident.csrf_token,
        "via_cli_token": ident.via_cli_token,
        "required_group": auth.cfg.required_group,
        "public_base_url": auth.cfg.public_base_url,
        "bound_key_id": primary_bound,
        "bound_key_ids": bound_keys,
        "server_binary": {
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "version": env!("CARGO_PKG_VERSION"),
        },
    }))
    .into_response()
}

async fn api_status(
    State(st): State<Arc<AppState>>,
    Extension((auth, ident)): Extension<(Arc<AuthManager>, AuthIdentity)>,
) -> Response {
    let data_dir = st.data_dir.clone();
    let keys = st.snapshot_keys();
    let active_ks = st.snapshot_active_keyset();
    let dynamic_keys_active = active_ks.is_some();
    let signed_principals_active = active_ks
        .as_ref()
        .is_some_and(|ks| ks.has_signed_principals());
    // Do not expose all maintainers' OIDC subjects/usernames to scoped CLI push tokens
    let bindings_json: Value = if ident.via_cli_token {
        json!({})
    } else if let Some(ref ks) = active_ks
        && ks.has_signed_principals()
    {
        json!(ks.principal_bindings_map())
    } else {
        json!(auth.cfg.key_bindings)
    };

    let auth_st = Arc::clone(&auth);
    let res = tokio::task::spawn_blocking(move || {
        let mut val = build_status_json(&data_dir, &keys, &HashMap::new());
        let hist_revs = auth_st
            .with_read_db(versioning::all_historical_variant_revisions)
            .unwrap_or_default();
        if let Some(obj) = val.as_object_mut() {
            obj.insert("key_bindings".into(), bindings_json);
            let ret = HistoryRetentionPolicy::from_env();
            obj.insert("dynamic_keys_active".into(), json!(dynamic_keys_active));
            obj.insert("signed_principals_active".into(), json!(signed_principals_active));
            obj.insert("history_keep_last".into(), json!(ret.keep_last));
            obj.insert("history_keep_days".into(), json!(ret.keep_days));
            obj.insert("historical_variant_revisions".into(), json!(hist_revs));
        }
        val
    })
    .await;
    match res {
        Ok(val) => Json(val).into_response(),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "status failed"),
    }
}

fn build_status_json(
    data_dir: &Path,
    trusted_keys: &[HybridPublicKey],
    bindings: &HashMap<String, String>,
) -> Value {
    let mut blob_count = 0usize;
    let mut blob_bytes = 0u64;
    if let Ok(rd) = fs::read_dir(data_dir.join("blobs")) {
        for e in rd.flatten() {
            if let Ok(m) = e.metadata()
                && m.is_file()
            {
                blob_count += 1;
                blob_bytes += m.len();
            }
        }
    }

    let idx_path = data_dir.join("packs").join("index.json");
    let idx = read_existing_index(&idx_path);
    let idx_rev = idx.as_ref().map(|i| i.revision).unwrap_or(0);
    let idx_signer = decode_envelope_payload(&idx_path)
        .ok()
        .and_then(|(env, _)| verify_envelope(&env, CTX_INDEX, trusted_keys).ok())
        .map(|(_, kid)| kid);

    let mut packs_out = Vec::new();
    if let Some(ref index) = idx {
        for p in &index.packs {
            let mut vars_out = Vec::new();
            for (vn, vi) in &p.variants {
                let mf_path = data_dir.join("packs").join(&p.name).join(vn).join("manifest.json");
                let mf = read_existing_manifest(&mf_path);
                let signer_kid = decode_envelope_payload(&mf_path)
                    .ok()
                    .and_then(|(env, _)| verify_envelope(&env, CTX_MANIFEST, trusted_keys).ok())
                    .map(|(_, kid)| kid);
                let signer_label = signer_kid.as_deref().and_then(|kid| {
                    trusted_keys
                        .iter()
                        .find(|k| k.key_id == kid)
                        .and_then(|k| k.label.clone())
                });
                vars_out.push(json!({
                    "variant": vn,
                    "url": vi.url,
                    "files": vi.files,
                    "bytes": vi.bytes,
                    "revision": mf.as_ref().map(|m| m.revision).unwrap_or(0),
                    "generated": mf.as_ref().map(|m| m.generated.clone()),
                    "expires": mf.as_ref().and_then(|m| m.expires.clone()),
                    "signer_key_id": signer_kid,
                    "signer_label": signer_label,
                }));
            }
            packs_out.push(json!({
                "name": p.name,
                "minecraft": p.minecraft,
                "loader": p.loader,
                "description": p.description,
                "variants": vars_out,
            }));
        }
    }

    let keys_out: Vec<Value> = trusted_keys
        .iter()
        .map(|k| {
            json!({
                "key_id": k.key_id,
                "label": k.label,
            })
        })
        .collect();

    json!({
        "blob_count": blob_count,
        "blob_bytes": blob_bytes,
        "index_revision": idx_rev,
        "index_signer_key_id": idx_signer,
        "packs": packs_out,
        "trusted_keys": keys_out,
        "key_bindings": bindings,
    })
}

async fn api_pack_variant_detail(
    State(st): State<Arc<AppState>>,
    AxumPath((pack, variant)): AxumPath<(String, String)>,
) -> Response {
    if !is_valid_pack_name(&pack) || !is_valid_variant_name(&variant) {
        return json_error(StatusCode::BAD_REQUEST, "Invalid pack or variant name");
    }
    let mf_path = st
        .data_dir
        .join("packs")
        .join(&pack)
        .join(&variant)
        .join("manifest.json");
    let keys_snap = st.snapshot_keys();
    let res = tokio::task::spawn_blocking(move || -> Result<Value, (StatusCode, &'static str)> {
        let (env, val) = decode_envelope_payload(&mf_path)
            .map_err(|_| (StatusCode::NOT_FOUND, "Manifest not found"))?;
        let manifest = serde_json::from_value::<ManifestPayload>(val)
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Malformed manifest"))?;
        let signer_kid = verify_envelope(&env, CTX_MANIFEST, &keys_snap)
            .map(|(_, k)| k)
            .ok();
        let signer_label = signer_kid.as_deref().and_then(|kid| {
            keys_snap
                .iter()
                .find(|k| k.key_id == kid)
                .and_then(|k| k.label.clone())
        });
        Ok(json!({
            "manifest": manifest,
            "signer_key_id": signer_kid,
            "signer_label": signer_label,
        }))
    })
    .await;
    match res {
        Ok(Ok(val)) => Json(val).into_response(),
        Ok(Err((code, msg))) => json_error(code, msg),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "manifest inspect failed"),
    }
}

#[derive(Deserialize)]
struct BlobCheckReq {
    hashes: Vec<String>,
}

async fn api_blobs_check(
    State(st): State<Arc<AppState>>,
    Json(req): Json<BlobCheckReq>,
) -> Response {
    if req.hashes.len() > MAX_BLOB_CHECK_HASHES {
        return json_error(
            StatusCode::BAD_REQUEST,
            format!("Too many hashes in single check (max {MAX_BLOB_CHECK_HASHES})"),
        );
    }
    for h in &req.hashes {
        if !SHA256_RE.is_match(h) {
            return json_error(StatusCode::BAD_REQUEST, format!("Invalid sha256 '{h}'"));
        }
    }
    let blobs_dir = st.data_dir.join("blobs");
    let draft_blobs_dir = st.data_dir.join(DRAFT_BLOBS_DIR);
    let hashes = req.hashes;
    let res = tokio::task::spawn_blocking(move || {
        let mut missing = Vec::new();
        let mut present = Vec::new();
        for h in hashes {
            if blobs_dir.join(&h).is_file() || draft_blobs_dir.join(&h).is_file() {
                present.push(h);
            } else {
                missing.push(h);
            }
        }
        (missing, present)
    })
    .await;
    match res {
        Ok((missing, present)) => Json(json!({ "missing": missing, "present": present })).into_response(),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "blob check failed"),
    }
}

async fn api_blob_put(
    State(st): State<Arc<AppState>>,
    Extension((auth, _)): Extension<(Arc<AuthManager>, AuthIdentity)>,
    AxumPath(sha): AxumPath<String>,
    req: Request<Body>,
) -> Response {
    if !SHA256_RE.is_match(&sha) {
        return json_error(StatusCode::BAD_REQUEST, "Invalid sha256");
    }
    let pub_dest = st.data_dir.join("blobs").join(&sha);
    let draft_blobs_dir = st.data_dir.join(DRAFT_BLOBS_DIR);
    if let Err(e) = tokio::fs::create_dir_all(&draft_blobs_dir).await {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, format!("mkdir failed: {e}"));
    }
    let _ = fs::set_permissions(&draft_blobs_dir, std::os::unix::fs::PermissionsExt::from_mode(0o700));

    let dest = draft_blobs_dir.join(&sha);
    {
        let data_dir_chk = st.data_dir.clone();
        let pub_chk = pub_dest.clone();
        let dest_chk = dest.clone();
        let sha_chk = sha.clone();
        let auth_chk = Arc::clone(&auth);
        let already_exists = tokio::task::spawn_blocking(move || -> Result<bool, String> {
            let _pl = PublishLock::acquire(&data_dir_chk)?;
            if pub_chk.is_file() || dest_chk.is_file() {
                let _ = auth_chk.with_db(|c| {
                    versioning::clear_pruned_flag_for_blobs_with_conn(c, &[sha_chk])
                });
                Ok(true)
            } else {
                Ok(false)
            }
        })
        .await;
        match already_exists {
            Ok(Ok(true)) => {
                return (StatusCode::OK, Json(json!({ "sha256": sha, "status": "exists" }))).into_response();
            }
            Ok(Ok(false)) => {}
            Ok(Err(e)) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, e),
            Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "blob check failed"),
        }
    }

    // Reject early if staging directory + in-flight uploads are already at/over quota
    let max_draft_bytes = st.max_draft_blob_bytes;
    let draft_dir_check = draft_blobs_dir.clone();
    let q_lock_pre = Arc::clone(&st.draft_quota_lock);
    let cur_staged = tokio::task::spawn_blocking(move || {
        let _ql = q_lock_pre.lock();
        dir_total_bytes(&draft_dir_check)
    })
    .await
    .unwrap_or(0);
    let in_flight = st.draft_reserved_bytes.load(std::sync::atomic::Ordering::Acquire);
    if cur_staged.saturating_add(in_flight) >= max_draft_bytes {
        return json_error(
            StatusCode::INSUFFICIENT_STORAGE,
            format!("Staging storage quota reached ({max_draft_bytes} bytes); publish pending drafts or run GC"),
        );
    }

    // stream_body_to_temp wraps the temp path in TempFileGuard so client disconnects never leak files.
    // Uploaded blobs are staged privately in data/draft-blobs/ and only promoted to public /files/<sha>
    // once a cryptographically signed manifest referencing them is committed.
    let remaining_quota = max_draft_bytes.saturating_sub(cur_staged.saturating_add(in_flight));
    let effective_limit = MAX_BLOB_UPLOAD_BYTES.min(remaining_quota);
    let streamed = match stream_body_to_temp(
        &st,
        &format!("upload-{sha}"),
        effective_limit,
        Some((cur_staged, max_draft_bytes)),
        req.into_body(),
    )
    .await
    {
        Ok(v) => v,
        Err(r) => return r,
    };
    let got = streamed.sha256.clone();
    let size = streamed.size;

    if got != sha {
        return json_error(
            StatusCode::BAD_REQUEST,
            format!("SHA-256 mismatch: URL said {sha}, uploaded bytes hash to {got}"),
        );
    }

    let tmp_path = streamed.file.0.clone();
    let q_lock = Arc::clone(&st.draft_quota_lock);
    let data_dir_clear = st.data_dir.clone();
    let sha_clear = sha.clone();
    let res = tokio::task::spawn_blocking(move || -> Result<(), (StatusCode, String)> {
        let _keep = streamed;
        let _pl = PublishLock::acquire(&data_dir_clear)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
        let _ql = q_lock
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "quota lock poisoned".into()))?;
        if !pub_dest.exists() && !dest.exists() {
            if dir_total_bytes(&draft_blobs_dir).saturating_add(size) > max_draft_bytes {
                return Err((
                    StatusCode::INSUFFICIENT_STORAGE,
                    format!("Staging storage quota exceeded ({max_draft_bytes} bytes); run GC to free space"),
                ));
            }
            match fs::hard_link(&tmp_path, &dest) {
                Ok(()) => {
                    let _ = fsync_dir(&draft_blobs_dir);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(_) => {
                    if !dest.exists() {
                        fs::rename(&tmp_path, &dest)
                            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("rename staged blob: {e}")))?;
                        let _ = fsync_dir(&draft_blobs_dir);
                    }
                }
            }
        }
        let _ = auth.with_db(|c| {
            versioning::clear_pruned_flag_for_blobs_with_conn(c, &[sha_clear])
        });
        Ok(())
    })
    .await;
    match res {
        Ok(Ok(())) => (StatusCode::CREATED, Json(json!({ "sha256": sha, "size": size }))).into_response(),
        Ok(Err((code, e))) => json_error(code, e),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "blob finalize failed"),
    }
}

async fn api_bundle_preview(
    State(st): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension((auth, ident)): Extension<(Arc<AuthManager>, AuthIdentity)>,
    req: Request<Body>,
) -> Response {
    let client_ip = st.client_ip(req.headers(), Some(peer.ip())).to_string();
    let via = if ident.via_cli_token { "cli-token" } else { "oidc-ui" };
    let bound = match st.resolve_required_keys_for_identity(&auth, &ident) {
        Ok(opt) => opt,
        Err(e) => {
            log_security_audit(&st,
                ident.user.clone(),
                "bundle-preview-rejected",
                Vec::new(),
                json!({ "auth_via": via, "ip": client_ip, "reason": e }),
            );
            return json_error(StatusCode::FORBIDDEN, e);
        }
    };
    let Ok(bundle_permit) = Arc::clone(&st.bundle_semaphore).try_acquire_owned() else {
        return json_error(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many concurrent bundle uploads; please retry shortly",
        );
    };
    let bundle_limit = MAX_BUNDLE_UPLOAD_BYTES.min(st.max_tmp_bytes);
    let streamed =
        match stream_body_to_temp(&st, "bundle-prev", bundle_limit, None, req.into_body()).await {
            Ok(v) => v,
            Err(r) => return r,
        };
    let data_dir = st.data_dir.clone();
    let Some(active_ks) = st.snapshot_active_keyset() else {
        return json_error(
            StatusCode::FORBIDDEN,
            "No verified operational keyset (/client/keys.json) is active; commit Root v1 and an operational keyset proposal first",
        );
    };
    let insecure_dev = st.insecure_dev;

    let res = tokio::task::spawn_blocking(move || {
        let _keep = (&streamed, bundle_permit);
        let policy = TrustPolicy::Dynamic(&active_ks);
        preview_psbundle_file_with_policy(&streamed.file.0, &data_dir, &policy, bound.as_deref(), insecure_dev)
    })
    .await;
    match res {
        Ok(Ok(prev)) => Json(prev).into_response(),
        Ok(Err(e)) => {
            log_security_audit(&st,
                ident.user.clone(),
                "bundle-preview-rejected",
                Vec::new(),
                json!({ "auth_via": via, "ip": client_ip, "reason": e }),
            );
            json_error(StatusCode::BAD_REQUEST, e)
        }
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "preview panicked"),
    }
}

async fn api_bundle_apply(
    State(st): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension((auth, ident)): Extension<(Arc<AuthManager>, AuthIdentity)>,
    req: Request<Body>,
) -> Response {
    let client_ip = st.client_ip(req.headers(), Some(peer.ip())).to_string();
    let via_str = if ident.via_cli_token { "cli-token" } else { "oidc-ui" };
    let bound = match st.resolve_required_keys_for_identity(&auth, &ident) {
        Ok(opt) => opt,
        Err(e) => {
            log_security_audit(&st,
                ident.user.clone(),
                "bundle-apply-rejected",
                Vec::new(),
                json!({ "auth_via": via_str, "ip": client_ip, "reason": e }),
            );
            return json_error(StatusCode::FORBIDDEN, e);
        }
    };
    let Ok(bundle_permit) = Arc::clone(&st.bundle_semaphore).try_acquire_owned() else {
        return json_error(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many concurrent bundle uploads; please retry shortly",
        );
    };
    let bundle_limit = MAX_BUNDLE_UPLOAD_BYTES.min(st.max_tmp_bytes);
    let streamed =
        match stream_body_to_temp(&st, "bundle-apply", bundle_limit, None, req.into_body()).await {
            Ok(v) => v,
            Err(r) => return r,
        };
    let data_dir = st.data_dir.clone();
    let Some(active_ks) = st.snapshot_active_keyset() else {
        return json_error(
            StatusCode::FORBIDDEN,
            "No verified operational keyset (/client/keys.json) is active; commit Root v1 and an operational keyset proposal first",
        );
    };
    let user = ident.user.clone();
    let via = via_str.to_string();
    let insecure_dev = st.insecure_dev;

    let res = tokio::task::spawn_blocking(move || {
        let _keep = (&streamed, bundle_permit);
        let policy = TrustPolicy::Dynamic(&active_ks);
        apply_psbundle_file_with_policy(&streamed.file.0, &data_dir, &policy, bound.as_deref(), &user, &via, insecure_dev)
    })
    .await;
    match res {
        Ok(Ok(prev)) => {
            let auth_fts = Arc::clone(&auth);
            let dd_fts = st.data_dir.clone();
            let ks_fts = st.snapshot_keys();
            let _ = tokio::task::spawn_blocking(move || {
                let (rev, rows) = search::collect_fts_snapshot(&dd_fts, &ks_fts);
                auth_fts.with_db(|c| search::write_fts_snapshot(c, rev.as_deref(), &rows))
            })
            .await;
            st.emit_event(
                "packs",
                format!("remote-{}", prev.action),
                ident.user.clone(),
                None,
                Some(format!("Published release (index rev {})", prev.index_new_revision)),
            );
            Json(prev).into_response()
        }
        Ok(Err(e)) => {
            log_security_audit(&st,
                ident.user.clone(),
                "bundle-apply-rejected",
                Vec::new(),
                json!({ "auth_via": via_str, "ip": client_ip, "reason": e }),
            );
            json_error(StatusCode::BAD_REQUEST, e)
        }
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "apply panicked"),
    }
}

async fn api_publish_commit(
    State(st): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Extension((auth, ident)): Extension<(Arc<AuthManager>, AuthIdentity)>,
    Json(req): Json<PublishCommitRequest>,
) -> Response {
    let client_ip = st.client_ip(&headers, Some(peer.ip())).to_string();
    let data_dir = st.data_dir.clone();
    let via_str = if ident.via_cli_token { "cli-token" } else { "oidc-ui" };
    let bound = match st.resolve_required_keys_for_identity(&auth, &ident) {
        Ok(opt) => opt,
        Err(e) => {
            log_security_audit(&st,
                ident.user.clone(),
                "publish-rejected",
                Vec::new(),
                json!({ "auth_via": via_str, "ip": client_ip, "reason": e }),
            );
            return json_error(StatusCode::FORBIDDEN, e);
        }
    };
    let Some(active_ks) = st.snapshot_active_keyset() else {
        return json_error(
            StatusCode::FORBIDDEN,
            "No verified operational keyset (/client/keys.json) is active; commit Root v1 and an operational keyset proposal first",
        );
    };
    let user = ident.user.clone();
    let via = via_str.to_string();
    let insecure_dev = st.insecure_dev;

    let res = tokio::task::spawn_blocking(move || {
        let policy = TrustPolicy::Dynamic(&active_ks);
        apply_commit_request_with_policy(req, &data_dir, &policy, bound.as_deref(), &user, &via, insecure_dev)
    })
    .await;
    match res {
        Ok(Ok(prev)) => {
            let auth_fts = Arc::clone(&auth);
            let dd_fts = st.data_dir.clone();
            let ks_fts = st.snapshot_keys();
            let _ = tokio::task::spawn_blocking(move || {
                let (rev, rows) = search::collect_fts_snapshot(&dd_fts, &ks_fts);
                auth_fts.with_db(|c| search::write_fts_snapshot(c, rev.as_deref(), &rows))
            })
            .await;
            st.emit_event(
                "packs",
                format!("push-{}", prev.action),
                ident.user.clone(),
                None,
                Some(format!("Pushed release (index rev {})", prev.index_new_revision)),
            );
            Json(prev).into_response()
        }
        Ok(Err(e)) => {
            log_security_audit(&st,
                ident.user.clone(),
                "publish-rejected",
                Vec::new(),
                json!({ "auth_via": via_str, "ip": client_ip, "reason": e }),
            );
            json_error(StatusCode::BAD_REQUEST, e)
        }
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "commit panicked"),
    }
}

struct VerifyFlagGuard(Arc<std::sync::atomic::AtomicBool>);
impl Drop for VerifyFlagGuard {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::Release);
    }
}

async fn api_client_status(
    State(st): State<Arc<AppState>>,
    Extension((_auth, ident)): Extension<(Arc<AuthManager>, AuthIdentity)>,
) -> Response {
    let data_dir = st.data_dir.clone();
    let pinned = st.pinned_root_path.clone();
    let origin = st.public_origin.clone();
    let insecure_dev = st.insecure_dev;
    let via_cli_token = ident.via_cli_token;
    let res = tokio::task::spawn_blocking(move || {
        let mut val = crate::client_trust::build_client_status_json(
            &data_dir,
            pinned.as_deref(),
            origin.as_deref(),
            insecure_dev,
        );
        // Consistent with /api/admin/status: omit maintainers' OIDC principal bindings from CLI token responses
        if via_cli_token
            && let Some(keys_arr) = val
                .get_mut("keys")
                .and_then(Value::as_object_mut)
                .and_then(|k| k.get_mut("keys"))
                .and_then(Value::as_array_mut)
        {
            for entry in keys_arr {
                if let Some(obj) = entry.as_object_mut() {
                    obj.remove("principals");
                }
            }
        }
        val
    })
    .await;
    match res {
        Ok(v) => Json(v).into_response(),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "status panicked"),
    }
}

fn parse_streamed_proposal(path: &Path) -> Result<crate::client_trust::ProposalFile, String> {
    let f = fs::File::open(path).map_err(|e| format!("open streamed proposal: {e}"))?;
    let reader = std::io::BufReader::new(f);
    serde_json::from_reader(reader).map_err(|e| format!("invalid proposal JSON: {e}"))
}

async fn api_client_proposal_preview(
    State(st): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension((_auth, ident)): Extension<(Arc<AuthManager>, AuthIdentity)>,
    req: Request<Body>,
) -> Response {
    let client_ip = st.client_ip(req.headers(), Some(peer.ip())).to_string();
    let via = if ident.via_cli_token { "cli-token" } else { "oidc-ui" };
    let Ok(proposal_permit) = Arc::clone(&st.proposal_semaphore).try_acquire_owned() else {
        return json_error(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many concurrent proposal uploads; please retry shortly",
        );
    };
    let proposal_limit = (MAX_PROPOSAL_UPLOAD_BYTES as u64).min(st.max_tmp_bytes);
    let streamed = match stream_body_to_temp(&st, "proposal-prev", proposal_limit, None, req.into_body()).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let data_dir = st.data_dir.clone();
    let pinned = st.pinned_root_path.clone();
    let origin = st.public_origin.clone();
    let insecure_dev = st.insecure_dev;
    let user_log = ident.user.clone();
    let res = tokio::task::spawn_blocking(move || -> Result<crate::client_trust::ProposalPreview, (StatusCode, String)> {
        let _keep = (&streamed, proposal_permit);
        let prop = parse_streamed_proposal(&streamed.file.0)
            .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
        if let Err(e) = cli_token_allows_proposal_kind(&ident, &prop.kind) {
            return Err((StatusCode::FORBIDDEN, e));
        }
        crate::client_trust::preview_client_proposal(
            &data_dir,
            pinned.as_deref(),
            origin.as_deref(),
            &prop,
            insecure_dev,
        )
        .map_err(|e| (StatusCode::BAD_REQUEST, e))
    })
    .await;
    match res {
        Ok(Ok(preview)) => Json(preview).into_response(),
        Ok(Err((code, e))) => {
            log_security_audit(
                &st,
                user_log,
                "client-proposal-preview-rejected",
                Vec::new(),
                json!({ "auth_via": via, "ip": client_ip, "status": code.as_u16(), "reason": e }),
            );
            json_error(code, e)
        }
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "preview panicked"),
    }
}

async fn api_client_proposal_apply(
    State(st): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension((_auth, ident)): Extension<(Arc<AuthManager>, AuthIdentity)>,
    req: Request<Body>,
) -> Response {
    let client_ip = st.client_ip(req.headers(), Some(peer.ip())).to_string();
    let via = if ident.via_cli_token { "cli-token" } else { "oidc-ui" };
    let Ok(proposal_permit) = Arc::clone(&st.proposal_semaphore).try_acquire_owned() else {
        return json_error(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many concurrent proposal uploads; please retry shortly",
        );
    };
    let proposal_limit = (MAX_PROPOSAL_UPLOAD_BYTES as u64).min(st.max_tmp_bytes);
    let streamed = match stream_body_to_temp(&st, "proposal-apply", proposal_limit, None, req.into_body()).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let st_bg = Arc::clone(&st);
    let actor = ident.user.clone();
    let actor_ev = ident.user.clone();
    let res = tokio::task::spawn_blocking(move || -> Result<crate::client_trust::ProposalApplyResult, (StatusCode, String)> {
        let _keep = (&streamed, proposal_permit);
        let prop = parse_streamed_proposal(&streamed.file.0)
            .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
        if let Err(e) = cli_token_allows_proposal_kind(&ident, &prop.kind) {
            return Err((StatusCode::FORBIDDEN, e));
        }
        if ident.via_cli_token && prop.kind == "root" && st_bg.pinned_root_path.is_none() {
            return Err((
                StatusCode::FORBIDDEN,
                "CLI tokens cannot bootstrap unpinned Root metadata; configure PACKSYNC_ROOT_KEYS first".into(),
            ));
        }
        let applied = crate::client_trust::apply_client_proposal(
            &st_bg.data_dir,
            st_bg.pinned_root_path.as_deref(),
            st_bg.public_origin.as_deref(),
            &prop,
            st_bg.insecure_dev,
            &actor,
        )
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
        if applied.kind == "keys" {
            st_bg.refresh_dynamic_keys_from_disk().map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("committed keys.json, but failed to refresh in-memory server keyset: {e}"),
                )
            })?;
        } else if applied.kind == "root" {
            // Re-verify existing keys.json against the newly rotated Root immediately; if old Root keys
            // were rotated out, refresh_dynamic_keys_from_disk() clears stale operational keys in memory.
            if let Err(e) = st_bg.refresh_dynamic_keys_from_disk() {
                eprintln!(
                    "WARNING: Root rotated to v{}; existing keys.json invalidated in memory until re-signed ({e})",
                    applied.version_or_revision
                );
            }
        }
        Ok(applied)
    })
    .await;
    match res {
        Ok(Ok(applied)) => {
            st.emit_event(
                "client",
                format!("client-{}-update", applied.kind),
                &actor_ev,
                Some(applied.committed_path.clone()),
                Some(format!("Committed {} (v/rev {})", applied.committed_path, applied.version_or_revision)),
            );
            Json(applied).into_response()
        }
        Ok(Err((code, e))) => {
            log_security_audit(
                &st,
                actor_ev,
                "client-proposal-apply-rejected",
                Vec::new(),
                json!({ "auth_via": via, "ip": client_ip, "status": code.as_u16(), "reason": e }),
            );
            json_error(code, e)
        }
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "apply panicked"),
    }
}

async fn api_verify(State(st): State<Arc<AppState>>) -> Response {
    if st
        .verify_in_progress
        .compare_exchange(
            false,
            true,
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
        )
        .is_err()
    {
        return json_error(StatusCode::CONFLICT, "Verification is already running");
    }
    let _flag_guard = VerifyFlagGuard(Arc::clone(&st.verify_in_progress));
    let data_dir = st.data_dir.clone();
    let pinned_root = st.pinned_root_path.clone();
    let origin = st.public_origin.clone();
    let insecure_dev = st.insecure_dev;
    let res = tokio::task::spawn_blocking(move || {
        crate::storage::verify_data_report_with_root(
            &data_dir,
            pinned_root.as_deref(),
            origin.as_deref(),
            insecure_dev,
        )
    })
    .await;
    match res {
        Ok(Ok(rep)) => Json(rep).into_response(),
        Ok(Err(e)) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "verify panicked"),
    }
}

#[derive(Deserialize)]
struct GcReq {
    grace_secs: u64,
    dry_run: bool,
    #[serde(default)]
    history_keep_last: Option<usize>,
    #[serde(default)]
    history_keep_days: Option<u64>,
}

async fn api_gc(
    State(st): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Extension((_auth, ident)): Extension<(Arc<AuthManager>, AuthIdentity)>,
    Json(req): Json<GcReq>,
) -> Response {
    let client_ip = st.client_ip(&headers, Some(peer.ip())).to_string();
    let data_dir = st.data_dir.clone();
    let defaults = HistoryRetentionPolicy::from_env();
    let retention = HistoryRetentionPolicy {
        keep_last: req.history_keep_last.unwrap_or(defaults.keep_last),
        keep_days: req.history_keep_days.unwrap_or(defaults.keep_days),
    };
    let res = tokio::task::spawn_blocking(move || {
        gc_data_report_with_retention(&data_dir, req.grace_secs, req.dry_run, retention)
    })
    .await;
    match res {
        Ok(Ok(rep)) => {
            let actor = ident.user.clone();
            let dry_run = rep.dry_run;
            let deleted_n = rep.deleted_blobs.len();
            log_security_audit(&st,
                ident.user,
                "gc",
                Vec::new(),
                json!({
                    "ip": client_ip,
                    "dry_run": rep.dry_run,
                    "grace_secs": rep.grace_secs,
                    "history_keep_last": rep.history_keep_last,
                    "history_keep_days": rep.history_keep_days,
                    "deleted_count": deleted_n,
                    "freed_bytes": rep.freed_bytes,
                }),
            );
            if !dry_run {
                st.emit_event(
                    "storage",
                    "gc",
                    actor,
                    None,
                    Some(format!("Ran GC ({deleted_n} blob(s) deleted)")),
                );
            }
            Json(rep).into_response()
        }
        Ok(Err(e)) => json_error(StatusCode::BAD_REQUEST, e),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "gc panicked"),
    }
}

fn read_audit_tail(path: &Path, max_bytes: u64, limit: usize) -> Vec<Value> {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut f) = fs::File::open(path) else {
        return Vec::new();
    };
    let Ok(meta) = f.metadata() else {
        return Vec::new();
    };
    let len = meta.len();
    let mut skipped_partial = false;
    if len > max_bytes {
        if f.seek(SeekFrom::Start(len - max_bytes)).is_err() {
            return Vec::new();
        }
        skipped_partial = true;
    }
    let mut buf = Vec::new();
    if f.take(max_bytes).read_to_end(&mut buf).is_err() {
        return Vec::new();
    }
    let raw = String::from_utf8_lossy(&buf);
    let mut lines = raw.lines();
    if skipped_partial {
        let _ = lines.next(); // drop potentially truncated first line
    }
    let mut entries: Vec<Value> = lines
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .collect();
    entries.reverse();
    entries.truncate(limit);
    entries
}

async fn api_audit(State(st): State<Arc<AppState>>) -> Response {
    let path = st.data_dir.join("publish.log");
    let res = tokio::task::spawn_blocking(move || read_audit_tail(&path, MAX_AUDIT_TAIL_BYTES, 100)).await;
    match res {
        Ok(entries) => Json(entries).into_response(),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "audit read failed"),
    }
}

#[derive(Deserialize)]
struct MintTokenReq {
    #[serde(default)]
    label: String,
    #[serde(default = "default_ttl")]
    ttl_mins: i64,
    #[serde(default)]
    scope: Option<String>,
}
fn default_ttl() -> i64 {
    15
}

#[derive(Serialize)]
struct MintTokenResp {
    token: String,
    info: crate::oidc::CliTokenView,
}

async fn api_tokens_list(
    Extension((auth, ident)): Extension<(Arc<AuthManager>, AuthIdentity)>,
) -> Response {
    let sub = ident.sub;
    let user = ident.user;
    match tokio::task::spawn_blocking(move || auth.list_cli_tokens(sub.as_deref(), &user)).await {
        Ok(list) => Json(list).into_response(),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "token list failed"),
    }
}

#[derive(Deserialize)]
struct ExpiredTokensQuery {
    user: Option<String>,
    #[serde(default = "default_page")]
    page: u32,
    #[serde(default = "default_per_page")]
    per_page: u32,
}
fn default_page() -> u32 { 1 }
fn default_per_page() -> u32 { 10 }

async fn api_tokens_expired(
    Extension((auth, ident)): Extension<(Arc<AuthManager>, AuthIdentity)>,
    Query(q): Query<ExpiredTokensQuery>,
) -> Response {
    if ident.via_cli_token {
        return json_error(
            StatusCode::FORBIDDEN,
            "CLI tokens cannot inspect expired token history; sign in via OIDC in /admin",
        );
    }
    let current_user = ident.user;
    let req_user = q.user;
    let page = q.page;
    let per_page = q.per_page;
    match tokio::task::spawn_blocking(move || {
        auth.list_expired_cli_tokens(req_user.as_deref(), &current_user, page, per_page)
    })
    .await
    {
        Ok(res) => Json(res).into_response(),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "expired token query failed"),
    }
}

async fn api_events(
    State(st): State<Arc<AppState>>,
    Extension((auth, ident)): Extension<(Arc<AuthManager>, AuthIdentity)>,
) -> Response {
    if ident.via_cli_token {
        return json_error(
            StatusCode::FORBIDDEN,
            "CLI tokens cannot subscribe to admin event streams",
        );
    }
    let Some(sid) = ident.sid.clone() else {
        return json_error(StatusCode::UNAUTHORIZED, "Invalid session");
    };
    let user = ident.user.clone();
    let Ok(permit) = Arc::clone(&st.sse_semaphore).try_acquire_owned() else {
        return json_error(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many concurrent admin event streams",
        );
    };
    let rx = st.events_tx.subscribe();
    let revoked_rx = st.session_revoked_tx.subscribe();
    let shutdown_rx = st.shutdown_rx.clone();
    let mut sess_check = tokio::time::interval(std::time::Duration::from_secs(15));
    sess_check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    sess_check.tick().await;
    let ready_payload = json!({
        "ok": true,
        "ts": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
    })
    .to_string();
    let initial = futures_util::stream::once(async move {
        Ok::<Event, std::convert::Infallible>(Event::default().event("ready").data(ready_payload))
    });
    let updates = futures_util::stream::unfold(
        (rx, revoked_rx, shutdown_rx, sess_check, auth, sid, user, permit),
        |(mut rx, mut revoked_rx, mut shutdown_rx, mut sess_check, auth, sid, user, permit)| async move {
            loop {
                if *shutdown_rx.borrow() {
                    return None;
                }
                tokio::select! {
                    res = rx.recv() => match res {
                        Ok(ev) => {
                            let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".into());
                            return Some((
                                Ok::<Event, std::convert::Infallible>(Event::default().event("update").data(data)),
                                (rx, revoked_rx, shutdown_rx, sess_check, auth, sid, user, permit),
                            ));
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                            let data = json!({
                                "kind": "resync",
                                "action": "resync",
                                "actor": "",
                                "ts": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                            })
                            .to_string();
                            return Some((
                                Ok::<Event, std::convert::Infallible>(Event::default().event("update").data(data)),
                                (rx, revoked_rx, shutdown_rx, sess_check, auth, sid, user, permit),
                            ));
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                    },
                    rev = revoked_rx.recv() => match rev {
                        Ok(rev_sid) if rev_sid == sid => return None,
                        Ok(_) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                            let a = Arc::clone(&auth);
                            let s = sid.clone();
                            let u = user.clone();
                            let active = tokio::task::spawn_blocking(move || a.is_session_active(&s, &u))
                                .await
                                .unwrap_or(false);
                            if !active {
                                return None;
                            }
                            continue;
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                    },
                    _ = sess_check.tick() => {
                        let a = Arc::clone(&auth);
                        let s = sid.clone();
                        let u = user.clone();
                        let active = tokio::task::spawn_blocking(move || a.is_session_active(&s, &u))
                            .await
                            .unwrap_or(false);
                        if !active {
                            return None;
                        }
                        continue;
                    }
                    _ = shutdown_rx.changed() => return None,
                }
            }
        },
    );
    let stream = initial.chain(updates);
    let sse = Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(std::time::Duration::from_secs(20))
            .text("keepalive"),
    );
    let mut resp = sse.into_response();
    resp.headers_mut()
        .insert("x-accel-buffering", HeaderValue::from_static("no"));
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

async fn api_tokens_mint(
    State(st): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Extension((auth, ident)): Extension<(Arc<AuthManager>, AuthIdentity)>,
    Json(req): Json<MintTokenReq>,
) -> Response {
    if ident.via_cli_token {
        return json_error(
            StatusCode::FORBIDDEN,
            "CLI tokens cannot mint other CLI tokens; sign in via OIDC in /admin",
        );
    }
    let client_ip = st.client_ip(&headers, Some(peer.ip())).to_string();
    let user_log = ident.user.clone();
    let sub_log = ident.sub.clone();
    let validated_scope = match crate::oidc::normalize_cli_token_scope(req.scope.as_deref()) {
        Ok(sc) => sc,
        Err(e) => return json_error(StatusCode::BAD_REQUEST, e),
    };
    let res = tokio::task::spawn_blocking(move || auth.mint_cli_token_scoped(&ident, req.label, req.ttl_mins, Some(&validated_scope))).await;
    match res {
        Ok(Ok((token, info))) => {
            let actor = user_log.clone();
            log_security_audit(&st,
                user_log,
                "token-mint",
                Vec::new(),
                json!({
                    "sub": sub_log,
                    "ip": client_ip,
                    "token_id": info.id,
                    "label": info.label,
                    "scope": info.scope,
                    "expires_at": info.expires_at,
                }),
            );
            st.emit_event("tokens", "token-mint", actor, None, None);
            Json(MintTokenResp { token, info }).into_response()
        }
        Ok(Err(e)) => {
            let status = if e.contains("limit reached") {
                StatusCode::TOO_MANY_REQUESTS
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            json_error(status, e)
        }
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "token mint failed"),
    }
}

async fn api_tokens_revoke(
    State(st): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Extension((auth, ident)): Extension<(Arc<AuthManager>, AuthIdentity)>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let client_ip = st.client_ip(&headers, Some(peer.ip())).to_string();
    let sub = ident.sub.clone();
    let user = ident.user.clone();
    let id_log = id.clone();
    match tokio::task::spawn_blocking(move || auth.revoke_cli_token(sub.as_deref(), &user, &id)).await {
        Ok(true) => {
            let actor = ident.user.clone();
            log_security_audit(&st,
                ident.user,
                "token-revoke",
                Vec::new(),
                json!({ "sub": ident.sub, "ip": client_ip, "token_id": id_log }),
            );
            st.emit_event("tokens", "token-revoke", actor, None, None);
            Json(json!({ "ok": true })).into_response()
        }
        Ok(false) => json_error(StatusCode::NOT_FOUND, "Token not found"),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "token revoke failed"),
    }
}


// =============================================================================
// Pack Builder & Modrinth Integration API
// =============================================================================

#[derive(Deserialize)]
struct ModrinthSearchQuery {
    #[serde(default)]
    q: String,
    #[serde(default)]
    minecraft: Option<String>,
    #[serde(default)]
    loader: Option<String>,
    #[serde(default = "default_limit")]
    limit: usize,
}
fn default_limit() -> usize { 15 }

async fn api_modrinth_search(
    State(st): State<Arc<AppState>>,
    Query(q): Query<ModrinthSearchQuery>,
) -> Response {
    let Ok(permit) = Arc::clone(&st.modrinth_semaphore).try_acquire_owned() else {
        return json_error(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many concurrent Modrinth lookups; please retry shortly",
        );
    };
    let res = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        builder::modrinth_search(&q.q, q.minecraft.as_deref(), q.loader.as_deref(), q.limit)
    })
    .await;
    match res {
        Ok(Ok(val)) => Json(val).into_response(),
        Ok(Err(e)) => json_error(StatusCode::BAD_GATEWAY, e),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "modrinth search failed"),
    }
}

#[derive(Deserialize)]
struct ModrinthVersionsQuery {
    #[serde(default)]
    minecraft: Option<String>,
    #[serde(default)]
    loader: Option<String>,
}


async fn api_modrinth_project(
    State(st): State<Arc<AppState>>,
    AxumPath(project_id): AxumPath<String>,
) -> Response {
    let Ok(permit) = Arc::clone(&st.modrinth_semaphore).try_acquire_owned() else {
        return json_error(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many concurrent Modrinth lookups; please retry shortly",
        );
    };
    let res = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        builder::modrinth_project(&project_id)
    })
    .await;
    match res {
        Ok(Ok(val)) => Json(val).into_response(),
        Ok(Err(e)) => json_error(StatusCode::BAD_GATEWAY, e),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "modrinth project failed"),
    }
}

async fn api_modrinth_versions(
    State(st): State<Arc<AppState>>,
    AxumPath(project_id): AxumPath<String>,
    Query(q): Query<ModrinthVersionsQuery>,
) -> Response {
    let Ok(permit) = Arc::clone(&st.modrinth_semaphore).try_acquire_owned() else {
        return json_error(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many concurrent Modrinth lookups; please retry shortly",
        );
    };
    let res = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        builder::modrinth_versions(&project_id, q.minecraft.as_deref(), q.loader.as_deref())
    })
    .await;
    match res {
        Ok(Ok(val)) => Json(val).into_response(),
        Ok(Err(e)) => json_error(StatusCode::BAD_GATEWAY, e),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "modrinth versions failed"),
    }
}

#[derive(Deserialize)]
struct ModrinthResolveReq {
    version_id: String,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    client_side: Option<String>,
    #[serde(default)]
    server_side: Option<String>,
}


#[derive(Deserialize)]
struct ModrinthDepsReq {
    version_id: String,
    #[serde(default)]
    minecraft: Option<String>,
    #[serde(default)]
    loader: Option<String>,
    #[serde(default)]
    existing_project_ids: Vec<String>,
    #[serde(default)]
    existing_paths: Vec<String>,
}

async fn api_modrinth_deps(
    State(st): State<Arc<AppState>>,
    Json(req): Json<ModrinthDepsReq>,
) -> Response {
    let Ok(permit) = Arc::clone(&st.modrinth_semaphore).try_acquire_owned() else {
        return json_error(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many concurrent Modrinth lookups; please retry shortly",
        );
    };
    let res = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        builder::modrinth_required_deps(
            &req.version_id,
            req.minecraft.as_deref(),
            req.loader.as_deref(),
            &req.existing_project_ids,
            &req.existing_paths,
        )
    })
    .await;
    match res {
        Ok(Ok(deps)) => Json(json!({ "dependencies": deps })).into_response(),
        Ok(Err(e)) => json_error(StatusCode::BAD_REQUEST, e),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "modrinth deps failed"),
    }
}

async fn api_modrinth_resolve(
    State(st): State<Arc<AppState>>,
    Json(req): Json<ModrinthResolveReq>,
) -> Response {
    let Ok(permit) = Arc::clone(&st.modrinth_semaphore).try_acquire_owned() else {
        return json_error(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many concurrent Modrinth downloads; please retry shortly",
        );
    };
    let res = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        builder::modrinth_resolve_version(
            &req.version_id,
            req.title,
            req.client_side,
            req.server_side,
        )
    })
    .await;
    match res {
        Ok(Ok(df)) => Json(df).into_response(),
        Ok(Err(e)) => json_error(StatusCode::BAD_REQUEST, e),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "modrinth resolve failed"),
    }
}

async fn api_drafts_list(
    Extension((auth, _)): Extension<(Arc<AuthManager>, AuthIdentity)>,
) -> Response {
    match tokio::task::spawn_blocking(move || auth.with_read_db(builder::list_drafts)).await {
        Ok(Ok(list)) => Json(list).into_response(),
        Ok(Err(e)) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "draft list failed"),
    }
}

async fn api_draft_get(
    Extension((auth, _)): Extension<(Arc<AuthManager>, AuthIdentity)>,
    AxumPath(name): AxumPath<String>,
) -> Response {
    match tokio::task::spawn_blocking(move || auth.with_read_db(|c| builder::get_draft(c, &name))).await {
        Ok(Ok(Some(d))) => Json(d).into_response(),
        Ok(Ok(None)) => json_error(StatusCode::NOT_FOUND, "Draft not found"),
        Ok(Err(e)) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "draft get failed"),
    }
}

async fn api_draft_files_search(
    Extension((auth, _)): Extension<(Arc<AuthManager>, AuthIdentity)>,
    AxumPath(name): AxumPath<String>,
    Query(q): Query<PackSearchQuery>,
) -> Response {
    if !is_valid_pack_name(&name) {
        return json_error(StatusCode::BAD_REQUEST, "Invalid draft name");
    }
    let query_str = q.q.clone();
    let res = tokio::task::spawn_blocking(move || -> Result<Vec<String>, (StatusCode, String)> {
        let draft = match auth.with_read_db(|c| builder::get_draft(c, &name)) {
            Ok(Some(d)) => d,
            Ok(None) => return Err((StatusCode::NOT_FOUND, "Draft not found".into())),
            Err(e) => return Err((StatusCode::INTERNAL_SERVER_ERROR, e)),
        };
        if !draft.files.is_empty() {
            let fts_count = auth
                .with_read_db(|c| search::draft_fts_row_count(c, &name))
                .unwrap_or(0);
            if fts_count as usize != draft.files.len() {
                let _ = auth.with_db(|c| search::sync_draft_files_fts(c, &name, &draft.files));
            }
        }
        let paths = auth
            .with_read_db(|c| search::query_draft_files_fts(c, &name, &query_str))
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
        Ok(paths)
    })
    .await;
    match res {
        Ok(Ok(paths)) => Json(json!({ "query": q.q, "paths": paths })).into_response(),
        Ok(Err((code, msg))) => json_error(code, msg),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "draft search failed"),
    }
}

async fn api_draft_put(
    State(st): State<Arc<AppState>>,
    Extension((auth, ident)): Extension<(Arc<AuthManager>, AuthIdentity)>,
    AxumPath(name): AxumPath<String>,
    Json(mut draft): Json<DraftPack>,
) -> Response {
    if draft.name != name {
        draft.name = name;
    }
    let data_dir = st.data_dir.clone();
    let user = ident.user.clone();
    let actor = ident.user;
    let insecure_dev = st.insecure_dev;
    let res = tokio::task::spawn_blocking(move || {
        let _lock = PublishLock::acquire(&data_dir)?;
        auth.with_db(|c| builder::save_draft_with_mode(c, &draft, &user, insecure_dev))?;
        Ok::<DraftPack, String>(draft)
    })
    .await;
    match res {
        Ok(Ok(saved)) => {
            st.emit_event(
                "drafts",
                "draft-save",
                actor,
                Some(saved.name.clone()),
                Some(format!("Saved draft '{}'", saved.name)),
            );
            Json(json!({ "ok": true, "draft": saved })).into_response()
        }
        Ok(Err(e)) => json_error(StatusCode::BAD_REQUEST, e),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "draft save failed"),
    }
}

async fn api_draft_delete(
    State(st): State<Arc<AppState>>,
    Extension((auth, ident)): Extension<(Arc<AuthManager>, AuthIdentity)>,
    AxumPath(name): AxumPath<String>,
) -> Response {
    let data_dir = st.data_dir.clone();
    let name_ev = name.clone();
    match tokio::task::spawn_blocking(move || {
        let _lock = PublishLock::acquire(&data_dir)?;
        auth.with_db(|c| builder::delete_draft(c, &name))
    })
    .await {
        Ok(Ok(true)) => {
            st.emit_event(
                "drafts",
                "draft-delete",
                ident.user,
                Some(name_ev.clone()),
                Some(format!("Deleted draft '{name_ev}'")),
            );
            Json(json!({ "ok": true })).into_response()
        }
        Ok(Ok(false)) => json_error(StatusCode::NOT_FOUND, "Draft not found"),
        Ok(Err(e)) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "draft delete failed"),
    }
}

async fn api_draft_import(
    State(st): State<Arc<AppState>>,
    Extension((auth, ident)): Extension<(Arc<AuthManager>, AuthIdentity)>,
    AxumPath(pack): AxumPath<String>,
) -> Response {
    let data_dir = st.data_dir.clone();
    let user = ident.user.clone();
    let actor = ident.user;
    let insecure_dev = st.insecure_dev;
    let res = tokio::task::spawn_blocking(move || -> Result<DraftPack, (StatusCode, String)> {
        let _lock = PublishLock::acquire(&data_dir)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
        let draft = builder::import_live_pack_to_draft(&data_dir, &pack)
            .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
        auth.with_db(|c| builder::save_draft_with_mode(c, &draft, &user, insecure_dev))
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
        Ok(draft)
    })
    .await;
    match res {
        Ok(Ok(draft)) => {
            st.emit_event(
                "drafts",
                "draft-import",
                actor,
                Some(draft.name.clone()),
                Some(format!("Imported live pack '{}' into draft", draft.name)),
            );
            Json(draft).into_response()
        }
        Ok(Err((code, e))) => json_error(code, e),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "import failed"),
    }
}

#[derive(Deserialize)]
struct DraftUploadQuery {
    path: String,
}

async fn api_draft_upload_file(
    State(st): State<Arc<AppState>>,
    Extension((auth, _)): Extension<(Arc<AuthManager>, AuthIdentity)>,
    Query(q): Query<DraftUploadQuery>,
    req: Request<Body>,
) -> Response {
    if let Err(e) = crate::validate::check_path(&q.path) {
        return json_error(StatusCode::BAD_REQUEST, format!("Invalid path '{}': {e}", q.path));
    }
    let max_draft_bytes = st.max_draft_blob_bytes;
    let draft_blobs_dir = st.data_dir.join(DRAFT_BLOBS_DIR);
    let draft_dir_check = draft_blobs_dir.clone();
    let q_lock_pre = Arc::clone(&st.draft_quota_lock);
    let cur_staged = tokio::task::spawn_blocking(move || {
        let _ql = q_lock_pre.lock();
        dir_total_bytes(&draft_dir_check)
    })
    .await
    .unwrap_or(0);
    let in_flight = st.draft_reserved_bytes.load(std::sync::atomic::Ordering::Acquire);
    if cur_staged.saturating_add(in_flight) >= max_draft_bytes {
        return json_error(
            StatusCode::INSUFFICIENT_STORAGE,
            format!("Staging storage quota reached ({max_draft_bytes} bytes); publish pending drafts or run GC"),
        );
    }
    let effective_limit = MAX_DRAFT_UPLOAD_BYTES.min(max_draft_bytes.saturating_sub(cur_staged.saturating_add(in_flight)));
    let streamed = match stream_body_to_temp(
        &st,
        "draft",
        effective_limit,
        Some((cur_staged, max_draft_bytes)),
        req.into_body(),
    )
    .await
    {
        Ok(v) => v,
        Err(r) => return r,
    };
    let sha256 = streamed.sha256.clone();
    let size = streamed.size;
    let data_dir = st.data_dir.clone();
    let q_lock = Arc::clone(&st.draft_quota_lock);
    let res = tokio::task::spawn_blocking(move || -> Result<builder::DraftFile, (StatusCode, String)> {
        let _keep = &streamed;
        let _pl = PublishLock::acquire(&data_dir)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
        let _ql = q_lock
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "quota lock poisoned".into()))?;
        let pub_exists = data_dir.join("blobs").join(&sha256).is_file();
        let draft_exists = draft_blobs_dir.join(&sha256).is_file();
        if !pub_exists
            && !draft_exists
            && dir_total_bytes(&draft_blobs_dir).saturating_add(size) > max_draft_bytes
        {
            return Err((
                StatusCode::INSUFFICIENT_STORAGE,
                format!("Staging storage quota exceeded ({max_draft_bytes} bytes); run GC to free space"),
            ));
        }
        let df = builder::ingest_custom_draft_file_from_path(&data_dir, &q.path, &streamed.file.0, sha256, size)
            .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
        let _ = auth.with_db(|c| {
            versioning::clear_pruned_flag_for_blobs_with_conn(c, &[df.sha256.clone()])
        });
        Ok(df)
    })
    .await;
    match res {
        Ok(Ok(df)) => Json(df).into_response(),
        Ok(Err((code, e))) => json_error(code, e),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "upload failed"),
    }
}

#[derive(Deserialize)]
struct DraftImportMrpackQuery {
    #[serde(default)]
    name: Option<String>,
}

async fn api_draft_import_mrpack(
    State(st): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension((auth, ident)): Extension<(Arc<AuthManager>, AuthIdentity)>,
    Query(q): Query<DraftImportMrpackQuery>,
    req: Request<Body>,
) -> Response {
    let client_ip = st.client_ip(req.headers(), Some(peer.ip())).to_string();
    let wants_ndjson = req
        .headers()
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.contains("application/x-ndjson"))
        .unwrap_or(false);
    let Ok(bundle_permit) = Arc::clone(&st.bundle_semaphore).try_acquire_owned() else {
        return json_error(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many concurrent archive imports; please retry shortly",
        );
    };
    let max_mrpack = MAX_MRPACK_UPLOAD_BYTES.min(st.max_tmp_bytes);
    let streamed =
        match stream_body_to_temp(&st, "mrpack", max_mrpack, None, req.into_body()).await {
            Ok(v) => v,
            Err(r) => return r,
        };
    let data_dir = st.data_dir.clone();
    let max_draft_bytes = st.max_draft_blob_bytes;
    let q_lock = Arc::clone(&st.draft_quota_lock);
    let user = ident.user.clone();
    let insecure_dev = st.insecure_dev;
    let name_opt = q.name;

    if wants_ndjson {
        struct CancelOnDrop(Arc<std::sync::atomic::AtomicBool>);
        impl Drop for CancelOnDrop {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::Release);
            }
        }
        let (tx, rx) = tokio::sync::mpsc::channel::<String>(64);
        let cancel_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let cancel_worker = Arc::clone(&cancel_flag);
        let audit_data_dir = st.data_dir.clone();
        let audit_user = ident.user.clone();
        let ev_tx = st.events_tx.clone();
        tokio::task::spawn_blocking(move || {
            let _keep = (&streamed, bundle_permit);
            let send_json = |val: Value| {
                if cancel_worker.load(std::sync::atomic::Ordering::Acquire) {
                    return;
                }
                if let Ok(mut line) = serde_json::to_string(&val) {
                    line.push('\n');
                    if tx.blocking_send(line).is_err() {
                        cancel_worker.store(true, std::sync::atomic::Ordering::Release);
                    }
                }
            };
            let imported_res = builder::import_mrpack_file_to_draft_with_progress_and_cancel(
                &streamed.file.0,
                &data_dir,
                name_opt.as_deref(),
                max_draft_bytes,
                &q_lock,
                &cancel_worker,
                |ev| {
                    if let Ok(v) = serde_json::to_value(ev) {
                        send_json(v);
                    }
                },
            );
            let imported = match imported_res {
                Ok(v) => v,
                Err(e) => {
                    send_json(json!({ "type": "error", "error": e }));
                    return;
                }
            };
            if cancel_worker.load(std::sync::atomic::Ordering::Acquire) || tx.is_closed() {
                return;
            }
            let _lock = match PublishLock::acquire(&data_dir) {
                Ok(l) => l,
                Err(e) => {
                    send_json(json!({ "type": "error", "error": e }));
                    return;
                }
            };
            let local_shas: Vec<String> = imported
                .draft
                .files
                .iter()
                .filter(|f| f.url.as_deref().map(str::is_empty).unwrap_or(true))
                .map(|f| f.sha256.clone())
                .collect();
            if let Err(e) = auth.with_db(|c| {
                let _ = versioning::clear_pruned_flag_for_blobs_with_conn(c, &local_shas);
                builder::save_draft_with_mode(c, &imported.draft, &user, insecure_dev)
            }) {
                send_json(json!({ "type": "error", "error": e }));
                return;
            }
            let _ = append_audit_log(
                &audit_data_dir,
                &AuditLogEntry {
                    timestamp: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                    user: audit_user,
                    action: "draft-import-mrpack".to_string(),
                    key_ids: Vec::new(),
                    details: json!({
                        "ip": client_ip,
                        "pack": imported.draft.name,
                        "modrinth_files": imported.stats.modrinth_files,
                        "override_files": imported.stats.override_files,
                        "skipped_files": imported.stats.skipped_files,
                    }),
                },
            );
            let _ = ev_tx.send(AdminEvent {
                kind: "drafts",
                action: "draft-import-mrpack".to_string(),
                actor: user.clone(),
                target: Some(imported.draft.name.clone()),
                summary: Some(format!("Imported .mrpack into draft '{}'", imported.draft.name)),
                ts: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            });
            let _ = ev_tx.send(AdminEvent {
                kind: "audit",
                action: "draft-import-mrpack".to_string(),
                actor: user,
                target: Some(imported.draft.name.clone()),
                summary: None,
                ts: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            });
            send_json(json!({ "type": "done", "result": imported }));
        });

        let cancel_guard = CancelOnDrop(cancel_flag);
        let body_stream = futures_util::stream::unfold((rx, cancel_guard), |(mut rx, guard)| async move {
            rx.recv()
                .await
                .map(|line| (Ok::<String, std::io::Error>(line), (rx, guard)))
        });
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/x-ndjson; charset=utf-8")
            .header(header::CACHE_CONTROL, "no-store")
            .header("X-Accel-Buffering", "no")
            .body(Body::from_stream(body_stream))
            .unwrap();
    }

    let res = tokio::task::spawn_blocking(move || -> Result<builder::MrpackImportResult, (StatusCode, String)> {
        let _keep = (&streamed, bundle_permit);
        let imported = builder::import_mrpack_file_to_draft(
            &streamed.file.0,
            &data_dir,
            name_opt.as_deref(),
            max_draft_bytes,
            &q_lock,
        )
        .map_err(|e| {
            let status = if e.contains("quota exceeded") {
                StatusCode::INSUFFICIENT_STORAGE
            } else {
                StatusCode::BAD_REQUEST
            };
            (status, e)
        })?;
        let _lock = PublishLock::acquire(&data_dir)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
        let local_shas: Vec<String> = imported
            .draft
            .files
            .iter()
            .filter(|f| f.url.as_deref().map(str::is_empty).unwrap_or(true))
            .map(|f| f.sha256.clone())
            .collect();
        auth.with_db(|c| {
            let _ = versioning::clear_pruned_flag_for_blobs_with_conn(c, &local_shas);
            builder::save_draft_with_mode(c, &imported.draft, &user, insecure_dev)
        })
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
        Ok(imported)
    })
    .await;

    match res {
        Ok(Ok(imported)) => {
            let actor = ident.user.clone();
            log_security_audit(&st,
                ident.user,
                "draft-import-mrpack",
                Vec::new(),
                json!({
                    "ip": client_ip,
                    "pack": imported.draft.name,
                    "modrinth_files": imported.stats.modrinth_files,
                    "override_files": imported.stats.override_files,
                    "skipped_files": imported.stats.skipped_files,
                }),
            );
            st.emit_event(
                "drafts",
                "draft-import-mrpack",
                actor,
                Some(imported.draft.name.clone()),
                Some(format!("Imported .mrpack into draft '{}'", imported.draft.name)),
            );
            Json(imported).into_response()
        }
        Ok(Err((code, e))) => json_error(code, e),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "mrpack import panicked"),
    }
}

async fn api_draft_export_unsigned(
    State(st): State<Arc<AppState>>,
    Extension((auth, ident)): Extension<(Arc<AuthManager>, AuthIdentity)>,
    AxumPath(name): AxumPath<String>,
) -> Response {
    let data_dir = st.data_dir.clone();
    let base_url = auth.cfg.public_base_url.clone();
    let user = ident.user;
    let insecure_dev = st.insecure_dev;
    let res = tokio::task::spawn_blocking(move || -> Result<builder::ExportUnsignedResponse, (StatusCode, String)> {
        let draft = match auth.with_read_db(|c| builder::get_draft(c, &name)) {
            Ok(Some(d)) => d,
            Ok(None) => return Err((StatusCode::NOT_FOUND, "Draft not found".into())),
            Err(e) => return Err((StatusCode::INTERNAL_SERVER_ERROR, e)),
        };
        builder::export_unsigned_from_draft_with_mode(&draft, &data_dir, &base_url, &user, insecure_dev)
            .map_err(|e| (StatusCode::BAD_REQUEST, e))
    })
    .await;
    match res {
        Ok(Ok(exp)) => Json(exp).into_response(),
        Ok(Err((code, e))) => json_error(code, e),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "export failed"),
    }
}


#[derive(Deserialize)]
struct PackSearchQuery {
    #[serde(default)]
    q: String,
}

async fn api_packs_search(
    State(st): State<Arc<AppState>>,
    Extension((auth, _)): Extension<(Arc<AuthManager>, AuthIdentity)>,
    Query(q): Query<PackSearchQuery>,
) -> Response {
    let data_dir = st.data_dir.clone();
    let keys = st.snapshot_keys();
    let query_str = q.q.clone();
    let res = tokio::task::spawn_blocking(move || -> Result<Vec<search::PackSearchHit>, String> {
        let disk_rev = read_existing_index(&data_dir.join("packs/index.json"))
            .map(|i| i.revision.to_string())
            .unwrap_or_default();
        let stored_rev = auth.with_read_db(search::stored_fts_revision)?;
        if disk_rev != stored_rev {
            let (rev, rows) = search::collect_fts_snapshot(&data_dir, &keys);
            auth.with_db(|c| search::write_fts_snapshot(c, rev.as_deref(), &rows))?;
        }
        let Some((fts_expr, terms)) = search::build_fts5_query(&query_str) else {
            return Ok(Vec::new());
        };
        let matches = auth.with_read_db(|c| search::query_fts_matches(c, &fts_expr))?;
        Ok(search::hydrate_search_hits(&data_dir, matches, &terms))
    })
    .await;
    match res {
        Ok(Ok(hits)) => Json(json!({ "query": q.q, "hits": hits })).into_response(),
        Ok(Err(e)) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "search panicked"),
    }
}

async fn api_pack_unpublish_unsigned(
    State(st): State<Arc<AppState>>,
    Extension((auth, ident)): Extension<(Arc<AuthManager>, AuthIdentity)>,
    AxumPath(pack): AxumPath<String>,
) -> Response {
    let data_dir = st.data_dir.clone();
    let base_url = auth.cfg.public_base_url.clone();
    let user = ident.user.clone();
    let res = tokio::task::spawn_blocking(move || {
        builder::export_unsigned_unpublish(&pack, &data_dir, &base_url, &user)
    })
    .await;
    match res {
        Ok(Ok(exp)) => Json(exp).into_response(),
        Ok(Err(e)) => json_error(StatusCode::BAD_REQUEST, e),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "export unpublish panicked"),
    }
}


#[derive(Deserialize)]
struct McVersionsQuery {
    #[serde(default)]
    snapshots: bool,
}

async fn api_versions_minecraft(
    State(st): State<Arc<AppState>>,
    Query(q): Query<McVersionsQuery>,
) -> Response {
    if let Ok(guard) = st.mc_versions_cache.read()
        && let Some((cached, fetched_at)) = guard.get(&q.snapshots)
        && fetched_at.elapsed() < VERSIONS_CACHE_TTL
    {
        return Json(json!({ "versions": cached, "loaders": builder::ALLOWED_LOADERS })).into_response();
    }
    let Ok(permit) = Arc::clone(&st.modrinth_semaphore).try_acquire_owned() else {
        return json_error(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many concurrent upstream metadata lookups; please retry shortly",
        );
    };
    let snaps = q.snapshots;
    let res = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        builder::fetch_minecraft_versions(snaps)
    })
    .await;
    match res {
        Ok(list) => {
            if let Ok(mut guard) = st.mc_versions_cache.write() {
                guard.insert(snaps, (list.clone(), std::time::Instant::now()));
            }
            Json(json!({ "versions": list, "loaders": builder::ALLOWED_LOADERS })).into_response()
        }
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "failed to load Minecraft versions"),
    }
}

#[derive(Deserialize)]
struct LoaderVersionsQuery {
    loader: String,
    #[serde(default)]
    minecraft: Option<String>,
}

async fn api_versions_loader(
    State(st): State<Arc<AppState>>,
    Query(q): Query<LoaderVersionsQuery>,
) -> Response {
    let cache_key = (
        q.loader.trim().to_ascii_lowercase(),
        q.minecraft.as_deref().unwrap_or("").trim().to_string(),
    );
    if let Ok(guard) = st.loader_versions_cache.read()
        && let Some((cached, fetched_at)) = guard.get(&cache_key)
        && fetched_at.elapsed() < VERSIONS_CACHE_TTL
    {
        return Json(json!({
            "loader": q.loader,
            "minecraft": q.minecraft,
            "versions": cached,
        }))
        .into_response();
    }
    let Ok(permit) = Arc::clone(&st.modrinth_semaphore).try_acquire_owned() else {
        return json_error(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many concurrent upstream metadata lookups; please retry shortly",
        );
    };
    let ld = q.loader.clone();
    let mc = q.minecraft.clone();
    let res = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        builder::fetch_loader_versions(&ld, mc.as_deref())
    })
    .await;
    match res {
        Ok(Ok(versions)) => {
            if let Ok(mut guard) = st.loader_versions_cache.write() {
                if guard.len() >= MAX_LOADER_CACHE_ENTRIES {
                    guard.retain(|_, (_, ts)| ts.elapsed() < VERSIONS_CACHE_TTL);
                    if guard.len() >= MAX_LOADER_CACHE_ENTRIES {
                        guard.clear();
                    }
                }
                guard.insert(cache_key, (versions.clone(), std::time::Instant::now()));
            }
            Json(json!({
                "loader": q.loader,
                "minecraft": q.minecraft,
                "versions": versions,
            }))
            .into_response()
        }
        Ok(Err(e)) => json_error(StatusCode::BAD_REQUEST, e),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "failed to load loader versions"),
    }
}


/// Streams the running `packsync-srv` binary from the container/host to authenticated Admin UI users.
async fn api_download_server_binary(
    Extension((_auth, ident)): Extension<(Arc<AuthManager>, AuthIdentity)>,
    method: Method,
) -> Response {
    if ident.via_cli_token {
        return json_error(
            StatusCode::FORBIDDEN,
            "Downloading packsync-srv requires an interactive Admin UI session",
        );
    }
    let exe_path = match std::env::current_exe().and_then(|p| p.canonicalize().or(Ok(p))) {
        Ok(p) => p,
        Err(e) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Unable to locate running packsync-srv binary: {e}"),
            );
        }
    };
    serve_static_file(
        exe_path,
        "application/octet-stream",
        "no-store",
        Some("attachment; filename=\"packsync-srv\"".to_string()),
        method == Method::HEAD,
    )
    .await
}

/// Returns a read-only `DraftPack` snapshot reconstructed from a live published pack (for Pack Builder diff view).
async fn api_pack_live_draft(
    State(st): State<Arc<AppState>>,
    AxumPath(pack): AxumPath<String>,
) -> Response {
    if !is_valid_pack_name(&pack) {
        return json_error(StatusCode::BAD_REQUEST, "Invalid pack name");
    }
    let data_dir = st.data_dir.clone();
    let res = tokio::task::spawn_blocking(move || builder::import_live_pack_to_draft(&data_dir, &pack)).await;
    match res {
        Ok(Ok(draft)) => Json(draft).into_response(),
        Ok(Err(e)) => json_error(StatusCode::NOT_FOUND, e),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "live draft load failed"),
    }
}

async fn fallback_handler() -> Response {
    text_status(StatusCode::NOT_FOUND, "Not Found\n")
}

// =============================================================================
// Pack Version History & Branches Admin API (Server-Only Git-like DAG)
// =============================================================================

fn ensure_seeded_if_needed(auth: &AuthManager, data_dir: &Path) {
    let needs_seed = auth
        .with_read_db(|c| Ok(versioning::has_unseeded_live_packs(c, data_dir)))
        .unwrap_or(false);
    if needs_seed
        && let Ok(_lock) = PublishLock::acquire(data_dir)
    {
        let _ = auth.with_db(|c| versioning::ensure_live_packs_seeded_with_conn(c, data_dir));
    }
}

async fn api_history_packs(
    State(st): State<Arc<AppState>>,
    Extension((auth, _)): Extension<(Arc<AuthManager>, AuthIdentity)>,
) -> Response {
    let data_dir = st.data_dir.clone();
    let res = tokio::task::spawn_blocking(move || {
        ensure_seeded_if_needed(&auth, &data_dir);
        auth.with_read_db(|c| versioning::list_versioned_packs(c, &data_dir))
    })
    .await;
    match res {
        Ok(Ok(packs)) => Json(json!({ "packs": packs })).into_response(),
        Ok(Err(e)) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "history query failed"),
    }
}

async fn api_history_refs(
    State(st): State<Arc<AppState>>,
    Extension((auth, _)): Extension<(Arc<AuthManager>, AuthIdentity)>,
    AxumPath(pack): AxumPath<String>,
) -> Response {
    let data_dir = st.data_dir.clone();
    let res = tokio::task::spawn_blocking(move || {
        ensure_seeded_if_needed(&auth, &data_dir);
        auth.with_read_db(|c| versioning::list_pack_refs(c, &data_dir, &pack))
    })
    .await;
    match res {
        Ok(Ok(refs)) => Json(refs).into_response(),
        Ok(Err(e)) => json_error(StatusCode::BAD_REQUEST, e),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "refs query failed"),
    }
}

#[derive(Deserialize)]
struct HistoryLogQuery {
    #[serde(rename = "ref", default)]
    rev_ref: Option<String>,
    #[serde(default = "default_history_log_limit")]
    limit: usize,
    #[serde(default)]
    offset: usize,
}
fn default_history_log_limit() -> usize {
    40
}

async fn api_history_log(
    State(st): State<Arc<AppState>>,
    Extension((auth, _)): Extension<(Arc<AuthManager>, AuthIdentity)>,
    AxumPath(pack): AxumPath<String>,
    Query(q): Query<HistoryLogQuery>,
) -> Response {
    let data_dir = st.data_dir.clone();
    let retention = HistoryRetentionPolicy::from_env();
    let res = tokio::task::spawn_blocking(move || {
        ensure_seeded_if_needed(&auth, &data_dir);
        auth.with_read_db(|c| {
            versioning::get_commit_log(
                c,
                &data_dir,
                &pack,
                q.rev_ref.as_deref(),
                q.limit,
                q.offset,
                retention,
            )
        })
    })
    .await;
    match res {
        Ok(Ok(log)) => Json(log).into_response(),
        Ok(Err(e)) => json_error(StatusCode::BAD_REQUEST, e),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "log query failed"),
    }
}

async fn api_history_commit_detail(
    State(st): State<Arc<AppState>>,
    Extension((auth, _)): Extension<(Arc<AuthManager>, AuthIdentity)>,
    AxumPath((pack, rev)): AxumPath<(String, String)>,
) -> Response {
    let data_dir = st.data_dir.clone();
    let retention = HistoryRetentionPolicy::from_env();
    let res = tokio::task::spawn_blocking(move || {
        ensure_seeded_if_needed(&auth, &data_dir);
        auth.with_read_db(|c| versioning::get_commit_detail(c, &data_dir, &pack, &rev, retention))
    })
    .await;
    match res {
        Ok(Ok(detail)) => Json(detail).into_response(),
        Ok(Err(e)) => json_error(StatusCode::NOT_FOUND, e),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "commit query failed"),
    }
}

#[derive(Deserialize)]
struct HistoryDiffQuery {
    from: String,
    to: String,
}

async fn api_history_diff(
    State(st): State<Arc<AppState>>,
    Extension((auth, _)): Extension<(Arc<AuthManager>, AuthIdentity)>,
    AxumPath(pack): AxumPath<String>,
    Query(q): Query<HistoryDiffQuery>,
) -> Response {
    let data_dir = st.data_dir.clone();
    let res = tokio::task::spawn_blocking(move || {
        ensure_seeded_if_needed(&auth, &data_dir);
        auth.with_read_db(|c| versioning::diff_commits(c, &data_dir, &pack, &q.from, &q.to))
    })
    .await;
    match res {
        Ok(Ok(diff)) => Json(diff).into_response(),
        Ok(Err(e)) => json_error(StatusCode::BAD_REQUEST, e),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "diff failed"),
    }
}

#[derive(Deserialize)]
struct CreateBranchReq {
    name: String,
    #[serde(default)]
    from: Option<String>,
}

async fn api_history_branch_create(
    State(st): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Extension((auth, ident)): Extension<(Arc<AuthManager>, AuthIdentity)>,
    AxumPath(pack): AxumPath<String>,
    Json(req): Json<CreateBranchReq>,
) -> Response {
    let client_ip = st.client_ip(&headers, Some(peer.ip())).to_string();
    let data_dir = st.data_dir.clone();
    let user = ident.user.clone();
    let pack_ev = pack.clone();
    let res = tokio::task::spawn_blocking(move || {
        let _lock = PublishLock::acquire(&data_dir)?;
        auth.with_db(|c| {
            versioning::create_branch(c, &data_dir, &pack, &req.name, req.from.as_deref(), &user)
        })
    })
    .await;
    match res {
        Ok(Ok(branch)) => {
            log_security_audit(
                &st,
                ident.user.clone(),
                "history-branch-create",
                Vec::new(),
                json!({ "ip": client_ip, "pack": pack_ev, "branch": branch.name, "commit": branch.commit_id }),
            );
            st.emit_event(
                "history",
                "branch-create",
                ident.user,
                Some(pack_ev),
                Some(format!("Created branch '{}'", branch.name)),
            );
            Json(branch).into_response()
        }
        Ok(Err(e)) => json_error(StatusCode::BAD_REQUEST, e),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "create branch failed"),
    }
}

async fn api_history_branch_delete(
    State(st): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Extension((auth, ident)): Extension<(Arc<AuthManager>, AuthIdentity)>,
    AxumPath((pack, branch)): AxumPath<(String, String)>,
) -> Response {
    let client_ip = st.client_ip(&headers, Some(peer.ip())).to_string();
    let data_dir = st.data_dir.clone();
    let pack_ev = pack.clone();
    let br_ev = branch.clone();
    let res = tokio::task::spawn_blocking(move || {
        let _lock = PublishLock::acquire(&data_dir)?;
        auth.with_db(|c| versioning::delete_branch(c, &pack, &branch))
    })
    .await;
    match res {
        Ok(Ok(true)) => {
            log_security_audit(
                &st,
                ident.user.clone(),
                "history-branch-delete",
                Vec::new(),
                json!({ "ip": client_ip, "pack": pack_ev, "branch": br_ev }),
            );
            st.emit_event(
                "history",
                "branch-delete",
                ident.user,
                Some(pack_ev),
                Some(format!("Deleted branch '{br_ev}'")),
            );
            Json(json!({ "deleted": true })).into_response()
        }
        Ok(Ok(false)) => json_error(StatusCode::NOT_FOUND, "Branch not found"),
        Ok(Err(e)) => json_error(StatusCode::BAD_REQUEST, e),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "delete branch failed"),
    }
}

#[derive(Deserialize)]
struct CreateTagReq {
    name: String,
    target: String,
}

async fn api_history_tag_create(
    State(st): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Extension((auth, ident)): Extension<(Arc<AuthManager>, AuthIdentity)>,
    AxumPath(pack): AxumPath<String>,
    Json(req): Json<CreateTagReq>,
) -> Response {
    let client_ip = st.client_ip(&headers, Some(peer.ip())).to_string();
    let data_dir = st.data_dir.clone();
    let user = ident.user.clone();
    let pack_ev = pack.clone();
    let res = tokio::task::spawn_blocking(move || {
        let _lock = PublishLock::acquire(&data_dir)?;
        auth.with_db(|c| versioning::create_tag(c, &data_dir, &pack, &req.name, &req.target, &user))
    })
    .await;
    match res {
        Ok(Ok(tag)) => {
            log_security_audit(
                &st,
                ident.user.clone(),
                "history-tag-create",
                Vec::new(),
                json!({ "ip": client_ip, "pack": pack_ev, "tag": tag.name, "commit": tag.commit_id }),
            );
            st.emit_event(
                "history",
                "tag-create",
                ident.user,
                Some(pack_ev),
                Some(format!("Tagged '{}' at {}", tag.name, tag.short_id)),
            );
            Json(tag).into_response()
        }
        Ok(Err(e)) => json_error(StatusCode::BAD_REQUEST, e),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "create tag failed"),
    }
}

async fn api_history_tag_delete(
    State(st): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Extension((auth, ident)): Extension<(Arc<AuthManager>, AuthIdentity)>,
    AxumPath((pack, tag)): AxumPath<(String, String)>,
) -> Response {
    let client_ip = st.client_ip(&headers, Some(peer.ip())).to_string();
    let data_dir = st.data_dir.clone();
    let pack_ev = pack.clone();
    let tag_ev = tag.clone();
    let res = tokio::task::spawn_blocking(move || {
        let _lock = PublishLock::acquire(&data_dir)?;
        auth.with_db(|c| versioning::delete_tag(c, &pack, &tag))
    })
    .await;
    match res {
        Ok(Ok(true)) => {
            log_security_audit(
                &st,
                ident.user.clone(),
                "history-tag-delete",
                Vec::new(),
                json!({ "ip": client_ip, "pack": pack_ev, "tag": tag_ev }),
            );
            st.emit_event(
                "history",
                "tag-delete",
                ident.user,
                Some(pack_ev),
                Some(format!("Deleted tag '{tag_ev}'")),
            );
            Json(json!({ "deleted": true })).into_response()
        }
        Ok(Ok(false)) => json_error(StatusCode::NOT_FOUND, "Tag not found"),
        Ok(Err(e)) => json_error(StatusCode::BAD_REQUEST, e),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "delete tag failed"),
    }
}

#[derive(Deserialize)]
struct PinCommitReq {
    pinned: bool,
}

async fn api_history_commit_pin(
    State(st): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Extension((auth, ident)): Extension<(Arc<AuthManager>, AuthIdentity)>,
    AxumPath((pack, rev_tail)): AxumPath<(String, String)>,
    Json(req): Json<PinCommitReq>,
) -> Response {
    let Some(rev) = rev_tail.strip_suffix("/pin") else {
        return json_error(StatusCode::NOT_FOUND, "Not Found");
    };
    let rev = rev.to_string();
    let client_ip = st.client_ip(&headers, Some(peer.ip())).to_string();
    let data_dir = st.data_dir.clone();
    let pack_ev = pack.clone();
    let res = tokio::task::spawn_blocking(move || {
        let _lock = PublishLock::acquire(&data_dir)?;
        auth.with_db(|c| versioning::set_commit_pinned(c, &data_dir, &pack, &rev, req.pinned))
    })
    .await;
    match res {
        Ok(Ok(commit)) => {
            log_security_audit(
                &st,
                ident.user.clone(),
                if commit.pinned { "history-pin" } else { "history-unpin" },
                Vec::new(),
                json!({ "ip": client_ip, "pack": pack_ev, "commit": commit.commit_id, "pinned": commit.pinned }),
            );
            st.emit_event(
                "history",
                "pin",
                ident.user,
                Some(pack_ev),
                Some(format!(
                    "{} commit {}",
                    if commit.pinned { "Pinned" } else { "Unpinned" },
                    commit.short_id
                )),
            );
            Json(commit).into_response()
        }
        Ok(Err(e)) => json_error(StatusCode::BAD_REQUEST, e),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "pin update failed"),
    }
}

#[derive(Deserialize)]
struct CommitDraftReq {
    branch: String,
    message: String,
    #[serde(default)]
    draft: Option<DraftPack>,
    #[serde(default)]
    create_if_missing: bool,
}

async fn api_history_commit(
    State(st): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Extension((auth, ident)): Extension<(Arc<AuthManager>, AuthIdentity)>,
    AxumPath(pack): AxumPath<String>,
    Json(req): Json<CommitDraftReq>,
) -> Response {
    let client_ip = st.client_ip(&headers, Some(peer.ip())).to_string();
    let data_dir = st.data_dir.clone();
    let user = ident.user.clone();
    let pack_ev = pack.clone();
    let br_ev = req.branch.clone();
    let insecure_dev = st.insecure_dev;
    let res = tokio::task::spawn_blocking(move || {
        let _lock = PublishLock::acquire(&data_dir)?;
        auth.with_db(|c| {
            let draft = match req.draft {
                Some(d) => d,
                None => builder::get_draft(c, &pack)?
                    .ok_or_else(|| format!("No saved draft found for pack '{pack}'"))?,
            };
            versioning::commit_draft_to_branch(
                c,
                &data_dir,
                &pack,
                &req.branch,
                &draft,
                &user,
                &req.message,
                req.create_if_missing,
                insecure_dev,
            )
        })
    })
    .await;
    match res {
        Ok(Ok(commit)) => {
            log_security_audit(
                &st,
                ident.user.clone(),
                "history-commit",
                Vec::new(),
                json!({
                    "ip": client_ip,
                    "pack": pack_ev,
                    "branch": br_ev,
                    "commit": commit.commit_id,
                    "message": commit.message,
                }),
            );
            st.emit_event(
                "history",
                "commit",
                ident.user,
                Some(pack_ev),
                Some(format!("Committed {} on '{br_ev}'", commit.short_id)),
            );
            Json(commit).into_response()
        }
        Ok(Err(e)) => json_error(StatusCode::BAD_REQUEST, e),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "commit failed"),
    }
}

#[derive(Deserialize)]
struct RestoreBranchReq {
    branch: String,
    target: String,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    allow_partial: bool,
}

async fn api_history_restore_branch(
    State(st): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Extension((auth, ident)): Extension<(Arc<AuthManager>, AuthIdentity)>,
    AxumPath(pack): AxumPath<String>,
    Json(req): Json<RestoreBranchReq>,
) -> Response {
    let client_ip = st.client_ip(&headers, Some(peer.ip())).to_string();
    let data_dir = st.data_dir.clone();
    let user = ident.user.clone();
    let pack_ev = pack.clone();
    let br_ev = req.branch.clone();
    let insecure_dev = st.insecure_dev;
    let res = tokio::task::spawn_blocking(move || {
        let _lock = PublishLock::acquire(&data_dir)?;
        auth.with_db(|c| {
            versioning::restore_branch(
                c,
                &data_dir,
                &pack,
                &req.branch,
                &req.target,
                &user,
                req.message.as_deref(),
                req.allow_partial,
                insecure_dev,
            )
        })
    })
    .await;
    match res {
        Ok(Ok((commit, warnings))) => {
            log_security_audit(
                &st,
                ident.user.clone(),
                "history-restore-branch",
                Vec::new(),
                json!({
                    "ip": client_ip,
                    "pack": pack_ev,
                    "branch": br_ev,
                    "commit": commit.commit_id,
                    "restored_from": commit.restored_from,
                }),
            );
            st.emit_event(
                "history",
                "restore-branch",
                ident.user,
                Some(pack_ev),
                Some(format!("Restored branch '{br_ev}' -> {}", commit.short_id)),
            );
            Json(json!({ "commit": commit, "warnings": warnings })).into_response()
        }
        Ok(Err(e)) => json_error(StatusCode::BAD_REQUEST, e),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "restore failed"),
    }
}

#[derive(Deserialize)]
struct MergeBranchReq {
    source: String,
    target_branch: String,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    strategy: Option<String>,
}

async fn api_history_merge_branch(
    State(st): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Extension((auth, ident)): Extension<(Arc<AuthManager>, AuthIdentity)>,
    AxumPath(pack): AxumPath<String>,
    Json(req): Json<MergeBranchReq>,
) -> Response {
    let strat = match MergeStrategy::parse(req.strategy.as_deref()) {
        Ok(s) => s,
        Err(e) => return json_error(StatusCode::BAD_REQUEST, e),
    };
    let client_ip = st.client_ip(&headers, Some(peer.ip())).to_string();
    let data_dir = st.data_dir.clone();
    let user = ident.user.clone();
    let pack_ev = pack.clone();
    let src_ev = req.source.clone();
    let dst_ev = req.target_branch.clone();
    let insecure_dev = st.insecure_dev;
    let res = tokio::task::spawn_blocking(move || {
        let _lock = PublishLock::acquire(&data_dir)?;
        auth.with_db(|c| {
            versioning::merge_into_branch(
                c,
                &data_dir,
                &pack,
                &req.source,
                &req.target_branch,
                &user,
                req.message.as_deref(),
                strat,
                insecure_dev,
            )
        })
    })
    .await;
    match res {
        Ok(Ok(mres)) => {
            if !mres.merged {
                return (StatusCode::CONFLICT, Json(mres)).into_response();
            }
            if let Some(ref c) = mres.new_commit {
                log_security_audit(
                    &st,
                    ident.user.clone(),
                    "history-merge",
                    Vec::new(),
                    json!({
                        "ip": client_ip,
                        "pack": pack_ev,
                        "source": src_ev,
                        "target_branch": dst_ev,
                        "commit": c.commit_id,
                    }),
                );
                st.emit_event(
                    "history",
                    "merge",
                    ident.user,
                    Some(pack_ev),
                    Some(format!("Merged '{src_ev}' into '{dst_ev}'")),
                );
            }
            Json(mres).into_response()
        }
        Ok(Err(e)) => json_error(StatusCode::BAD_REQUEST, e),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "merge failed"),
    }
}

#[derive(Deserialize)]
struct CheckoutDraftReq {
    target: String,
    #[serde(default = "default_true_bool")]
    save_draft: bool,
}
fn default_true_bool() -> bool {
    true
}

async fn api_history_checkout_draft(
    State(st): State<Arc<AppState>>,
    Extension((auth, ident)): Extension<(Arc<AuthManager>, AuthIdentity)>,
    AxumPath(pack): AxumPath<String>,
    Json(req): Json<CheckoutDraftReq>,
) -> Response {
    let data_dir = st.data_dir.clone();
    let user = ident.user.clone();
    let insecure_dev = st.insecure_dev;
    let pack_ev = pack.clone();
    let res = tokio::task::spawn_blocking(move || {
        ensure_seeded_if_needed(&auth, &data_dir);
        if req.save_draft {
            let _lock = PublishLock::acquire(&data_dir)?;
            auth.with_db(|c| {
                let det = versioning::get_commit_detail(
                    c,
                    &data_dir,
                    &pack,
                    &req.target,
                    HistoryRetentionPolicy::from_env(),
                )?;
                if det.snapshot.unpublished {
                    return Err("Cannot load an unpublish tombstone commit into Pack Builder".into());
                }
                let draft = det.snapshot.draft;
                builder::save_draft_with_mode(c, &draft, &user, insecure_dev)?;
                Ok((draft, det.commit, det.missing_blobs))
            })
        } else {
            auth.with_read_db(|c| {
                let det = versioning::get_commit_detail(
                    c,
                    &data_dir,
                    &pack,
                    &req.target,
                    HistoryRetentionPolicy::from_env(),
                )?;
                if det.snapshot.unpublished {
                    return Err("Cannot load an unpublish tombstone commit into Pack Builder".into());
                }
                Ok((det.snapshot.draft, det.commit, det.missing_blobs))
            })
        }
    })
    .await;
    match res {
        Ok(Ok((draft, commit, missing_blobs))) => {
            if req.save_draft {
                st.emit_event(
                    "drafts",
                    "checkout-commit",
                    ident.user,
                    Some(pack_ev),
                    Some(format!("Loaded commit {} into Pack Builder", commit.short_id)),
                );
            }
            Json(json!({
                "draft": draft,
                "commit": commit,
                "missing_blobs": missing_blobs,
            }))
            .into_response()
        }
        Ok(Err(e)) => json_error(StatusCode::BAD_REQUEST, e),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "checkout failed"),
    }
}

#[derive(Deserialize)]
struct ExportRestoreReq {
    target: String,
    #[serde(default)]
    message: Option<String>,
}

async fn api_history_export_restore(
    State(st): State<Arc<AppState>>,
    Extension((auth, ident)): Extension<(Arc<AuthManager>, AuthIdentity)>,
    AxumPath(pack): AxumPath<String>,
    Json(req): Json<ExportRestoreReq>,
) -> Response {
    let data_dir = st.data_dir.clone();
    let base_url = auth.cfg.public_base_url.clone();
    let user = ident.user;
    let insecure_dev = st.insecure_dev;
    let res = tokio::task::spawn_blocking(move || {
        ensure_seeded_if_needed(&auth, &data_dir);
        auth.with_read_db(|c| {
            versioning::export_unsigned_restore(
                c,
                &data_dir,
                &pack,
                &req.target,
                &base_url,
                &user,
                insecure_dev,
                req.message.as_deref(),
            )
        })
    })
    .await;
    match res {
        Ok(Ok(exp)) => Json(exp).into_response(),
        Ok(Err(e)) => json_error(StatusCode::BAD_REQUEST, e),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "export restore failed"),
    }
}

#[derive(Deserialize)]
struct ExportMergeReq {
    source: String,
    #[serde(default)]
    message: Option<String>,
    #[serde(default = "default_true_bool")]
    three_way: bool,
    #[serde(default)]
    strategy: Option<String>,
}

async fn api_history_export_merge(
    State(st): State<Arc<AppState>>,
    Extension((auth, ident)): Extension<(Arc<AuthManager>, AuthIdentity)>,
    AxumPath(pack): AxumPath<String>,
    Json(req): Json<ExportMergeReq>,
) -> Response {
    let strat = match MergeStrategy::parse(req.strategy.as_deref()) {
        Ok(s) => s,
        Err(e) => return json_error(StatusCode::BAD_REQUEST, e),
    };
    let data_dir = st.data_dir.clone();
    let base_url = auth.cfg.public_base_url.clone();
    let user = ident.user;
    let insecure_dev = st.insecure_dev;
    let res = tokio::task::spawn_blocking(move || {
        ensure_seeded_if_needed(&auth, &data_dir);
        auth.with_read_db(|c| {
            versioning::export_unsigned_publish_branch_to_main(
                c,
                &data_dir,
                &pack,
                &req.source,
                &base_url,
                &user,
                insecure_dev,
                req.message.as_deref(),
                req.three_way,
                strat,
            )
        })
    })
    .await;
    match res {
        Ok(Ok((Some(exp), _))) => Json(exp).into_response(),
        Ok(Ok((None, conflicts))) => (
            StatusCode::CONFLICT,
            Json(json!({
                "error": format!("3-way merge into main has {} conflict(s)", conflicts.len()),
                "conflicts": conflicts,
            })),
        )
            .into_response(),
        Ok(Err(e)) => json_error(StatusCode::BAD_REQUEST, e),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "export merge failed"),
    }
}

#[derive(Deserialize)]
struct ExportVariantReq {
    source: String,
    #[serde(default)]
    source_variant: Option<String>,
    target_variant: String,
    #[serde(default)]
    message: Option<String>,
}

async fn api_history_export_variant(
    State(st): State<Arc<AppState>>,
    Extension((auth, ident)): Extension<(Arc<AuthManager>, AuthIdentity)>,
    AxumPath(pack): AxumPath<String>,
    Json(req): Json<ExportVariantReq>,
) -> Response {
    let data_dir = st.data_dir.clone();
    let base_url = auth.cfg.public_base_url.clone();
    let user = ident.user;
    let insecure_dev = st.insecure_dev;
    let res = tokio::task::spawn_blocking(move || {
        ensure_seeded_if_needed(&auth, &data_dir);
        auth.with_read_db(|c| {
            versioning::export_unsigned_branch_as_variant(
                c,
                &data_dir,
                &pack,
                &req.source,
                req.source_variant.as_deref(),
                &req.target_variant,
                &base_url,
                &user,
                insecure_dev,
                req.message.as_deref(),
            )
        })
    })
    .await;
    match res {
        Ok(Ok(exp)) => Json(exp).into_response(),
        Ok(Err(e)) => json_error(StatusCode::BAD_REQUEST, e),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "export variant failed"),
    }
}

#[derive(Deserialize)]
struct ExportRemoveVariantReq {
    variant: String,
}

async fn api_history_export_remove_variant(
    State(st): State<Arc<AppState>>,
    Extension((auth, ident)): Extension<(Arc<AuthManager>, AuthIdentity)>,
    AxumPath(pack): AxumPath<String>,
    Json(req): Json<ExportRemoveVariantReq>,
) -> Response {
    let data_dir = st.data_dir.clone();
    let base_url = auth.cfg.public_base_url.clone();
    let user = ident.user;
    let insecure_dev = st.insecure_dev;
    let res = tokio::task::spawn_blocking(move || {
        versioning::export_unsigned_remove_variant(
            &data_dir,
            &pack,
            &req.variant,
            &base_url,
            &user,
            insecure_dev,
        )
    })
    .await;
    match res {
        Ok(Ok(exp)) => Json(exp).into_response(),
        Ok(Err(e)) => json_error(StatusCode::BAD_REQUEST, e),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "export remove variant failed"),
    }
}

pub fn run_serve(cfg: ServeConfig) -> Result<(), String> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("tokio runtime: {e}"))?;

    rt.block_on(async move {
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let (events_tx, _) = tokio::sync::broadcast::channel(SSE_EVENT_CHANNEL_CAP);
        let (session_revoked_tx, _) = tokio::sync::broadcast::channel(64);
        let state = Arc::new(AppState {
            data_dir: cfg.data_dir.clone(),
            auth: cfg.auth,
            trusted_keys: Arc::new(std::sync::RwLock::new(Vec::new())),
            active_keyset: Arc::new(std::sync::RwLock::new(None)),
            pinned_root_path: cfg.pinned_root_path,
            public_origin: cfg.public_origin,
            max_draft_blob_bytes: cfg.max_draft_blob_bytes,
            max_tmp_bytes: cfg.max_tmp_bytes,
            trust_proxy: cfg.trust_proxy,
            trusted_proxies: cfg.trusted_proxies,
            insecure_dev: cfg.insecure_dev,
            mc_versions_cache: std::sync::RwLock::new(HashMap::new()),
            loader_versions_cache: std::sync::RwLock::new(HashMap::new()),
            verify_in_progress: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            upload_semaphore: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_UPLOADS)),
            bundle_semaphore: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_BUNDLES)),
            proposal_semaphore: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_PROPOSALS)),
            modrinth_semaphore: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_MODRINTH)),
            auth_callback_semaphore: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_AUTH_CALLBACKS)),
            auth_rate_limiter: Arc::new(IpRateLimiter::new(
                cfg.auth_rate_limit_per_min,
                cfg.auth_rate_limit_per_min.min(30),
            )),
            admin_rate_limiter: Arc::new(IpRateLimiter::new(
                cfg.admin_rate_limit_per_min,
                cfg.admin_rate_limit_per_min.min(60),
            )),
            draft_quota_lock: Arc::new(std::sync::Mutex::new(())),
            draft_reserved_bytes: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            tmp_quota_lock: Arc::new(std::sync::Mutex::new(())),
            tmp_reserved_bytes: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            events_tx,
            session_revoked_tx,
            shutdown_rx: stop_rx.clone(),
            sse_semaphore: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_SSE)),
        });

        match state.refresh_dynamic_keys_from_disk() {
            Ok(true) => println!("Loaded dynamic operational keys from data/client/keys.json"),
            Ok(false) => {}
            Err(e) => eprintln!("WARNING: could not load dynamic operational keys from data/client/keys.json: {e}"),
        }
        let admin_enabled = state.auth.is_some();
        if let Some(ref auth) = state.auth {
            let (rev, rows) = search::collect_fts_snapshot(&state.data_dir, &state.snapshot_keys());
            let _ = auth.with_db(|c| search::write_fts_snapshot(c, rev.as_deref(), &rows));
            let seed_dir = state.data_dir.clone();
            if let Ok(_lock) = PublishLock::acquire(&seed_dir)
                && let Ok(n) = auth.with_db(|c| versioning::ensure_live_packs_seeded_with_conn(c, &seed_dir))
                && n > 0
            {
                println!("Seeded {n} live pack(s) into version history");
            }
        } else if let Ok(_lock) = PublishLock::acquire(&state.data_dir)
            && let Ok(n) = versioning::ensure_live_packs_seeded(&state.data_dir)
            && n > 0
        {
            println!("Seeded {n} live pack(s) into version history");
        }

        // Streaming upload routes (authenticated BEFORE reading body via outer admin_auth_middleware)
        let upload_routes = Router::new()
            .route("/api/admin/blobs/{sha}", put(api_blob_put))
            .route("/api/admin/bundle/preview", post(api_bundle_preview))
            .route("/api/admin/bundle/apply", post(api_bundle_apply))
            .route("/api/admin/drafts/upload", post(api_draft_upload_file))
            .route("/api/admin/drafts/import-mrpack", post(api_draft_import_mrpack))
            .layer(DefaultBodyLimit::max(MAX_BUNDLE_UPLOAD_BYTES as usize));

        // JSON-buffered client/trust proposal routes capped tightly at 96 MiB (max 64 MiB base64 core JAR + JSON)
        let proposal_routes = Router::new()
            .route("/api/admin/client/proposal/preview", post(api_client_proposal_preview))
            .route("/api/admin/client/proposal/apply", post(api_client_proposal_apply))
            .layer(DefaultBodyLimit::max(MAX_PROPOSAL_UPLOAD_BYTES));

        // All authenticated admin API & logout routes share pre-body auth + CSRF + CLI token scope middleware
        let admin_api_routes = Router::new()
            .route("/auth/logout", post(auth_logout))
            .route("/api/admin/me", get(api_me))
            .route("/api/admin/status", get(api_status))
            .route("/api/admin/client/status", get(api_client_status))
            .route("/api/admin/packs/search", get(api_packs_search))
            .route("/api/admin/download/packsync-srv", get(api_download_server_binary).head(api_download_server_binary))
            .route("/api/admin/packs/{pack}/live-draft", get(api_pack_live_draft))
            .route("/api/admin/packs/{pack}/unpublish-unsigned", post(api_pack_unpublish_unsigned))
            .route("/api/admin/packs/{pack}/{variant}", get(api_pack_variant_detail))
            .route("/api/admin/blobs/check", post(api_blobs_check))
            .route("/api/admin/publish", post(api_publish_commit))
            .route("/api/admin/verify", post(api_verify))
            .route("/api/admin/gc", post(api_gc))
            .route("/api/admin/events", get(api_events))
            .route("/api/admin/audit", get(api_audit))
            .route("/api/admin/tokens", get(api_tokens_list).post(api_tokens_mint))
            .route("/api/admin/tokens/expired", get(api_tokens_expired))
            .route("/api/admin/tokens/{id}", delete(api_tokens_revoke))
            // Pack Builder & Modrinth
            .route("/api/admin/versions/minecraft", get(api_versions_minecraft))
            .route("/api/admin/versions/loader", get(api_versions_loader))
            .route("/api/admin/modrinth/search", get(api_modrinth_search))
            .route("/api/admin/modrinth/project/{id}", get(api_modrinth_project))
            .route("/api/admin/modrinth/project/{id}/versions", get(api_modrinth_versions))
            .route("/api/admin/modrinth/deps", post(api_modrinth_deps))
            .route("/api/admin/modrinth/resolve", post(api_modrinth_resolve))
            .route("/api/admin/drafts", get(api_drafts_list))
            .route("/api/admin/drafts/import/{pack}", post(api_draft_import))
            .route("/api/admin/drafts/{name}", get(api_draft_get).put(api_draft_put).delete(api_draft_delete))
            .route("/api/admin/drafts/{name}/files/search", get(api_draft_files_search))
            .route("/api/admin/drafts/{name}/export-unsigned", post(api_draft_export_unsigned))
            // Pack Version History & Branches (server-only Git-like DAG)
            .route("/api/admin/history", get(api_history_packs))
            .route("/api/admin/history/{pack}/refs", get(api_history_refs))
            .route("/api/admin/history/{pack}/log", get(api_history_log))
            .route("/api/admin/history/{pack}/commits/{*rev}", get(api_history_commit_detail).post(api_history_commit_pin))
            .route("/api/admin/history/{pack}/diff", get(api_history_diff))
            .route("/api/admin/history/{pack}/branches", post(api_history_branch_create))
            .route("/api/admin/history/{pack}/branches/{*branch}", delete(api_history_branch_delete))
            .route("/api/admin/history/{pack}/tags", post(api_history_tag_create))
            .route("/api/admin/history/{pack}/tags/{*tag}", delete(api_history_tag_delete))
            .route("/api/admin/history/{pack}/commit", post(api_history_commit))
            .route("/api/admin/history/{pack}/restore", post(api_history_restore_branch))
            .route("/api/admin/history/{pack}/merge", post(api_history_merge_branch))
            .route("/api/admin/history/{pack}/checkout-draft", post(api_history_checkout_draft))
            .route("/api/admin/history/{pack}/export-restore", post(api_history_export_restore))
            .route("/api/admin/history/{pack}/export-merge", post(api_history_export_merge))
            .route("/api/admin/history/{pack}/export-variant", post(api_history_export_variant))
            .route("/api/admin/history/{pack}/export-remove-variant", post(api_history_export_remove_variant))
            .merge(upload_routes)
            .merge(proposal_routes)
            .route_layer(middleware::from_fn_with_state(
                Arc::clone(&state),
                admin_auth_middleware,
            ))
            .route_layer(middleware::from_fn_with_state(
                Arc::clone(&state),
                admin_rate_limit_middleware,
            ));

        let auth_and_ui_routes = Router::new()
            .route("/auth/login", get(auth_login))
            .route("/auth/callback", get(auth_callback))
            .route("/admin", get(admin_ui))
            .route("/admin/app.js", get(admin_ui_js))
            .route_layer(middleware::from_fn_with_state(
                Arc::clone(&state),
                auth_rate_limit_middleware,
            ));

        let app = Router::new()
            // Internal container health probe (not exposed publicly by Nginx/Caddy)
            .route("/healthz", get(healthz_handler).head(healthz_handler).fallback(method_not_allowed_handler))
            // Public read-only endpoints (HTTP §1)
            .route("/", get(public_root).head(public_root).fallback(method_not_allowed_handler))
            .route(
                "/files/{sha}",
                get(public_blob).head(public_blob).fallback(method_not_allowed_handler),
            )
            .route(
                "/packs/index.json",
                get(public_index_json)
                    .head(public_index_json)
                    .fallback(method_not_allowed_handler),
            )
            .route(
                "/client/root/{file}",
                get(public_client_root)
                    .head(public_client_root)
                    .fallback(method_not_allowed_handler),
            )
            .route(
                "/client/keys.json",
                get(public_client_keys)
                    .head(public_client_keys)
                    .fallback(method_not_allowed_handler),
            )
            .route(
                "/client/release.json",
                get(public_client_release)
                    .head(public_client_release)
                    .fallback(method_not_allowed_handler),
            )
            .route(
                "/packsync-installer.jar",
                get(public_installer_jar)
                    .head(public_installer_jar)
                    .fallback(method_not_allowed_handler),
            )
            .route(
                "/packs/{pack}/{variant}/{file}",
                get(public_pack_file)
                    .head(public_pack_file)
                    .fallback(method_not_allowed_handler),
            )
            // OIDC Auth & Admin UI (in-app per-IP rate limited)
            .merge(auth_and_ui_routes)
            .merge(admin_api_routes)
            .fallback(fallback_handler)
            .layer(middleware::from_fn(security_headers_middleware))
            .with_state(Arc::clone(&state));

        let listener = tokio::net::TcpListener::bind(&cfg.listen)
            .await
            .map_err(|e| format!("bind {}: {e}", cfg.listen))?;

        println!(
            "Serving {} on http://{}/ (Admin OIDC UI: {})",
            cfg.data_dir.display(),
            cfg.listen,
            if admin_enabled { "ENABLED at /admin" } else { "disabled (read-only static mode)" }
        );
        let shutdown_state = Arc::clone(&state);
        let mut stop_rx = stop_rx;
        let maint_state = Arc::clone(&state);
        let maint_handle = tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(3600));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Skip immediate tick (startup cleanup already ran)
            interval.tick().await;
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        let dd = maint_state.data_dir.clone();
                        let auth_opt = maint_state.auth.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            let _ = crate::storage::cleanup_stale_tmp(&dd, crate::storage::MIN_GC_GRACE_SECS);
                            if let Some(auth) = auth_opt {
                                auth.purge_expired_rows();
                            }
                        }).await;
                    }
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        });

        let stop_tx_sig = stop_tx.clone();
        let serve_res = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            let _ = stop_tx_sig.send(true);
        })
        .await
        .map_err(|e| format!("server error: {e}"));

        let _ = stop_tx.send(true);
        let _ = maint_handle.await;

        // All active HTTP handlers have now drained; clean up temp files and checkpoint SQLite WAL cleanly
        let dd_exit = shutdown_state.data_dir.clone();
        let auth_exit = shutdown_state.auth.clone();
        let removed_tmp = tokio::task::spawn_blocking(move || {
            let removed = crate::storage::cleanup_stale_tmp(&dd_exit, 0);
            if let Some(auth) = auth_exit {
                auth.checkpoint_db();
            }
            removed
        })
        .await
        .unwrap_or(0);
        println!("Shutdown complete (cleaned {removed_tmp} temp file(s)).");
        serve_res
    })
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {
            println!("Received SIGINT, shutting down gracefully...");
        }
        _ = terminate => {
            println!("Received SIGTERM, shutting down gracefully...");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limiter_enforces_burst_and_allows_different_ips() {
        let rl = IpRateLimiter::new(60, 3);
        let ip1: IpAddr = "198.51.100.10".parse().unwrap();
        let ip2: IpAddr = "198.51.100.11".parse().unwrap();
        assert!(rl.check(ip1).is_ok());
        assert!(rl.check(ip1).is_ok());
        assert!(rl.check(ip1).is_ok());
        assert!(rl.check(ip1).is_err());
        // Distinct IP is unaffected
        assert!(rl.check(ip2).is_ok());
    }

    #[test]
    fn client_ip_ignores_spoofed_headers_unless_trusted_proxy_peer() {
        let mut hdrs = HeaderMap::new();
        hdrs.insert("x-real-ip", HeaderValue::from_static("203.0.113.5"));
        hdrs.insert(
            "x-forwarded-for",
            HeaderValue::from_static("1.2.3.4, 203.0.113.9"),
        );

        let public_peer: IpAddr = "198.51.100.42".parse().unwrap();
        let loopback_peer: IpAddr = "127.0.0.1".parse().unwrap();
        let docker_peer: IpAddr = "172.18.0.1".parse().unwrap();

        // trust_proxy=false ignores headers even from loopback
        assert_eq!(extract_client_ip(&hdrs, Some(loopback_peer), false, &[]), loopback_peer);
        // trust_proxy=true ignores headers from non-private/public peer
        assert_eq!(extract_client_ip(&hdrs, Some(public_peer), true, &[]), public_peer);
        // trust_proxy=true honors X-Real-IP from loopback/Docker bridge
        assert_eq!(
            extract_client_ip(&hdrs, Some(docker_peer), true, &[]),
            "203.0.113.5".parse::<IpAddr>().unwrap()
        );

        // Explicit trusted proxy allowlist rejects unlisted private LAN peers
        let allow = parse_trusted_proxies(Some("10.0.0.4/32,10.0.0.5/32")).unwrap();
        let heimdall: IpAddr = "10.0.0.4".parse().unwrap();
        let mapped_heimdall: IpAddr = "::ffff:10.0.0.4".parse().unwrap();
        let other_lan: IpAddr = "10.0.0.99".parse().unwrap();
        assert_eq!(
            extract_client_ip(&hdrs, Some(heimdall), true, &allow),
            "203.0.113.5".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            extract_client_ip(&hdrs, Some(mapped_heimdall), true, &allow),
            "203.0.113.5".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            extract_client_ip(&hdrs, Some(other_lan), true, &allow),
            other_lan
        );

        // Without X-Real-IP, uses rightmost X-Forwarded-For (not spoofed leftmost)
        hdrs.remove("x-real-ip");
        assert_eq!(
            extract_client_ip(&hdrs, Some(loopback_peer), true, &[]),
            "203.0.113.9".parse::<IpAddr>().unwrap()
        );
    }
}
