use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use base64::{
    Engine as _,
    engine::general_purpose::URL_SAFE_NO_PAD as B64URL,
};
use chrono::{Duration, TimeZone, Utc};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header, jwk::JwkSet};
use rand::RngCore;
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration as StdDuration, Instant};

pub const SESSION_COOKIE: &str = "packsync_session";
pub const OIDC_TX_COOKIE: &str = "packsync_oidc_tx";
pub const HOST_SESSION_COOKIE: &str = "__Host-packsync_session";
pub const HOST_OIDC_TX_COOKIE: &str = "__Host-packsync_oidc_tx";
const DISCOVERY_CACHE_TTL: StdDuration = StdDuration::from_secs(3600);
const JWKS_CACHE_TTL: StdDuration = StdDuration::from_secs(3600);
const MAX_CONSUMED_OIDC_STATES: i64 = 10_000;
pub const CLI_SCOPE_PACK_PUBLISH: &str = "pack-publish";
pub const CLI_SCOPE_CLIENT_RELEASE: &str = "client-release";
pub const CLI_SCOPE_TRUST_ADMIN: &str = "trust-admin";

pub fn normalize_cli_token_scope(scope: Option<&str>) -> Result<String, String> {
    match scope.map(str::trim).filter(|s| !s.is_empty()) {
        None | Some(CLI_SCOPE_PACK_PUBLISH) => Ok(CLI_SCOPE_PACK_PUBLISH.to_string()),
        Some(CLI_SCOPE_CLIENT_RELEASE) => Ok(CLI_SCOPE_CLIENT_RELEASE.to_string()),
        Some(CLI_SCOPE_TRUST_ADMIN) => Ok(CLI_SCOPE_TRUST_ADMIN.to_string()),
        Some(other) => Err(format!(
            "invalid CLI token scope '{other}' (allowed: {CLI_SCOPE_PACK_PUBLISH}, {CLI_SCOPE_CLIENT_RELEASE}, {CLI_SCOPE_TRUST_ADMIN})"
        )),
    }
}

const MAX_ACTIVE_CLI_TOKENS_PER_USER: i64 = 20;
const MAX_READ_POOL_CONNS: usize = 8;

#[derive(Debug, Clone)]
pub struct OidcConfig {
    pub issuer_url: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub required_group: String,
    pub groups_claim: String,
    pub public_base_url: String,
    pub session_key: [u8; 32],
    pub insecure_dev: bool,
    /// Optional map: authentik username (lowercase) -> allowed signing key_id
    pub key_bindings: HashMap<String, String>,
    /// Retention period in days for expired/revoked CLI push tokens (0 = keep indefinitely)
    pub cli_token_retention_days: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DiscoveryDoc {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    #[serde(default)]
    pub userinfo_endpoint: Option<String>,
    #[serde(default)]
    pub end_session_endpoint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcTxState {
    pub state: String,
    pub nonce: String,
    pub code_verifier: String,
    pub exp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionData {
    #[serde(default)]
    pub sid: String,
    #[serde(default)]
    pub sub: Option<String>,
    pub user: String,
    pub email: Option<String>,
    pub groups: Vec<String>,
    pub csrf_token: String,
    pub exp: i64,
}

#[derive(Debug, Clone)]
pub struct OidcFinishError {
    pub forbidden: bool,
    pub message: String,
    pub clear_tx: bool,
}

impl OidcFinishError {
    fn auth(msg: impl Into<String>, clear_tx: bool) -> Self {
        Self {
            forbidden: false,
            message: msg.into(),
            clear_tx,
        }
    }
    fn forbidden(msg: impl Into<String>) -> Self {
        Self {
            forbidden: true,
            message: msg.into(),
            clear_tx: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuthIdentity {
    pub sid: Option<String>,
    pub sub: Option<String>,
    pub user: String,
    pub email: Option<String>,
    pub groups: Vec<String>,
    pub csrf_token: Option<String>,
    pub via_cli_token: bool,
    pub cli_scope: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct CliTokenView {
    pub id: String,
    pub user: String,
    pub label: String,
    pub scope: String,
    pub created_at: String,
    pub expires_at: String,
    pub last_used_at: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct CliTokenHistoryView {
    pub id: String,
    pub user: String,
    pub label: String,
    pub scope: String,
    pub created_at: String,
    pub expires_at: String,
    pub revoked_at: Option<String>,
    pub last_used_at: Option<String>,
    pub status: String,
}

#[derive(Debug, Serialize)]
pub struct ExpiredTokensUserSummary {
    pub user: String,
    pub count: u64,
}

#[derive(Debug, Serialize)]
pub struct ExpiredTokensPage {
    pub items: Vec<CliTokenHistoryView>,
    pub users: Vec<ExpiredTokensUserSummary>,
    pub selected_user: String,
    pub page: u32,
    pub per_page: u32,
    pub total: u64,
    pub total_pages: u32,
}

/// Idempotent schema migration for `cli_tokens` (`revoked_at`, `last_used_at`, and indexes).
/// Safe to call from both `AuthManager::new` and local CLI commands (`open_local_db`).
pub fn ensure_cli_tokens_migrations(conn: &Connection) -> Result<(), String> {
    let table_exists: bool = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'cli_tokens'",
            [],
            |_| Ok(true),
        )
        .optional()
        .map_err(|e| format!("check cli_tokens table: {e}"))?
        .unwrap_or(false);
    if !table_exists {
        return Ok(());
    }
    let mut existing = std::collections::HashSet::new();
    {
        let mut stmt = conn
            .prepare("PRAGMA table_info(cli_tokens)")
            .map_err(|e| format!("pragma cli_tokens: {e}"))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(1))
            .map_err(|e| format!("pragma cli_tokens rows: {e}"))?;
        for col in rows.flatten() {
            existing.insert(col);
        }
    }
    for (col, ddl) in [
        ("sub", "ALTER TABLE cli_tokens ADD COLUMN sub TEXT"),
        ("revoked_at", "ALTER TABLE cli_tokens ADD COLUMN revoked_at INTEGER"),
        ("last_used_at", "ALTER TABLE cli_tokens ADD COLUMN last_used_at INTEGER"),
        ("scope", "ALTER TABLE cli_tokens ADD COLUMN scope TEXT NOT NULL DEFAULT 'pack-publish'"),
    ] {
        if !existing.contains(col) {
            conn.execute(ddl, [])
                .map_err(|e| format!("migrate cli_tokens.{col}: {e}"))?;
        }
    }
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_cli_tokens_sub ON cli_tokens(sub);
         CREATE INDEX IF NOT EXISTS idx_cli_tokens_user_exp ON cli_tokens(user, expires_at DESC);
         CREATE INDEX IF NOT EXISTS idx_cli_tokens_sub_exp ON cli_tokens(sub, expires_at DESC);
         CREATE INDEX IF NOT EXISTS idx_cli_tokens_revoked ON cli_tokens(revoked_at);",
    )
    .map_err(|e| format!("init cli_tokens indexes: {e}"))?;
    Ok(())
}

pub struct AuthManager {
    pub cfg: OidcConfig,
    db_path: PathBuf,
    discovery: RwLock<Option<(DiscoveryDoc, Instant)>>,
    jwks: RwLock<Option<(JwkSet, Instant)>>,
    db: Mutex<Connection>,
    read_pool: Mutex<Vec<Connection>>,
}

impl AuthManager {
    pub fn new(cfg: OidcConfig, db_path: &Path) -> Result<Arc<Self>, String> {
        if cfg.required_group.trim().is_empty() {
            return Err("OIDC_REQUIRED_GROUP must not be empty (failing closed)".into());
        }
        if let Some(parent) = db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create dir {}: {e}", parent.display()))?;
        }
        if !db_path.exists() {
            let _ = OpenOptions::new()
                .create(true)
                .write(true)
                .mode(0o600)
                .open(db_path);
        }
        let _ = fs::set_permissions(db_path, fs::Permissions::from_mode(0o600));
        let conn = Connection::open(db_path)
            .map_err(|e| format!("open token DB {}: {e}", db_path.display()))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS cli_tokens (
                 token_hash  TEXT PRIMARY KEY,
                 id          TEXT NOT NULL UNIQUE,
                 sub         TEXT,
                 user        TEXT NOT NULL,
                 email       TEXT,
                 groups_json TEXT NOT NULL,
                 label       TEXT NOT NULL,
                 scope       TEXT NOT NULL DEFAULT 'pack-publish',
                 created_at  INTEGER NOT NULL,
                 expires_at  INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_cli_tokens_user ON cli_tokens(user);
             CREATE INDEX IF NOT EXISTS idx_cli_tokens_exp  ON cli_tokens(expires_at);
             CREATE TABLE IF NOT EXISTS sessions (
                 sid        TEXT PRIMARY KEY,
                 sub        TEXT,
                 user       TEXT NOT NULL,
                 created_at INTEGER NOT NULL,
                 expires_at INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_sessions_exp ON sessions(expires_at);
             CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user);
             CREATE TABLE IF NOT EXISTS consumed_oidc_states (
                 state_hash TEXT PRIMARY KEY,
                 expires_at INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_consumed_oidc_states_exp ON consumed_oidc_states(expires_at);",
        )
        .map_err(|e| format!("init token DB schema: {e}"))?;
        for suffix in ["-wal", "-shm"] {
            let mut side = db_path.as_os_str().to_os_string();
            side.push(suffix);
            let sp = Path::new(&side);
            if sp.exists() {
                let _ = fs::set_permissions(sp, fs::Permissions::from_mode(0o600));
            }
        }
        // Idempotent migrations for existing DBs created before `sub` was persisted on cli_tokens / sessions
        for table in ["cli_tokens", "sessions"] {
            let mut has_sub = false;
            if let Ok(mut stmt) = conn.prepare(&format!("PRAGMA table_info({table})"))
                && let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(1))
            {
                for col in rows.flatten() {
                    if col == "sub" {
                        has_sub = true;
                        break;
                    }
                }
            }
            if !has_sub {
                conn.execute(&format!("ALTER TABLE {table} ADD COLUMN sub TEXT"), [])
                    .map_err(|e| format!("migrate {table}.sub: {e}"))?;
            }
        }
        ensure_cli_tokens_migrations(&conn)?;
        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_sessions_sub ON sessions(sub);",
        )
        .map_err(|e| format!("init sub indexes: {e}"))?;
        crate::builder::init_drafts_table(&conn)?;
        crate::versioning::init_versioning_tables(&conn)?;
        crate::search::init_fts_tables(&conn)?;

        Ok(Arc::new(Self {
            cfg,
            db_path: db_path.to_path_buf(),
            discovery: RwLock::new(None),
            jwks: RwLock::new(None),
            db: Mutex::new(conn),
            read_pool: Mutex::new(Vec::new()),
        }))
    }

    pub fn derive_session_key(secret: Option<&str>) -> [u8; 32] {
        if let Some(s) = secret
            && !s.is_empty()
        {
            if s.len() < 32 {
                eprintln!("WARNING: SESSION_SECRET is shorter than 32 characters; generate at least 32 random bytes (e.g. `openssl rand -hex 32`)");
            }
            let mut h = Sha256::new();
            h.update(b"packsync-session-key-v1\0");
            h.update(s.as_bytes());
            return h.finalize().into();
        }
        eprintln!("WARNING: SESSION_SECRET not set; using ephemeral random key (sessions reset on restart)");
        let mut key = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut key);
        key
    }

    pub fn parse_key_bindings(raw: Option<&str>) -> Result<HashMap<String, String>, String> {
        let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(HashMap::new());
        };
        if s.starts_with('{') {
            let map: HashMap<String, String> = serde_json::from_str(s)
                .map_err(|e| format!("invalid PACKSYNC_KEY_BINDINGS JSON: {e}"))?;
            return Ok(map
                .into_iter()
                .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_ascii_lowercase()))
                .collect());
        }
        let mut out = HashMap::new();
        for pair in s.split(',') {
            let pair = pair.trim();
            if pair.is_empty() {
                continue;
            }
            let Some((u, k)) = pair.split_once('=') else {
                return Err(format!(
                    "invalid PACKSYNC_KEY_BINDINGS entry '{pair}' (expected user=key_id)"
                ));
            };
            out.insert(
                u.trim().to_ascii_lowercase(),
                k.trim().to_ascii_lowercase(),
            );
        }
        Ok(out)
    }

    pub fn bound_key_for(&self, user: &str) -> Option<&str> {
        let lower = user.to_ascii_lowercase();
        if let Some(k) = self.cfg.key_bindings.get(&format!("user:{lower}")) {
            return Some(k.as_str());
        }
        if lower.starts_with("sub:") || lower.starts_with("user:") {
            return None;
        }
        self.cfg.key_bindings.get(&lower).map(String::as_str)
    }

    pub fn bound_key_for_identity(&self, ident: &AuthIdentity) -> Option<&str> {
        if let Some(ref sub) = ident.sub {
            let sub_l = sub.to_ascii_lowercase();
            if let Some(k) = self.cfg.key_bindings.get(&format!("sub:{sub_l}")) {
                return Some(k.as_str());
            }
            if !sub_l.starts_with("sub:")
                && !sub_l.starts_with("user:")
                && let Some(k) = self.cfg.key_bindings.get(&sub_l)
            {
                return Some(k.as_str());
            }
        }
        self.bound_key_for(&ident.user)
    }

    /// Returns the required signing key_id for `ident`, failing closed when `PACKSYNC_KEY_BINDINGS`
    /// is configured and the user has no matching entry.
    pub fn required_key_for_identity(&self, ident: &AuthIdentity) -> Result<Option<&str>, String> {
        if self.cfg.key_bindings.is_empty() {
            return Ok(None);
        }
        if let Some(k) = self.bound_key_for_identity(ident) {
            return Ok(Some(k));
        }
        Err(format!(
            "user '{}' is not bound to any signing key in PACKSYNC_KEY_BINDINGS",
            ident.user
        ))
    }

    pub fn session_cookie_name(&self) -> &'static str {
        if self.cfg.insecure_dev {
            SESSION_COOKIE
        } else {
            HOST_SESSION_COOKIE
        }
    }

    pub fn oidc_tx_cookie_name(&self) -> &'static str {
        if self.cfg.insecure_dev {
            OIDC_TX_COOKIE
        } else {
            HOST_OIDC_TX_COOKIE
        }
    }

    pub fn redirect_uri(&self) -> String {
        format!("{}/auth/callback", self.cfg.public_base_url.trim_end_matches('/'))
    }

    fn http_agent() -> ureq::Agent {
        let cfg = ureq::Agent::config_builder()
            .timeout_global(Some(StdDuration::from_secs(15)))
            .max_redirects(0)
            .build();
        ureq::Agent::new_with_config(cfg)
    }

    pub fn get_discovery(&self) -> Result<DiscoveryDoc, String> {
        if let Ok(guard) = self.discovery.read()
            && let Some((ref doc, fetched_at)) = *guard
            && fetched_at.elapsed() < DISCOVERY_CACHE_TTL
        {
            return Ok(doc.clone());
        }
        let base = self.cfg.issuer_url.trim_end_matches('/');
        let url = format!("{base}/.well-known/openid-configuration");
        let agent = Self::http_agent();
        let mut resp = agent
            .get(&url)
            .header("Accept", "application/json")
            .call()
            .map_err(|e| format!("OIDC discovery failed ({url}): {e}"))?;
        let doc: DiscoveryDoc = resp
            .body_mut()
            .read_json()
            .map_err(|e| format!("parse OIDC discovery ({url}): {e}"))?;
        // OIDC Discovery 1.0 §4.3: issuer MUST match configured issuer_url
        if doc.issuer.trim_end_matches('/') != base {
            return Err(format!(
                "OIDC discovery issuer mismatch: expected '{base}', got '{}'",
                doc.issuer
            ));
        }
        // Validate discovered endpoint URLs enforce strict HTTPS (unless insecure_dev)
        // AND share the exact origin (scheme, host, port) of the configured OIDC issuer.
        let issuer_parsed = crate::validate::validate_https_only_url(base, self.cfg.insecure_dev)
            .map_err(|e| format!("unsafe OIDC issuer_url: {e}"))?;
        let issuer_origin = (
            issuer_parsed.scheme().to_ascii_lowercase(),
            issuer_parsed.host_str().unwrap_or("").to_ascii_lowercase(),
            issuer_parsed.port_or_known_default(),
        );
        for (label, ep) in [
            ("authorization_endpoint", Some(doc.authorization_endpoint.as_str())),
            ("token_endpoint", Some(doc.token_endpoint.as_str())),
            ("jwks_uri", Some(doc.jwks_uri.as_str())),
            ("userinfo_endpoint", doc.userinfo_endpoint.as_deref()),
            ("end_session_endpoint", doc.end_session_endpoint.as_deref()),
        ] {
            if let Some(raw_ep) = ep {
                let ep_parsed = crate::validate::validate_https_only_url(raw_ep, self.cfg.insecure_dev)
                    .map_err(|e| format!("OIDC discovery unsafe {label}: {e}"))?;
                let ep_origin = (
                    ep_parsed.scheme().to_ascii_lowercase(),
                    ep_parsed.host_str().unwrap_or("").to_ascii_lowercase(),
                    ep_parsed.port_or_known_default(),
                );
                if ep_origin != issuer_origin {
                    return Err(format!(
                        "OIDC discovery {label} origin mismatch: expected {}://{}{}, got '{raw_ep}'",
                        issuer_origin.0,
                        issuer_origin.1,
                        issuer_origin.2.map(|p| format!(":{p}")).unwrap_or_default()
                    ));
                }
            }
        }
        if let Ok(mut guard) = self.discovery.write() {
            *guard = Some((doc.clone(), Instant::now()));
        }
        Ok(doc)
    }

    fn fetch_jwks(&self, jwks_uri: &str, force_refresh: bool) -> Result<JwkSet, String> {
        if !force_refresh
            && let Ok(guard) = self.jwks.read()
            && let Some((ref set, fetched_at)) = *guard
            && fetched_at.elapsed() < JWKS_CACHE_TTL
        {
            return Ok(set.clone());
        }
        let agent = Self::http_agent();
        let mut resp = agent
            .get(jwks_uri)
            .header("Accept", "application/json")
            .call()
            .map_err(|e| format!("fetch JWKS ({jwks_uri}): {e}"))?;
        let set: JwkSet = resp
            .body_mut()
            .read_json()
            .map_err(|e| format!("parse JWKS ({jwks_uri}): {e}"))?;
        if let Ok(mut guard) = self.jwks.write() {
            *guard = Some((set.clone(), Instant::now()));
        }
        Ok(set)
    }

    pub fn seal_json<T: Serialize>(&self, aad: &[u8], val: &T) -> Result<String, String> {
        let pt = serde_json::to_vec(val).map_err(|e| format!("serialize cookie: {e}"))?;
        let mut nonce_bytes = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let cipher = Aes256Gcm::new_from_slice(&self.cfg.session_key)
            .map_err(|e| format!("cipher init: {e}"))?;
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload { msg: &pt, aad },
            )
            .map_err(|e| format!("seal cookie: {e}"))?;
        let mut combined = Vec::with_capacity(12 + ct.len());
        combined.extend_from_slice(&nonce_bytes);
        combined.extend_from_slice(&ct);
        Ok(B64URL.encode(combined))
    }

    pub fn open_json<T: for<'de> Deserialize<'de>>(&self, aad: &[u8], token: &str) -> Result<T, String> {
        let combined = B64URL
            .decode(token)
            .map_err(|_| "invalid cookie encoding".to_string())?;
        if combined.len() < 12 + 16 {
            return Err("truncated cookie".into());
        }
        let (nonce_bytes, ct) = combined.split_at(12);
        let cipher = Aes256Gcm::new_from_slice(&self.cfg.session_key)
            .map_err(|e| format!("cipher init: {e}"))?;
        let pt = cipher
            .decrypt(
                Nonce::from_slice(nonce_bytes),
                Payload { msg: ct, aad },
            )
            .map_err(|_| "invalid or expired cookie".to_string())?;
        serde_json::from_slice(&pt).map_err(|_| "corrupt cookie payload".to_string())
    }

    pub fn format_cookie(&self, name: &str, value: &str, max_age_secs: i64) -> String {
        let secure = if self.cfg.insecure_dev { "" } else { "; Secure" };
        format!(
            "{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age_secs}{secure}"
        )
    }

    /// Atomically marks a verified, server-issued OIDC transaction state as consumed (replay blocklist).
    /// Returns `true` only on the very first consumption; any replay returns `false`.
    /// Called strictly AFTER AEAD decryption + expiry + state-match of `tx_cookie`, so unauthenticated
    /// requests can never write to SQLite or evict legitimate login transactions.
    pub fn consume_oidc_state(&self, state: &str, expires_at: i64) -> bool {
        let state_hash = hex::encode(Sha256::digest(state.as_bytes()));
        let now_ts = Utc::now().timestamp();
        if expires_at <= now_ts {
            return false;
        }
        let Ok(conn) = self.db.lock() else {
            return false;
        };
        let _ = conn.execute(
            "DELETE FROM consumed_oidc_states WHERE expires_at <= ?1",
            params![now_ts],
        );
        // Insert first (returns 0 if already consumed); if table is at cap, evict oldest entries
        // instead of failing closed globally, so a flood cannot lock out legitimate admin logins.
        let inserted = conn
            .execute(
                "INSERT OR IGNORE INTO consumed_oidc_states (state_hash, expires_at) VALUES (?1, ?2)",
                params![state_hash, expires_at],
            )
            .map(|n| n == 1)
            .unwrap_or(false);
        if !inserted {
            return false;
        }
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM consumed_oidc_states", [], |r| r.get(0))
            .unwrap_or(0);
        if count > MAX_CONSUMED_OIDC_STATES {
            let excess = count - MAX_CONSUMED_OIDC_STATES;
            let _ = conn.execute(
                "DELETE FROM consumed_oidc_states
                 WHERE state_hash IN (
                     SELECT state_hash FROM consumed_oidc_states
                     WHERE state_hash != ?1
                     ORDER BY expires_at ASC
                     LIMIT ?2
                 )",
                params![state_hash, excess],
            );
        }
        true
    }

    pub fn end_session_url(&self) -> Option<String> {
        let doc = self.get_discovery().ok()?;
        let ep = doc.end_session_endpoint?;
        let mut u = url::Url::parse(&ep).ok()?;
        u.query_pairs_mut()
            .append_pair("post_logout_redirect_uri", &self.cfg.public_base_url)
            .append_pair("client_id", &self.cfg.client_id);
        Some(u.to_string())
    }

    pub fn start_login(&self) -> Result<(String, String), String> {
        let doc = self.get_discovery()?;
        let state = random_b64url(24);
        let nonce = random_b64url(24);
        let code_verifier = random_b64url(32);
        let challenge = B64URL.encode(Sha256::digest(code_verifier.as_bytes()));

        // Stateless login initiation: state/nonce/PKCE verifier are sealed in an AES-256-GCM
        // cookie with a 10-minute expiry. Single-use consumption is recorded in SQLite only on
        // /auth/callback after verifying the AEAD cookie, eliminating unauthenticated DB writes.
        let exp_ts = (Utc::now() + Duration::minutes(10)).timestamp();
        let tx = OidcTxState {
            state: state.clone(),
            nonce: nonce.clone(),
            code_verifier,
            exp: exp_ts,
        };
        let sealed = self.seal_json(b"packsync-oidc-tx", &tx)?;
        let cookie = self.format_cookie(self.oidc_tx_cookie_name(), &sealed, 600);

        let mut auth_url = url::Url::parse(&doc.authorization_endpoint)
            .map_err(|e| format!("bad authorization_endpoint: {e}"))?;
        auth_url
            .query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.cfg.client_id)
            .append_pair("redirect_uri", &self.redirect_uri())
            .append_pair("scope", "openid profile email groups")
            .append_pair("state", &state)
            .append_pair("nonce", &nonce)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");

        Ok((auth_url.to_string(), cookie))
    }

    pub fn finish_login(&self, code: &str, state: &str, tx_cookie: &str) -> Result<SessionData, OidcFinishError> {
        let tx: OidcTxState = self
            .open_json(b"packsync-oidc-tx", tx_cookie)
            .map_err(|e| OidcFinishError::auth(e, false))?;
        // Check state match BEFORE clearing or consuming the transaction cookie so a cross-site
        // forged callback cannot disrupt an in-progress legitimate login.
        if !constant_time_eq(tx.state.as_bytes(), state.as_bytes()) {
            return Err(OidcFinishError::auth("OIDC state mismatch (possible CSRF)", false));
        }
        if Utc::now().timestamp() > tx.exp {
            return Err(OidcFinishError::auth(
                "OIDC login transaction expired; please try again",
                true,
            ));
        }
        // Single-use OIDC transaction consumption BEFORE any outbound token exchange
        if !self.consume_oidc_state(&tx.state, tx.exp) {
            return Err(OidcFinishError::auth(
                "OIDC login transaction already used or expired; please try again",
                true,
            ));
        }

        let doc = self
            .get_discovery()
            .map_err(|e| OidcFinishError::auth(e, true))?;
        let agent = Self::http_agent();
        let redirect = self.redirect_uri();
        let mut form: Vec<(&str, &str)> = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &redirect),
            ("client_id", &self.cfg.client_id),
            ("code_verifier", &tx.code_verifier),
        ];
        let secret_owned = self.cfg.client_secret.clone();
        let req = agent
            .post(&doc.token_endpoint)
            .header("Accept", "application/json");
        if let Some(ref sec) = secret_owned {
            // RFC 6749 §2.3.1: use a single client authentication method (client_secret_post)
            form.push(("client_secret", sec));
        }

        let mut resp = req
            .send_form(form)
            .map_err(|e| OidcFinishError::auth(format!("OIDC token exchange failed: {e}"), true))?;
        let token_json: Value = resp
            .body_mut()
            .read_json()
            .map_err(|e| OidcFinishError::auth(format!("parse OIDC token response: {e}"), true))?;

        let id_token = token_json
            .get("id_token")
            .and_then(Value::as_str)
            .ok_or_else(|| OidcFinishError::auth("OIDC token response missing id_token", true))?;
        let access_token = token_json.get("access_token").and_then(Value::as_str);

        let claims = self
            .verify_id_token(&doc, id_token, &tx.nonce)
            .map_err(|e| OidcFinishError::auth(e, true))?;

        let sub_str = claims
            .get("sub")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| OidcFinishError::auth("OIDC ID Token missing valid string sub claim", true))?
            .to_string();
        let sub = Some(sub_str.clone());

        let mut groups = extract_groups(&claims, &self.cfg.groups_claim);
        let mut user = claims
            .get("preferred_username")
            .and_then(Value::as_str)
            .or_else(|| claims.get("email").and_then(Value::as_str))
            .unwrap_or(&sub_str)
            .to_string();
        let mut email = claims
            .get("email")
            .and_then(Value::as_str)
            .map(ToString::to_string);

        if groups.is_empty()
            && let (Some(ui_url), Some(at)) = (&doc.userinfo_endpoint, access_token)
            && let Ok(mut ui_resp) = agent
                .get(ui_url)
                .header("Authorization", &format!("Bearer {at}"))
                .header("Accept", "application/json")
                .call()
            && let Ok(ui_json) = ui_resp.body_mut().read_json::<Value>()
        {
            // OIDC Core §5.3.4: UserInfo sub MUST match ID Token sub
            let ui_sub = ui_json.get("sub").and_then(Value::as_str);
            if ui_sub != Some(sub_str.as_str()) {
                return Err(OidcFinishError::auth(
                    "OIDC UserInfo sub mismatch with ID Token sub",
                    true,
                ));
            }
            groups = extract_groups(&ui_json, &self.cfg.groups_claim);
            if user.is_empty()
                && let Some(u) = ui_json
                    .get("preferred_username")
                    .and_then(Value::as_str)
                    .or_else(|| ui_json.get("email").and_then(Value::as_str))
                    .or_else(|| ui_json.get("sub").and_then(Value::as_str))
            {
                user = u.to_string();
            }
            if email.is_none() {
                email = ui_json
                    .get("email")
                    .and_then(Value::as_str)
                    .map(ToString::to_string);
            }
        }

        if user.is_empty() {
            return Err(OidcFinishError::auth(
                "OIDC token missing user identity (preferred_username/email/sub)",
                true,
            ));
        }
        if self.cfg.required_group.trim().is_empty()
            || !groups.iter().any(|g| g == &self.cfg.required_group)
        {
            return Err(OidcFinishError::forbidden(format!(
                "FORBIDDEN: user '{user}' is not authorized to access this server"
            )));
        }

        let sid = random_b64url(24);
        let now_ts = Utc::now().timestamp();
        let exp_ts = (Utc::now() + Duration::hours(8)).timestamp();
        {
            let conn = self
                .db
                .lock()
                .map_err(|_| OidcFinishError::auth("DB lock poisoned", true))?;
            let _ = conn.execute("DELETE FROM sessions WHERE expires_at <= ?1", params![now_ts]);
            conn.execute(
                "INSERT INTO sessions (sid, sub, user, created_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![sid, sub, user, now_ts, exp_ts],
            )
            .map_err(|e| OidcFinishError::auth(format!("store session: {e}"), true))?;
        }

        Ok(SessionData {
            sid,
            sub,
            user,
            email,
            groups,
            csrf_token: random_b64url(24),
            exp: exp_ts,
        })
    }

    fn verify_id_token(&self, doc: &DiscoveryDoc, id_token: &str, expected_nonce: &str) -> Result<Value, String> {
        let header = decode_header(id_token).map_err(|e| format!("bad id_token header: {e}"))?;
        let alg = header.alg;
        if !matches!(
            alg,
            Algorithm::RS256
                | Algorithm::RS384
                | Algorithm::RS512
                | Algorithm::ES256
                | Algorithm::ES384
                | Algorithm::PS256
        ) {
            return Err(format!("unsupported id_token JWT algorithm: {alg:?}"));
        }

        let jwk = {
            let set = self.fetch_jwks(&doc.jwks_uri, false)?;
            match find_jwk(&set, header.kid.as_deref()) {
                Some(k) => k,
                None => {
                    let refreshed = self.fetch_jwks(&doc.jwks_uri, true)?;
                    find_jwk(&refreshed, header.kid.as_deref())
                        .ok_or_else(|| "no matching JWK found for id_token kid".to_string())?
                }
            }
        };

        if let Some(jwk_alg) = jwk.common.key_algorithm {
            let expected = format!("{alg:?}");
            let got = format!("{jwk_alg:?}");
            if expected != got {
                return Err(format!(
                    "id_token alg '{expected}' does not match JWK algorithm '{got}'"
                ));
            }
        }
        let dec_key = DecodingKey::from_jwk(&jwk)
            .map_err(|e| format!("construct decoding key from JWK: {e}"))?;
        let mut validation = Validation::new(alg);
        validation.validate_nbf = true;
        validation.set_required_spec_claims(&["exp", "sub", "iss", "aud"]);
        validation.set_audience(&[self.cfg.client_id.as_str()]);
        let iss_a = doc.issuer.clone();
        let iss_b = doc.issuer.trim_end_matches('/').to_string();
        let iss_c = format!("{iss_b}/");
        validation.set_issuer(&[iss_a, iss_b, iss_c]);

        let token_data = decode::<Value>(id_token, &dec_key, &validation)
            .map_err(|e| format!("id_token verification failed: {e}"))?;
        // OIDC Core §3.1.3.7: if aud contains multiple audiences, azp MUST be present and equal client_id
        if let Some(aud_arr) = token_data.claims.get("aud").and_then(Value::as_array)
            && aud_arr.len() > 1
        {
            let azp = token_data.claims.get("azp").and_then(Value::as_str);
            if azp != Some(self.cfg.client_id.as_str()) {
                return Err("id_token has multiple audiences but azp does not match client_id".into());
            }
        }
        let got_nonce = token_data
            .claims
            .get("nonce")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !constant_time_eq(got_nonce.as_bytes(), expected_nonce.as_bytes()) {
            return Err("id_token nonce mismatch".into());
        }
        Ok(token_data.claims)
    }

    pub fn verify_session_cookie(&self, raw_cookie: &str) -> Option<SessionData> {
        let sess: SessionData = self.open_json(b"packsync-session", raw_cookie).ok()?;
        let now_ts = Utc::now().timestamp();
        if now_ts > sess.exp || sess.sid.is_empty() {
            return None;
        }
        if self.cfg.required_group.trim().is_empty()
            || !sess.groups.iter().any(|g| g == &self.cfg.required_group)
        {
            return None;
        }
        let row: Option<i64> = self
            .with_read_db(|conn| {
                conn.query_row(
                    "SELECT expires_at FROM sessions WHERE sid = ?1 AND user = ?2",
                    params![sess.sid, sess.user],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| e.to_string())
            })
            .ok()?;
        let db_exp = row?;
        if db_exp <= now_ts {
            if let Ok(conn) = self.db.lock() {
                let _ = conn.execute("DELETE FROM sessions WHERE sid = ?1", params![sess.sid]);
            }
            return None;
        }
        Some(sess)
    }

    /// Checks whether a previously authenticated session ID is still present and unexpired in SQLite.
    pub fn is_session_active(&self, sid: &str, user: &str) -> bool {
        if sid.is_empty() {
            return false;
        }
        let now_ts = Utc::now().timestamp();
        let row: Option<i64> = self
            .with_read_db(|conn| {
                conn.query_row(
                    "SELECT expires_at FROM sessions WHERE sid = ?1 AND user = ?2",
                    params![sid, user],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| e.to_string())
            })
            .ok()
            .flatten();
        matches!(row, Some(db_exp) if db_exp > now_ts)
    }

    pub fn revoke_session(&self, sid: &str) -> bool {
        let Ok(conn) = self.db.lock() else {
            return false;
        };
        conn.execute("DELETE FROM sessions WHERE sid = ?1", params![sid])
            .map(|n| n > 0)
            .unwrap_or(false)
    }

    #[allow(dead_code)]
    pub fn mint_cli_token(
        &self,
        ident: &AuthIdentity,
        label: String,
        ttl_mins: i64,
    ) -> Result<(String, CliTokenView), String> {
        self.mint_cli_token_scoped(ident, label, ttl_mins, None)
    }

    pub fn mint_cli_token_scoped(
        &self,
        ident: &AuthIdentity,
        label: String,
        ttl_mins: i64,
        scope: Option<&str>,
    ) -> Result<(String, CliTokenView), String> {
        let scope_val = normalize_cli_token_scope(scope)?;
        let clamped = ttl_mins.clamp(5, 60);
        let raw_token = format!("pst_{}", random_b64url(32));
        let hash_bytes: [u8; 32] = Sha256::digest(raw_token.as_bytes()).into();
        let token_hash = hex::encode(hash_bytes);
        let id = hex::encode(&hash_bytes[..8]);
        let now = Utc::now();
        let exp = now + Duration::minutes(clamped);
        let clean_label: String = if label.trim().is_empty() {
            "cli-push".into()
        } else {
            label.trim().chars().take(64).collect()
        };
        let groups_json = serde_json::to_string(&ident.groups)
            .map_err(|e| format!("serialize groups: {e}"))?;

        let conn = self.db.lock().map_err(|_| "DB lock poisoned".to_string())?;
        let now_ts = now.timestamp();
        self.purge_expired_cli_tokens_on(&conn, now_ts);
        let active_count: i64 = if let Some(ref sub) = ident.sub
            && !sub.is_empty()
        {
            conn.query_row(
                "SELECT COUNT(*) FROM cli_tokens WHERE (sub = ?1 OR (sub IS NULL AND user = ?2)) AND expires_at > ?3 AND revoked_at IS NULL",
                params![sub, ident.user, now_ts],
                |r| r.get(0),
            )
            .unwrap_or(0)
        } else {
            conn.query_row(
                "SELECT COUNT(*) FROM cli_tokens WHERE sub IS NULL AND user = ?1 AND expires_at > ?2 AND revoked_at IS NULL",
                params![ident.user, now_ts],
                |r| r.get(0),
            )
            .unwrap_or(0)
        };
        if active_count >= MAX_ACTIVE_CLI_TOKENS_PER_USER {
            return Err(format!(
                "Active CLI token limit reached ({MAX_ACTIVE_CLI_TOKENS_PER_USER}); revoke an existing token first"
            ));
        }
        conn.execute(
            "INSERT INTO cli_tokens (token_hash, id, sub, user, email, groups_json, label, scope, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                token_hash,
                id,
                ident.sub,
                ident.user,
                ident.email,
                groups_json,
                clean_label,
                scope_val,
                now.timestamp(),
                exp.timestamp()
            ],
        )
        .map_err(|e| format!("store CLI token: {e}"))?;

        let view = CliTokenView {
            id,
            user: ident.user.clone(),
            label: clean_label,
            scope: scope_val,
            created_at: now.to_rfc3339(),
            expires_at: exp.to_rfc3339(),
            last_used_at: None,
        };
        Ok((raw_token, view))
    }

    pub fn verify_cli_token(&self, bearer: &str) -> Option<AuthIdentity> {
        if !is_valid_cli_token_syntax(bearer) {
            return None;
        }
        let token_hash = hex::encode(Sha256::digest(bearer.as_bytes()));
        let now_ts = Utc::now().timestamp();
        let row: Option<(Option<String>, String, Option<String>, String, String, i64, Option<i64>, Option<i64>)> = self
            .with_read_db(|conn| {
                conn.query_row(
                    "SELECT sub, user, email, groups_json, COALESCE(scope, 'pack-publish'), expires_at, revoked_at, last_used_at
                     FROM cli_tokens WHERE token_hash = ?1",
                    params![token_hash],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                            r.get(6)?,
                            r.get(7)?,
                        ))
                    },
                )
                .optional()
                .map_err(|e| e.to_string())
            })
            .ok()?;
        let (sub, user, email, groups_json, scope, expires_at, revoked_at, last_used_at) = row?;
        if revoked_at.is_some() || expires_at <= now_ts {
            return None;
        }
        let groups: Vec<String> = serde_json::from_str(&groups_json).unwrap_or_default();
        if self.cfg.required_group.trim().is_empty()
            || !groups.iter().any(|g| g == &self.cfg.required_group)
        {
            return None;
        }
        if last_used_at.map(|ts| now_ts.saturating_sub(ts) >= 5).unwrap_or(true)
            && let Ok(conn) = self.db.lock()
        {
            let _ = conn.execute(
                "UPDATE cli_tokens SET last_used_at = ?1 WHERE token_hash = ?2",
                params![now_ts, token_hash],
            );
        }
        Some(AuthIdentity {
            sid: None,
            sub,
            user,
            email,
            groups,
            csrf_token: None,
            via_cli_token: true,
            cli_scope: Some(scope),
        })
    }

    fn fmt_ts(ts: i64) -> String {
        Utc.timestamp_opt(ts, 0)
            .single()
            .unwrap_or_else(Utc::now)
            .to_rfc3339()
    }

    pub fn list_cli_tokens(&self, for_sub: Option<&str>, for_user: &str) -> Vec<CliTokenView> {
        let now_ts = Utc::now().timestamp();
        self.with_read_db(|conn| {
            let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<CliTokenView> {
                let created_ts: i64 = r.get(4)?;
                let expires_ts: i64 = r.get(5)?;
                let last_used_ts: Option<i64> = r.get(6)?;
                Ok(CliTokenView {
                    id: r.get(0)?,
                    user: r.get(1)?,
                    label: r.get(2)?,
                    scope: r.get(3)?,
                    created_at: Self::fmt_ts(created_ts),
                    expires_at: Self::fmt_ts(expires_ts),
                    last_used_at: last_used_ts.map(Self::fmt_ts),
                })
            };
            if let Some(sub) = for_sub.filter(|s| !s.is_empty()) {
                let mut stmt = conn
                    .prepare(
                        "SELECT id, user, label, COALESCE(scope, 'pack-publish'), created_at, expires_at, last_used_at
                         FROM cli_tokens
                         WHERE (sub = ?1 OR (sub IS NULL AND user = ?2))
                           AND expires_at > ?3 AND revoked_at IS NULL
                         ORDER BY created_at DESC",
                    )
                    .map_err(|e| e.to_string())?;
                let rows = stmt
                    .query_map(params![sub, for_user, now_ts], map_row)
                    .map_err(|e| e.to_string())?;
                Ok(rows.filter_map(Result::ok).collect())
            } else {
                let mut stmt = conn
                    .prepare(
                        "SELECT id, user, label, COALESCE(scope, 'pack-publish'), created_at, expires_at, last_used_at
                         FROM cli_tokens
                         WHERE sub IS NULL AND user = ?1
                           AND expires_at > ?2 AND revoked_at IS NULL
                         ORDER BY created_at DESC",
                    )
                    .map_err(|e| e.to_string())?;
                let rows = stmt
                    .query_map(params![for_user, now_ts], map_row)
                    .map_err(|e| e.to_string())?;
                Ok(rows.filter_map(Result::ok).collect())
            }
        })
        .unwrap_or_default()
    }

    pub fn list_expired_cli_tokens(
        &self,
        requested_user: Option<&str>,
        current_user: &str,
        page: u32,
        per_page: u32,
    ) -> ExpiredTokensPage {
        let now_ts = Utc::now().timestamp();
        let per_page = per_page.clamp(1, 100);
        let selected_user = requested_user
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(current_user)
            .to_string();

        self.with_read_db(|conn| {
            let mut users: Vec<ExpiredTokensUserSummary> = Vec::new();
            {
                let mut stmt = conn
                    .prepare(
                        "SELECT user, COUNT(*)
                         FROM cli_tokens
                         WHERE revoked_at IS NOT NULL OR expires_at <= ?1
                         GROUP BY user
                         ORDER BY LOWER(user) ASC",
                    )
                    .map_err(|e| e.to_string())?;
                let rows = stmt
                    .query_map(params![now_ts], |r| {
                        Ok(ExpiredTokensUserSummary {
                            user: r.get(0)?,
                            count: r.get::<_, i64>(1)?.max(0) as u64,
                        })
                    })
                    .map_err(|e| e.to_string())?;
                users.extend(rows.filter_map(Result::ok));
            }
            if !users.iter().any(|u| u.user.eq_ignore_ascii_case(current_user)) {
                users.push(ExpiredTokensUserSummary {
                    user: current_user.to_string(),
                    count: 0,
                });
                users.sort_by(|a, b| a.user.to_lowercase().cmp(&b.user.to_lowercase()));
            }

            let filter_all = selected_user == "*";
            let total: u64 = if filter_all {
                conn.query_row(
                    "SELECT COUNT(*) FROM cli_tokens
                     WHERE revoked_at IS NOT NULL OR expires_at <= ?1",
                    params![now_ts],
                    |r| r.get::<_, i64>(0),
                )
                .unwrap_or(0)
                .max(0) as u64
            } else {
                conn.query_row(
                    "SELECT COUNT(*) FROM cli_tokens
                     WHERE user = ?1 COLLATE NOCASE
                       AND (revoked_at IS NOT NULL OR expires_at <= ?2)",
                    params![&selected_user, now_ts],
                    |r| r.get::<_, i64>(0),
                )
                .unwrap_or(0)
                .max(0) as u64
            };

            let total_pages = if total == 0 {
                1
            } else {
                ((total + per_page as u64 - 1) / per_page as u64) as u32
            };
            let clamped_page = page.clamp(1, total_pages);
            let offset = (clamped_page - 1) as i64 * per_page as i64;

            let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<CliTokenHistoryView> {
                let created_ts: i64 = r.get(4)?;
                let expires_ts: i64 = r.get(5)?;
                let revoked_ts: Option<i64> = r.get(6)?;
                let last_used_ts: Option<i64> = r.get(7)?;
                let status = if revoked_ts.is_some() {
                    "revoked".to_string()
                } else {
                    "expired".to_string()
                };
                Ok(CliTokenHistoryView {
                    id: r.get(0)?,
                    user: r.get(1)?,
                    label: r.get(2)?,
                    scope: r.get(3)?,
                    created_at: Self::fmt_ts(created_ts),
                    expires_at: Self::fmt_ts(expires_ts),
                    revoked_at: revoked_ts.map(Self::fmt_ts),
                    last_used_at: last_used_ts.map(Self::fmt_ts),
                    status,
                })
            };

            let items: Vec<CliTokenHistoryView> = if filter_all {
                let mut stmt = conn
                    .prepare(
                        "SELECT id, user, label, COALESCE(scope, 'pack-publish'), created_at, expires_at, revoked_at, last_used_at
                         FROM cli_tokens
                         WHERE revoked_at IS NOT NULL OR expires_at <= ?1
                         ORDER BY COALESCE(revoked_at, expires_at) DESC, created_at DESC
                         LIMIT ?2 OFFSET ?3",
                    )
                    .map_err(|e| e.to_string())?;
                let rows = stmt
                    .query_map(params![now_ts, per_page as i64, offset], map_row)
                    .map_err(|e| e.to_string())?;
                rows.filter_map(Result::ok).collect()
            } else {
                let mut stmt = conn
                    .prepare(
                        "SELECT id, user, label, COALESCE(scope, 'pack-publish'), created_at, expires_at, revoked_at, last_used_at
                         FROM cli_tokens
                         WHERE user = ?1 COLLATE NOCASE
                           AND (revoked_at IS NOT NULL OR expires_at <= ?2)
                         ORDER BY COALESCE(revoked_at, expires_at) DESC, created_at DESC
                         LIMIT ?3 OFFSET ?4",
                    )
                    .map_err(|e| e.to_string())?;
                let rows = stmt
                    .query_map(params![&selected_user, now_ts, per_page as i64, offset], map_row)
                    .map_err(|e| e.to_string())?;
                rows.filter_map(Result::ok).collect()
            };

            Ok(ExpiredTokensPage {
                items,
                users,
                selected_user: selected_user.clone(),
                page: clamped_page,
                per_page,
                total,
                total_pages,
            })
        })
        .unwrap_or_else(|_| ExpiredTokensPage {
            items: Vec::new(),
            users: vec![ExpiredTokensUserSummary {
                user: current_user.to_string(),
                count: 0,
            }],
            selected_user,
            page: 1,
            per_page,
            total: 0,
            total_pages: 1,
        })
    }

    pub fn with_db<T, F: FnOnce(&Connection) -> Result<T, String>>(&self, f: F) -> Result<T, String> {
        let conn = self.db.lock().map_err(|_| "DB lock poisoned".to_string())?;
        f(&conn)
    }

    /// Executes a read-only SQLite query using a pooled WAL reader connection without blocking
    /// on the single writer mutex.
    pub fn with_read_db<T, F: FnOnce(&Connection) -> Result<T, String>>(&self, f: F) -> Result<T, String> {
        let pooled = self.read_pool.lock().ok().and_then(|mut v| v.pop());
        let conn = match pooled {
            Some(c) => c,
            None => {
                let c = Connection::open_with_flags(
                    &self.db_path,
                    OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                )
                .map_err(|e| format!("open read-only DB {}: {e}", self.db_path.display()))?;
                let _ = c.execute_batch("PRAGMA busy_timeout = 5000; PRAGMA query_only = ON;");
                c
            }
        };
        let res = f(&conn);
        if let Ok(mut pool) = self.read_pool.lock()
            && pool.len() < MAX_READ_POOL_CONNS
        {
            pool.push(conn);
        }
        res
    }

    fn purge_expired_cli_tokens_on(&self, conn: &Connection, now_ts: i64) {
        if self.cfg.cli_token_retention_days == 0 {
            return;
        }
        let retention_secs = self
            .cfg
            .cli_token_retention_days
            .saturating_mul(86_400)
            .min(i64::MAX as u64) as i64;
        let cutoff = now_ts.saturating_sub(retention_secs);
        let _ = conn.execute(
            "DELETE FROM cli_tokens
             WHERE (revoked_at IS NOT NULL OR expires_at <= ?1)
               AND COALESCE(revoked_at, expires_at) <= ?2",
            params![now_ts, cutoff],
        );
    }

    /// Purges expired sessions, OIDC state replay rows, and (when configured) CLI tokens older
    /// than `cli_token_retention_days` (0 = indefinite retention).
    pub fn purge_expired_rows(&self) {
        let now_ts = Utc::now().timestamp();
        if let Ok(conn) = self.db.lock() {
            let _ = conn.execute("DELETE FROM sessions WHERE expires_at <= ?1", params![now_ts]);
            self.purge_expired_cli_tokens_on(&conn, now_ts);
            let _ = conn.execute(
                "DELETE FROM consumed_oidc_states WHERE expires_at <= ?1",
                params![now_ts],
            );
        }
    }

    /// Runs a WAL checkpoint (TRUNCATE) during graceful shutdown so SQLite state is cleanly flushed.
    pub fn checkpoint_db(&self) {
        self.purge_expired_rows();
        if let Ok(mut pool) = self.read_pool.lock() {
            pool.clear();
        }
        if let Ok(conn) = self.db.lock() {
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        }
    }

    pub fn revoke_cli_token(&self, for_sub: Option<&str>, for_user: &str, id: &str) -> bool {
        let Ok(conn) = self.db.lock() else {
            return false;
        };
        let now_ts = Utc::now().timestamp();
        if let Some(sub) = for_sub.filter(|s| !s.is_empty()) {
            conn.execute(
                "UPDATE cli_tokens
                 SET revoked_at = ?1
                 WHERE (sub = ?2 OR (sub IS NULL AND user = ?3))
                   AND id = ?4
                   AND revoked_at IS NULL
                   AND expires_at > ?1",
                params![now_ts, sub, for_user, id],
            )
            .map(|n| n > 0)
            .unwrap_or(false)
        } else {
            conn.execute(
                "UPDATE cli_tokens
                 SET revoked_at = ?1
                 WHERE sub IS NULL AND user = ?2
                   AND id = ?3
                   AND revoked_at IS NULL
                   AND expires_at > ?1",
                params![now_ts, for_user, id],
            )
            .map(|n| n > 0)
            .unwrap_or(false)
        }
    }
}

fn jwk_allows_signature(j: &jsonwebtoken::jwk::Jwk) -> bool {
    j.common
        .public_key_use
        .as_ref()
        .map(|u| format!("{u:?}") == "Signature")
        .unwrap_or(true)
}

fn find_jwk(set: &JwkSet, kid: Option<&str>) -> Option<jsonwebtoken::jwk::Jwk> {
    if let Some(k) = kid {
        set.keys
            .iter()
            .find(|j| j.common.key_id.as_deref() == Some(k) && jwk_allows_signature(j))
            .cloned()
    } else if set.keys.len() == 1 {
        set.keys.first().filter(|j| jwk_allows_signature(j)).cloned()
    } else {
        // Refuse ambiguous ID tokens missing `kid` when the IdP publishes multiple keys
        None
    }
}

fn extract_groups(val: &Value, claim: &str) -> Vec<String> {
    match val.get(claim) {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(ToString::to_string)
            .collect(),
        Some(Value::String(s)) => s.split_whitespace().map(ToString::to_string).collect(),
        _ => Vec::new(),
    }
}

pub fn random_b64url(len: usize) -> String {
    let mut buf = vec![0u8; len];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    B64URL.encode(buf)
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn extract_cookie(cookie_header: &str, name: &str) -> Option<String> {
    for part in cookie_header.split(';') {
        let part = part.trim();
        if let Some((k, v)) = part.split_once('=')
            && k.trim() == name
        {
            return Some(v.trim().to_string());
        }
    }
    None
}

pub fn is_valid_cli_token_syntax(bearer: &str) -> bool {
    let Some(rest) = bearer.strip_prefix("pst_") else {
        return false;
    };
    rest.len() == 43
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_token_syntax_validation() {
        let valid = format!("pst_{}", random_b64url(32));
        assert!(is_valid_cli_token_syntax(&valid));
        assert!(!is_valid_cli_token_syntax("not-a-token"));
        assert!(!is_valid_cli_token_syntax("pst_short"));
        assert!(!is_valid_cli_token_syntax(&format!("pst_{}!", "a".repeat(42))));
        assert!(!is_valid_cli_token_syntax(&format!("pst_{}", "a".repeat(44))));
    }

    #[test]
    fn key_binding_sub_namespace_cannot_be_spoofed_by_username() {
        let dir = tempfile::tempdir().unwrap();
        let bindings = AuthManager::parse_key_bindings(Some(
            "sub:alice-immutable-sub=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,user:bob=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        ))
        .unwrap();
        let mgr = AuthManager::new(
            OidcConfig {
                issuer_url: "https://auth.example.com/o/packsync".into(),
                client_id: "cid".into(),
                client_secret: None,
                required_group: "maintainers".into(),
                groups_claim: "groups".into(),
                public_base_url: "https://packs.example.com".into(),
                session_key: [7u8; 32],
                insecure_dev: false,
                key_bindings: bindings,
                cli_token_retention_days: 0,
            },
            &dir.path().join(".packsync.db"),
        )
        .unwrap();

        let alice = AuthIdentity {
            sid: None,
            sub: Some("alice-immutable-sub".into()),
            user: "alice".into(),
            email: None,
            groups: vec!["maintainers".into()],
            csrf_token: None,
            via_cli_token: false,
            cli_scope: None,
        };
        assert_eq!(
            mgr.bound_key_for_identity(&alice),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );

        // An unbound user setting their mutable username to "sub:alice-immutable-sub" must NOT match Alice's sub binding!
        let spoof = AuthIdentity {
            sid: None,
            sub: Some("evil-sub".into()),
            user: "sub:alice-immutable-sub".into(),
            email: None,
            groups: vec!["maintainers".into()],
            csrf_token: None,
            via_cli_token: false,
            cli_scope: None,
        };
        assert_eq!(mgr.bound_key_for_identity(&spoof), None);
        assert!(mgr.required_key_for_identity(&spoof).is_err());

        // Bob matches via explicit user:bob
        let bob = AuthIdentity {
            sid: None,
            sub: Some("bob-sub".into()),
            user: "bob".into(),
            email: None,
            groups: vec!["maintainers".into()],
            csrf_token: None,
            via_cli_token: false,
            cli_scope: None,
        };
        assert_eq!(
            mgr.bound_key_for_identity(&bob),
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        );
    }

    #[test]
    fn consume_oidc_state_evicts_oldest_without_global_lockout() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AuthManager::new(
            OidcConfig {
                issuer_url: "https://auth.example.com/o/packsync".into(),
                client_id: "cid".into(),
                client_secret: None,
                required_group: "maintainers".into(),
                groups_claim: "groups".into(),
                public_base_url: "https://packs.example.com".into(),
                session_key: [9u8; 32],
                insecure_dev: false,
                key_bindings: HashMap::new(),
                cli_token_retention_days: 0,
            },
            &dir.path().join(".packsync.db"),
        )
        .unwrap();

        let future = Utc::now().timestamp() + 600;
        // Pre-populate table to the cap with older expirations
        mgr.with_db(|conn| {
            let tx = conn.unchecked_transaction().unwrap();
            for i in 0..MAX_CONSUMED_OIDC_STATES {
                tx.execute(
                    "INSERT INTO consumed_oidc_states (state_hash, expires_at) VALUES (?1, ?2)",
                    params![format!("old-{i:06}"), future - 100 + (i % 50)],
                )
                .unwrap();
            }
            tx.commit().unwrap();
            Ok(())
        })
        .unwrap();

        // Fresh login state MUST still succeed (no global lockout) and evict oldest entry
        assert!(mgr.consume_oidc_state("fresh-state-1", future));
        // Replaying the same fresh state MUST still be rejected
        assert!(!mgr.consume_oidc_state("fresh-state-1", future));
        let count: i64 = mgr
            .with_read_db(|c| {
                c.query_row("SELECT COUNT(*) FROM consumed_oidc_states", [], |r| r.get(0))
                    .map_err(|e| e.to_string())
            })
            .unwrap();
        assert_eq!(count, MAX_CONSUMED_OIDC_STATES);
    }

    #[test]
    fn cli_token_mint_enforces_per_user_cap() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AuthManager::new(
            OidcConfig {
                issuer_url: "https://auth.example.com/o/packsync".into(),
                client_id: "cid".into(),
                client_secret: None,
                required_group: "maintainers".into(),
                groups_claim: "groups".into(),
                public_base_url: "https://packs.example.com".into(),
                session_key: [3u8; 32],
                insecure_dev: false,
                key_bindings: HashMap::new(),
                cli_token_retention_days: 0,
            },
            &dir.path().join(".packsync.db"),
        )
        .unwrap();
        let alice = AuthIdentity {
            sid: Some("s1".into()),
            sub: Some("sub-alice".into()),
            user: "alice".into(),
            email: None,
            groups: vec!["maintainers".into()],
            csrf_token: Some("c1".into()),
            via_cli_token: false,
            cli_scope: None,
        };
        for i in 0..MAX_ACTIVE_CLI_TOKENS_PER_USER {
            mgr.mint_cli_token(&alice, format!("t-{i}"), 15).unwrap();
        }
        let err = mgr.mint_cli_token(&alice, "overflow".into(), 15).unwrap_err();
        assert!(err.contains("limit reached"), "got: {err}");
    }

    #[test]
    fn find_jwk_rejects_missing_kid_when_multiple_keys() {
        let jwks: JwkSet = serde_json::from_value(serde_json::json!({
            "keys": [
                {"kty": "RSA", "kid": "k1", "use": "sig", "n": "AQAB", "e": "AQAB"},
                {"kty": "RSA", "kid": "k2", "use": "sig", "n": "AQAB", "e": "AQAB"}
            ]
        }))
        .unwrap();
        assert!(find_jwk(&jwks, None).is_none());
        assert!(find_jwk(&jwks, Some("k2")).is_some());
    }

    #[test]
    fn expired_and_revoked_cli_tokens_retained_and_paginated() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AuthManager::new(
            OidcConfig {
                issuer_url: "https://auth.example.com/o/packsync".into(),
                client_id: "cid".into(),
                client_secret: None,
                required_group: "maintainers".into(),
                groups_claim: "groups".into(),
                public_base_url: "https://packs.example.com".into(),
                session_key: [5u8; 32],
                insecure_dev: false,
                key_bindings: HashMap::new(),
                cli_token_retention_days: 0,
            },
            &dir.path().join(".packsync.db"),
        )
        .unwrap();

        let alice = AuthIdentity {
            sid: Some("s1".into()),
            sub: Some("sub-alice".into()),
            user: "alice".into(),
            email: None,
            groups: vec!["maintainers".into()],
            csrf_token: Some("c1".into()),
            via_cli_token: false,
            cli_scope: None,
        };
        let bob = AuthIdentity {
            sid: Some("s2".into()),
            sub: Some("sub-bob".into()),
            user: "bob".into(),
            email: None,
            groups: vec!["maintainers".into()],
            csrf_token: Some("c2".into()),
            via_cli_token: false,
            cli_scope: None,
        };

        let (raw1, t1) = mgr.mint_cli_token(&alice, "a-revoked".into(), 15).unwrap();
        assert!(mgr.verify_cli_token(&raw1).is_some());
        assert!(mgr.revoke_cli_token(alice.sub.as_deref(), &alice.user, &t1.id));
        assert!(mgr.verify_cli_token(&raw1).is_none());

        let (raw2, t2) = mgr.mint_cli_token(&alice, "a-expired-1".into(), 15).unwrap();
        let (_raw3, t3) = mgr.mint_cli_token(&alice, "a-expired-2".into(), 15).unwrap();
        let (_raw4, t4) = mgr.mint_cli_token(&bob, "b-expired".into(), 15).unwrap();

        let past = Utc::now().timestamp() - 3600;
        mgr.with_db(|c| {
            c.execute("UPDATE cli_tokens SET expires_at = ?1 WHERE id IN (?2, ?3, ?4)", params![past, &t2.id, &t3.id, &t4.id])
                .map_err(|e| e.to_string())?;
            Ok(())
        }).unwrap();

        // Verifying expired token fails without deleting it; purge with retention=0 retains everything
        assert!(mgr.verify_cli_token(&raw2).is_none());
        mgr.purge_expired_rows();

        // Active list is empty for both users
        assert!(mgr.list_cli_tokens(alice.sub.as_deref(), &alice.user).is_empty());
        assert!(mgr.list_cli_tokens(bob.sub.as_deref(), &bob.user).is_empty());

        // Paginated per-user view for alice (3 ended tokens, 2 per page -> 2 pages)
        let p1 = mgr.list_expired_cli_tokens(None, &alice.user, 1, 2);
        assert_eq!(p1.selected_user, "alice");
        assert_eq!(p1.total, 3);
        assert_eq!(p1.total_pages, 2);
        assert_eq!(p1.items.len(), 2);
        assert!(p1.users.iter().any(|u| u.user == "alice" && u.count == 3));
        assert!(p1.users.iter().any(|u| u.user == "bob" && u.count == 1));
        // Most recent ended token is the revoked one (revoked_at = now > past)
        assert_eq!(p1.items[0].status, "revoked");
        assert!(p1.items[0].last_used_at.is_some());

        let p2 = mgr.list_expired_cli_tokens(Some("alice"), &alice.user, 2, 2);
        assert_eq!(p2.items.len(), 1);
        assert_eq!(p2.items[0].status, "expired");

        // Switching to bob shows bob's expired token
        let pb = mgr.list_expired_cli_tokens(Some("bob"), &alice.user, 1, 10);
        assert_eq!(pb.total, 1);
        assert_eq!(pb.items[0].label, "b-expired");
    }

    #[test]
    fn cli_token_retention_cleanup_purges_old_entries_when_enabled() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AuthManager::new(
            OidcConfig {
                issuer_url: "https://auth.example.com/o/packsync".into(),
                client_id: "cid".into(),
                client_secret: None,
                required_group: "maintainers".into(),
                groups_claim: "groups".into(),
                public_base_url: "https://packs.example.com".into(),
                session_key: [6u8; 32],
                insecure_dev: false,
                key_bindings: HashMap::new(),
                cli_token_retention_days: 30,
            },
            &dir.path().join(".packsync.db"),
        )
        .unwrap();

        let alice = AuthIdentity {
            sid: Some("s1".into()),
            sub: Some("sub-alice".into()),
            user: "alice".into(),
            email: None,
            groups: vec!["maintainers".into()],
            csrf_token: Some("c1".into()),
            via_cli_token: false,
            cli_scope: None,
        };
        let (_r1, old_tok) = mgr.mint_cli_token(&alice, "very-old".into(), 15).unwrap();
        let (_r2, recent_tok) = mgr.mint_cli_token(&alice, "recent-exp".into(), 15).unwrap();
        let (_r3, _active_tok) = mgr.mint_cli_token(&alice, "still-active".into(), 60).unwrap();

        let now = Utc::now().timestamp();
        mgr.with_db(|c| {
            c.execute("UPDATE cli_tokens SET expires_at = ?1 WHERE id = ?2", params![now - 40 * 86_400, &old_tok.id])
                .map_err(|e| e.to_string())?;
            c.execute("UPDATE cli_tokens SET expires_at = ?1 WHERE id = ?2", params![now - 5 * 86_400, &recent_tok.id])
                .map_err(|e| e.to_string())?;
            Ok(())
        }).unwrap();

        mgr.purge_expired_rows();

        assert_eq!(mgr.list_cli_tokens(alice.sub.as_deref(), &alice.user).len(), 1);
        let hist = mgr.list_expired_cli_tokens(Some("alice"), &alice.user, 1, 10);
        assert_eq!(hist.total, 1);
        assert_eq!(hist.items[0].label, "recent-exp");
    }

    #[test]
    fn is_session_active_tracks_revocation_and_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AuthManager::new(
            OidcConfig {
                issuer_url: "https://auth.example.com/o/packsync".into(),
                client_id: "cid".into(),
                client_secret: None,
                required_group: "maintainers".into(),
                groups_claim: "groups".into(),
                public_base_url: "https://packs.example.com".into(),
                session_key: [8u8; 32],
                insecure_dev: false,
                key_bindings: HashMap::new(),
                cli_token_retention_days: 0,
            },
            &dir.path().join(".packsync.db"),
        )
        .unwrap();
        let now = Utc::now().timestamp();
        mgr.with_db(|c| {
            c.execute(
                "INSERT INTO sessions (sid, sub, user, created_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                params!["sid-live", "sub-a", "alice", now, now + 3600],
            )
            .map_err(|e| e.to_string())?;
            c.execute(
                "INSERT INTO sessions (sid, sub, user, created_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                params!["sid-exp", "sub-a", "alice", now - 7200, now - 10],
            )
            .map_err(|e| e.to_string())?;
            Ok(())
        })
        .unwrap();
        assert!(mgr.is_session_active("sid-live", "alice"));
        assert!(!mgr.is_session_active("sid-live", "bob"));
        assert!(!mgr.is_session_active("sid-exp", "alice"));
        assert!(mgr.revoke_session("sid-live"));
        assert!(!mgr.is_session_active("sid-live", "alice"));
    }
}
