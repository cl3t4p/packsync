use crate::builder::sanitize_terminal_str;
use crate::crypto::{
    CTX_CLIENT, CTX_INDEX, CTX_KEYS, CTX_MANIFEST, CTX_ROOT, CTX_VERSION_META, ENVELOPE_FORMAT, HybridKeyPair,
    HybridPublicKey, MAX_SIGNATURES_PER_ENVELOPE, PublicKeyEntry, SignedEnvelope,
    append_signature, parse_public_keys_json, sign_envelope, verify_envelope_threshold,
};
use crate::storage::{
    AuditLogEntry, PublishLock, append_audit_log, atomic_write_bytes, atomic_write_json,
    canonical_origin_key, sha256_file,
};
use crate::validate::{SHA256_RE, is_valid_pack_name, validate_public_base_url};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::time::Duration as StdDuration;

pub const PROPOSAL_FORMAT: &str = "packsync-proposal-v1";
pub const MAX_ROOT_CHAIN_HOPS: usize = 64;
pub const MAX_CORE_JAR_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB
pub const MAX_METADATA_FETCH_BYTES: u64 = 2 * 1024 * 1024; // 2 MiB
pub const EXPIRY_WARNING_DAYS: i64 = 30;
pub const MAX_EXPIRES_DAYS: u64 = 3650; // 10 years
pub const MAX_CORE_JAR_B64_BYTES: usize = ((MAX_CORE_JAR_BYTES as usize) / 3 + 2) * 4;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RootPayload {
    pub schema: u32,
    pub version: u64,
    pub generated: String,
    pub origin: String,
    pub threshold: usize,
    pub keys: Vec<PublicKeyEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoleThresholds {
    pub client: usize,
    pub pack: usize,
    pub index: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperationalKeyEntry {
    pub key_id: String,
    pub alg: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub roles: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub packs: Option<Vec<String>>,
    /// Optional OIDC principal(s) bound to this key (e.g. `["sub:<authentik_sub>"]`).
    /// Enforced server-side during publish/bundle commit and rotated automatically via `/client/keys.json`.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub principals: Option<Vec<String>>,
    pub ed25519: String,
    pub ml_dsa_87: String,
}

impl OperationalKeyEntry {
    pub fn to_public_entry(&self) -> PublicKeyEntry {
        PublicKeyEntry {
            key_id: self.key_id.clone(),
            alg: self.alg.clone(),
            label: self.label.clone(),
            ed25519: self.ed25519.clone(),
            ml_dsa_87: self.ml_dsa_87.clone(),
        }
    }

    pub fn to_hybrid_public_key(&self) -> Result<HybridPublicKey, String> {
        HybridPublicKey::from_entry(&self.to_public_entry())
    }

    pub fn has_role(&self, role: &str) -> bool {
        self.roles.iter().any(|r| r == role)
    }

    /// Returns true if this operational key is scoped to publish `pack_name`.
    #[allow(dead_code)]
    pub fn allows_pack(&self, pack_name: &str) -> bool {
        if !self.has_role("pack") {
            return false;
        }
        match &self.packs {
            None => true,
            Some(list) => list.iter().any(|p| p == "*" || p == pack_name),
        }
    }

    /// Returns true if this operational key has the `"index"` role and is scoped to alter `pack_name` in `index.json`.
    pub fn allows_index_pack(&self, pack_name: &str) -> bool {
        if !self.has_role("index") {
            return false;
        }
        match &self.packs {
            None => true,
            Some(list) => list.iter().any(|p| p == "*" || p == pack_name),
        }
    }

    /// Returns true if this operational key has wildcard pack scope for global `index.json` metadata (e.g. installer JAR).
    pub fn allows_global_index(&self) -> bool {
        if !self.has_role("index") {
            return false;
        }
        match &self.packs {
            None => true,
            Some(list) => list.iter().any(|p| p == "*"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperationalKeysetPayload {
    pub schema: u32,
    pub revision: u64,
    pub origin: String,
    pub generated: String,
    pub expires: String,
    pub thresholds: RoleThresholds,
    pub keys: Vec<OperationalKeyEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientReleasePayload {
    pub schema: u32,
    pub revision: u64,
    pub version: String,
    pub origin: String,
    pub generated: String,
    pub expires: String,
    pub min_java: u32,
    pub sha256: String,
    pub size: u64,
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

/// Offline co-signing proposal file (`.psproposal`) passed between maintainers and uploaded to `/api/admin/client/proposal/*`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProposalFile {
    pub format: String,
    pub kind: String, // "root" | "keys" | "client"
    pub ctx: String,
    #[allow(dead_code)]
    pub envelope: SignedEnvelope,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub core_jar_b64: Option<String>,
}

#[derive(Clone)]
pub struct VerifiedRoot {
    pub payload: RootPayload,
    pub keys: Vec<HybridPublicKey>,
    pub envelope: SignedEnvelope,
}

#[derive(Clone)]
pub struct VerifiedKeyset {
    pub payload: OperationalKeysetPayload,
    pub keys: Vec<(OperationalKeyEntry, HybridPublicKey)>,
    pub signers: Vec<String>,
}

impl VerifiedKeyset {
    pub fn keys_for_role(&self, role: &str) -> Vec<HybridPublicKey> {
        self.keys
            .iter()
            .filter(|(e, _)| e.has_role(role))
            .map(|(_, pk)| pk.clone())
            .collect()
    }

    pub fn pack_keys_for(&self, pack_name: &str) -> Vec<HybridPublicKey> {
        self.keys
            .iter()
            .filter(|(e, _)| e.allows_pack(pack_name))
            .map(|(_, pk)| pk.clone())
            .collect()
    }

    pub fn check_not_expired(&self) -> Result<(), String> {
        let expires = parse_required_rfc3339(&self.payload.expires, "expires")?;
        if Utc::now() > expires {
            return Err(format!(
                "operational keyset (rev {}) expired at {} — refresh /client/keys.json with 2-of-3 Root keys",
                self.payload.revision, self.payload.expires
            ));
        }
        Ok(())
    }

    /// Returns true if any operational key in this signed keyset declares OIDC principal bindings.
    pub fn has_signed_principals(&self) -> bool {
        self.keys
            .iter()
            .any(|(e, _)| e.principals.as_ref().is_some_and(|ps| !ps.is_empty()))
    }

    /// Returns all active operational `key_id`s whose signed `principals` match `ident`
    /// (`sub:<sub_lower>`, plain `<sub_lower>`, `user:<user_lower>`, or plain `<user_lower>`).
    pub fn bound_keys_for_identity(&self, ident: &crate::oidc::AuthIdentity) -> Vec<String> {
        let mut match_tokens: Vec<String> = Vec::new();
        if let Some(ref sub) = ident.sub {
            let sub_l = sub.trim().to_ascii_lowercase();
            if !sub_l.is_empty() {
                match_tokens.push(format!("sub:{sub_l}"));
                if !sub_l.starts_with("sub:") && !sub_l.starts_with("user:") {
                    match_tokens.push(sub_l);
                }
            }
        }
        let user_l = ident.user.trim().to_ascii_lowercase();
        if !user_l.is_empty() {
            match_tokens.push(format!("user:{user_l}"));
            if !user_l.starts_with("sub:") && !user_l.starts_with("user:") {
                match_tokens.push(user_l);
            }
        }
        let mut out = Vec::new();
        for (entry, _) in &self.keys {
            if let Some(ref principals) = entry.principals
                && principals.iter().any(|p| {
                    let pl = p.trim().to_ascii_lowercase();
                    match_tokens.iter().any(|t| t == &pl)
                })
            {
                out.push(entry.key_id.clone());
            }
        }
        out
    }

    /// Fail-closed principal binding lookup against signed `keys.json` `principals`.
    /// Returns `Ok(None)` if no key in `keys.json` uses `principals`.
    pub fn required_keys_for_identity(
        &self,
        ident: &crate::oidc::AuthIdentity,
    ) -> Result<Option<Vec<String>>, String> {
        if !self.has_signed_principals() {
            return Ok(None);
        }
        let bound = self.bound_keys_for_identity(ident);
        if !bound.is_empty() {
            return Ok(Some(bound));
        }
        Err(format!(
            "user '{}' is not bound to any active signing key in signed /client/keys.json (rev {})",
            ident.user, self.payload.revision
        ))
    }

    /// Maps normalized principal strings to their bound operational `key_id`s (for Admin UI display).
    pub fn principal_bindings_map(&self) -> HashMap<String, Vec<String>> {
        let mut map: HashMap<String, Vec<String>> = HashMap::new();
        for (entry, _) in &self.keys {
            if let Some(ref principals) = entry.principals {
                for p in principals {
                    let norm = p.trim().to_ascii_lowercase();
                    if !norm.is_empty() {
                        let list = map.entry(norm).or_default();
                        if !list.contains(&entry.key_id) {
                            list.push(entry.key_id.clone());
                        }
                    }
                }
            }
        }
        map
    }

    /// Verifies a `packs/index.json` envelope enforcing live expiry, `"index"` role,
    /// `thresholds.index`, and optional required signer key ID(s).
    pub fn verify_index_envelope(
        &self,
        env: &SignedEnvelope,
        required_key_ids: Option<&[String]>,
    ) -> Result<(Vec<u8>, String), String> {
        let (bytes, primary, _) = self.verify_index_envelope_with_signers(env, required_key_ids)?;
        Ok((bytes, primary))
    }

    /// Verifies a `packs/index.json` envelope and also returns all distinct verified `"index"` signer key IDs.
    pub fn verify_index_envelope_with_signers(
        &self,
        env: &SignedEnvelope,
        required_key_ids: Option<&[String]>,
    ) -> Result<(Vec<u8>, String, Vec<String>), String> {
        self.check_not_expired()?;
        let allowed = self.keys_for_role("index");
        let (bytes, signers) = verify_envelope_threshold(
            env,
            CTX_INDEX,
            &allowed,
            self.payload.thresholds.index,
        )?;
        let primary = enforce_required_signer(&signers, required_key_ids)?;
        Ok((bytes, primary, signers))
    }

    pub fn verify_version_meta_envelope_with_signers(
        &self,
        env: &SignedEnvelope,
        required_key_ids: Option<&[String]>,
    ) -> Result<(Vec<u8>, String, Vec<String>), String> {
        self.check_not_expired()?;
        let allowed = self.keys_for_role("index");
        let (bytes, signers) = verify_envelope_threshold(
            env,
            CTX_VERSION_META,
            &allowed,
            self.payload.thresholds.index,
        )?;
        let primary = enforce_required_signer(&signers, required_key_ids)?;
        Ok((bytes, primary, signers))
    }

    /// Enforces per-pack scope (`packs[]`) on `"index"` signers whenever `packs/index.json`
    /// adds, modifies, or removes a pack entry (or alters global `installer` metadata).
    pub fn verify_index_pack_scope(
        &self,
        verified_signers: &[String],
        affected_packs: &BTreeSet<String>,
        installer_changed: bool,
    ) -> Result<(), String> {
        let needed = self.payload.thresholds.index;
        for pack_name in affected_packs {
            let scoped_count = verified_signers
                .iter()
                .filter(|kid| {
                    self.keys
                        .iter()
                        .find(|(e, _)| &e.key_id == *kid)
                        .is_some_and(|(e, _)| e.allows_index_pack(pack_name))
                })
                .count();
            if scoped_count < needed {
                return Err(format!(
                    "packs/index.json modifies or removes pack '{pack_name}', but only {scoped_count}/{needed} verified index signer(s) are authorized for pack '{pack_name}'"
                ));
            }
        }
        if installer_changed {
            let global_count = verified_signers
                .iter()
                .filter(|kid| {
                    self.keys
                        .iter()
                        .find(|(e, _)| &e.key_id == *kid)
                        .is_some_and(|(e, _)| e.allows_global_index())
                })
                .count();
            if global_count < needed {
                return Err(format!(
                    "packs/index.json modifies global installer metadata, but only {global_count}/{needed} verified index signer(s) have wildcard pack scope ('*')"
                ));
            }
        }
        Ok(())
    }

    /// Verifies a `packs/<pack>/<variant>/manifest.json` envelope enforcing live expiry,
    /// `"pack"` role, per-pack scope (`packs[]`), `thresholds.pack`, and optional required signer key ID(s).
    pub fn verify_pack_manifest_envelope(
        &self,
        env: &SignedEnvelope,
        pack_name: &str,
        required_key_ids: Option<&[String]>,
    ) -> Result<(Vec<u8>, String), String> {
        self.check_not_expired()?;
        let allowed = self.pack_keys_for(pack_name);
        if allowed.is_empty() {
            return Err(format!(
                "no operational key in keys.json (rev {}) is authorized for pack '{pack_name}'",
                self.payload.revision
            ));
        }
        let (bytes, signers) = verify_envelope_threshold(
            env,
            CTX_MANIFEST,
            &allowed,
            self.payload.thresholds.pack,
        )
        .map_err(|e| format!("pack '{pack_name}' authorization failed: {e}"))?;
        enforce_required_signer(&signers, required_key_ids)
            .map(|primary| (bytes, primary))
    }
}

pub fn enforce_required_signer(
    signers: &[String],
    required_key_ids: Option<&[String]>,
) -> Result<String, String> {
    if let Some(reqs) = required_key_ids {
        if let Some(found) = signers
            .iter()
            .find(|k| reqs.iter().any(|r| k.eq_ignore_ascii_case(r)))
        {
            return Ok(found.clone());
        }
        let other = signers.first().map(String::as_str).unwrap_or("unknown");
        return if reqs.len() == 1 {
            Err(format!(
                "signed by key '{other}', but your account is bound to key '{}'",
                reqs[0]
            ))
        } else {
            Err(format!(
                "signed by key '{other}', but your account is bound to key(s) [{}]",
                reqs.join(", ")
            ))
        };
    }
    signers
        .first()
        .cloned()
        .ok_or_else(|| "no valid signer found".to_string())
}

#[derive(Clone)]
pub struct VerifiedClientRelease {
    pub payload: ClientReleasePayload,
    pub signers: Vec<String>,
}

// =============================================================================
// Path Helpers & Pinned Root Loading
// =============================================================================

pub fn client_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("client")
}

pub fn root_dir(data_dir: &Path) -> PathBuf {
    client_dir(data_dir).join("root")
}

pub fn root_version_path(data_dir: &Path, version: u64) -> PathBuf {
    root_dir(data_dir).join(format!("{version}.json"))
}

pub fn keys_path(data_dir: &Path) -> PathBuf {
    client_dir(data_dir).join("keys.json")
}

pub fn release_path(data_dir: &Path) -> PathBuf {
    client_dir(data_dir).join("release.json")
}

pub fn prev_release_sha_path(data_dir: &Path) -> PathBuf {
    client_dir(data_dir).join(".prev_release_sha256")
}

/// Parses a pinned root JSON file, which may be either a signed `packsync-signed-v1` envelope
/// (matching `/client/root/1.json`) or a raw `RootPayload` JSON object.
pub fn parse_pinned_root(raw: &str, insecure_dev: bool) -> Result<VerifiedRoot, String> {
    if let Ok(env) = serde_json::from_str::<SignedEnvelope>(raw)
        && env.format == ENVELOPE_FORMAT
    {
        let payload_bytes = B64
            .decode(&env.payload_b64)
            .map_err(|e| format!("invalid root payload_b64: {e}"))?;
        let payload: RootPayload = serde_json::from_slice(&payload_bytes)
            .map_err(|e| format!("parse pinned root payload: {e}"))?;
        let keys = validate_root_payload(&payload, None, insecure_dev)?;
        verify_envelope_threshold(&env, CTX_ROOT, &keys, payload.threshold)
            .map_err(|e| format!("pinned root self-signature verification failed: {e}"))?;
        return Ok(VerifiedRoot {
            payload,
            keys,
            envelope: env,
        });
    }
    let payload: RootPayload =
        serde_json::from_str(raw).map_err(|e| format!("parse pinned root JSON: {e}"))?;
    let keys = validate_root_payload(&payload, None, insecure_dev)?;
    let bytes = serde_json::to_vec(&payload).map_err(|e| format!("serialize root: {e}"))?;
    Ok(VerifiedRoot {
        payload,
        keys,
        envelope: SignedEnvelope {
            format: ENVELOPE_FORMAT.to_string(),
            payload_b64: B64.encode(&bytes),
            signatures: Vec::new(),
        },
    })
}

pub fn load_pinned_root_file(path: &Path, insecure_dev: bool) -> Result<VerifiedRoot, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("read pinned root {}: {e}", path.display()))?;
    parse_pinned_root(&raw, insecure_dev)
}

// =============================================================================
// Strict Payload Validators
// =============================================================================

fn normalize_and_check_origin(
    origin: &str,
    expected_origin: Option<&str>,
    insecure_dev: bool,
) -> Result<String, String> {
    let validated = validate_public_base_url(origin, insecure_dev)?;
    let canon = canonical_origin_key(&validated)
        .ok_or_else(|| format!("invalid origin URL '{origin}'"))?;
    if validated != canon {
        return Err(format!(
            "origin '{origin}' must be a bare scheme://host[:port] origin without path/query (expected '{canon}')"
        ));
    }
    if let Some(exp) = expected_origin {
        let exp_canon = canonical_origin_key(exp)
            .ok_or_else(|| format!("invalid expected origin '{exp}'"))?;
        if canon != exp_canon {
            return Err(format!(
                "origin mismatch: payload has '{canon}', expected '{exp_canon}'"
            ));
        }
    }
    Ok(canon)
}

fn parse_required_rfc3339(ts: &str, field: &str) -> Result<DateTime<Utc>, String> {
    DateTime::parse_from_rfc3339(ts)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| format!("invalid RFC3339 timestamp for '{field}' ('{ts}'): {e}"))
}

pub fn validate_root_payload(
    payload: &RootPayload,
    expected_origin: Option<&str>,
    insecure_dev: bool,
) -> Result<Vec<HybridPublicKey>, String> {
    if payload.schema != 1 {
        return Err(format!(
            "unsupported root schema {} (expected 1)",
            payload.schema
        ));
    }
    if payload.version < 1 {
        return Err("root version must be >= 1".into());
    }
    parse_required_rfc3339(&payload.generated, "generated")?;
    normalize_and_check_origin(&payload.origin, expected_origin, insecure_dev)?;
    if payload.threshold < 1 {
        return Err("root threshold must be >= 1".into());
    }
    if payload.keys.len() < payload.threshold {
        return Err(format!(
            "root has {} key(s), fewer than threshold {}",
            payload.keys.len(),
            payload.threshold
        ));
    }
    let mut seen = HashSet::new();
    let mut keys = Vec::with_capacity(payload.keys.len());
    for entry in &payload.keys {
        let pk = HybridPublicKey::from_entry(entry)?;
        if !seen.insert(pk.key_id.clone()) {
            return Err(format!("duplicate key_id '{}' in root metadata", pk.key_id));
        }
        keys.push(pk);
    }
    Ok(keys)
}

pub fn verify_root_transition(
    current: &VerifiedRoot,
    next_env: &SignedEnvelope,
    expected_origin: Option<&str>,
    insecure_dev: bool,
) -> Result<VerifiedRoot, String> {
    // 1. Verify envelope against current root keys & threshold
    let (payload_bytes, _old_signers) =
        verify_envelope_threshold(next_env, CTX_ROOT, &current.keys, current.payload.threshold)
            .map_err(|e| format!("root handoff verification against v{} failed: {e}", current.payload.version))?;

    // 2. Parse & validate inner RootPayload
    let next_payload: RootPayload = serde_json::from_slice(&payload_bytes)
        .map_err(|e| format!("parse next root payload: {e}"))?;
    if next_payload.version != current.payload.version + 1 {
        return Err(format!(
            "non-sequential root version: got v{}, expected v{}",
            next_payload.version,
            current.payload.version + 1
        ));
    }
    let origin_check = expected_origin.unwrap_or(&current.payload.origin);
    let next_keys = validate_root_payload(&next_payload, Some(origin_check), insecure_dev)?;

    // 3. Verify envelope against next root keys & threshold (proves maintainers hold new keys)
    verify_envelope_threshold(next_env, CTX_ROOT, &next_keys, next_payload.threshold).map_err(
        |e| {
            format!(
                "root self-verification against new v{} keys failed: {e}",
                next_payload.version
            )
        },
    )?;

    Ok(VerifiedRoot {
        payload: next_payload,
        keys: next_keys,
        envelope: next_env.clone(),
    })
}

/// Walks the immutable Root chain on disk (`data/client/root/1.json`, `2.json`, ...) starting from
/// `pinned_root` (or `data/client/root/1.json` if `pinned_root` is `None`).
/// Returns `Ok(None)` if neither a pinned root nor `data/client/root/1.json` exists.
pub fn load_verified_root_chain(
    data_dir: &Path,
    pinned_root_path: Option<&Path>,
    expected_origin: Option<&str>,
    insecure_dev: bool,
) -> Result<Option<VerifiedRoot>, String> {
    let rdir = root_dir(data_dir);
    let mut current = if let Some(pin_path) = pinned_root_path {
        let pinned = load_pinned_root_file(pin_path, insecure_dev)?;
        if let Some(exp) = expected_origin {
            normalize_and_check_origin(&pinned.payload.origin, Some(exp), insecure_dev)?;
        }
        // If root/<pinned.version>.json exists on disk, ensure it matches pinned root payload
        let on_disk_v = root_version_path(data_dir, pinned.payload.version);
        if on_disk_v.is_file() {
            let raw = fs::read_to_string(&on_disk_v)
                .map_err(|e| format!("read {}: {e}", on_disk_v.display()))?;
            let disk_root = parse_pinned_root(&raw, insecure_dev)?;
            if disk_root.payload.version != pinned.payload.version
                || disk_root.payload.threshold != pinned.payload.threshold
                || disk_root.payload.origin != pinned.payload.origin
                || disk_root
                    .keys
                    .iter()
                    .map(|k| &k.key_id)
                    .collect::<BTreeSet<_>>()
                    != pinned
                        .keys
                        .iter()
                        .map(|k| &k.key_id)
                        .collect::<BTreeSet<_>>()
            {
                return Err(format!(
                    "data/client/root/{}.json does not match pinned root {}",
                    pinned.payload.version,
                    pin_path.display()
                ));
            }
        }
        pinned
    } else {
        let v1 = root_version_path(data_dir, 1);
        if !v1.is_file() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&v1).map_err(|e| format!("read {}: {e}", v1.display()))?;
        let r1 = parse_pinned_root(&raw, insecure_dev)?;
        if r1.payload.version != 1 {
            return Err(format!(
                "{} has version {}, expected 1",
                v1.display(),
                r1.payload.version
            ));
        }
        if let Some(exp) = expected_origin {
            normalize_and_check_origin(&r1.payload.origin, Some(exp), insecure_dev)?;
        }
        r1
    };

    for _ in 0..MAX_ROOT_CHAIN_HOPS {
        let next_ver = current.payload.version + 1;
        let next_path = root_version_path(data_dir, next_ver);
        if !next_path.is_file() {
            break;
        }
        let raw = fs::read_to_string(&next_path)
            .map_err(|e| format!("read {}: {e}", next_path.display()))?;
        let env: SignedEnvelope = serde_json::from_str(&raw)
            .map_err(|e| format!("parse {}: {e}", next_path.display()))?;
        current = verify_root_transition(&current, &env, expected_origin, insecure_dev)?;
    }

    // Ensure no higher root file exists beyond a gap or hop cap
    if rdir.is_dir() {
        for entry in fs::read_dir(&rdir).map_err(|e| format!("read {}: {e}", rdir.display()))? {
            let entry = entry.map_err(|e| format!("read root dir entry: {e}"))?;
            let fname = entry.file_name().to_string_lossy().into_owned();
            if fname.starts_with('.') {
                continue;
            }
            let Some(stem) = fname.strip_suffix(".json") else {
                return Err(format!("unexpected file in data/client/root/: {fname}"));
            };
            let ver: u64 = stem
                .parse()
                .map_err(|_| format!("non-numeric root filename in data/client/root/: {fname}"))?;
            if ver < 1 || ver > current.payload.version {
                return Err(format!(
                    "discontinuous root file data/client/root/{fname} (chain ended at v{})",
                    current.payload.version
                ));
            }
        }
    }

    Ok(Some(current))
}

pub fn verify_keyset_envelope(
    env: &SignedEnvelope,
    current_root: &VerifiedRoot,
    expected_origin: Option<&str>,
    min_revision: u64,
    check_expiry: bool,
    insecure_dev: bool,
) -> Result<VerifiedKeyset, String> {
    let (payload_bytes, signers) = verify_envelope_threshold(
        env,
        CTX_KEYS,
        &current_root.keys,
        current_root.payload.threshold,
    )
    .map_err(|e| format!("keyset verification against root v{} failed: {e}", current_root.payload.version))?;

    let payload: OperationalKeysetPayload = serde_json::from_slice(&payload_bytes)
        .map_err(|e| format!("parse keyset payload: {e}"))?;

    if payload.schema != 1 {
        return Err(format!(
            "unsupported keyset schema {} (expected 1)",
            payload.schema
        ));
    }
    if payload.revision < 1 {
        return Err("keyset revision must be >= 1".into());
    }
    if payload.revision < min_revision {
        return Err(format!(
            "keyset rollback rejected: revision {} < minimum {}",
            payload.revision, min_revision
        ));
    }
    let origin_check = expected_origin.unwrap_or(&current_root.payload.origin);
    normalize_and_check_origin(&payload.origin, Some(origin_check), insecure_dev)?;
    parse_required_rfc3339(&payload.generated, "generated")?;
    let expires = parse_required_rfc3339(&payload.expires, "expires")?;
    if check_expiry && Utc::now() > expires {
        return Err(format!(
            "keyset expired at {} (refusing stale/frozen operational keys)",
            payload.expires
        ));
    }
    if payload.thresholds.client < 1 || payload.thresholds.pack < 1 || payload.thresholds.index < 1 {
        return Err("all keyset role thresholds (client, pack, index) must be >= 1".into());
    }

    let mut seen = HashSet::new();
    let mut keys = Vec::with_capacity(payload.keys.len());
    let mut client_count = 0usize;
    let mut pack_count = 0usize;
    let mut index_count = 0usize;

    for entry in &payload.keys {
        let pk = entry.to_hybrid_public_key()?;
        if !seen.insert(pk.key_id.clone()) {
            return Err(format!("duplicate key_id '{}' in keyset", pk.key_id));
        }
        if entry.roles.is_empty() {
            return Err(format!("operational key '{}' has no roles", pk.key_id));
        }
        let mut seen_roles = HashSet::new();
        for role in &entry.roles {
            if !matches!(role.as_str(), "client" | "pack" | "index") {
                return Err(format!(
                    "unknown operational key role '{}' on key '{}'",
                    role, pk.key_id
                ));
            }
            if !seen_roles.insert(role.as_str()) {
                return Err(format!(
                    "duplicate role '{}' on key '{}'",
                    role, pk.key_id
                ));
            }
        }
        if let Some(packs) = &entry.packs {
            for p in packs {
                if p != "*" && !is_valid_pack_name(p) {
                    return Err(format!(
                        "invalid pack scope '{}' on key '{}'",
                        p, pk.key_id
                    ));
                }
            }
        }
        if let Some(principals) = &entry.principals {
            validate_principal_list(principals, &pk.key_id)?;
        }
        if entry.has_role("client") {
            client_count += 1;
        }
        if entry.has_role("pack") {
            pack_count += 1;
        }
        if entry.has_role("index") {
            index_count += 1;
        }
        keys.push((entry.clone(), pk));
    }

    if client_count < payload.thresholds.client {
        return Err(format!(
            "keyset has {client_count} 'client' key(s), fewer than threshold {}",
            payload.thresholds.client
        ));
    }
    if pack_count < payload.thresholds.pack {
        return Err(format!(
            "keyset has {pack_count} 'pack' key(s), fewer than threshold {}",
            payload.thresholds.pack
        ));
    }
    if index_count < payload.thresholds.index {
        return Err(format!(
            "keyset has {index_count} 'index' key(s), fewer than threshold {}",
            payload.thresholds.index
        ));
    }

    Ok(VerifiedKeyset {
        payload,
        keys,
        signers,
    })
}

fn validate_principal_list(principals: &[String], key_id: &str) -> Result<(), String> {
    let mut seen = HashSet::new();
    for p in principals {
        let trimmed = p.trim();
        if trimmed.is_empty()
            || trimmed.len() > 256
            || trimmed != p
            || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(format!(
                "invalid principal binding '{p}' on key '{key_id}' (expected non-empty 'sub:<id>' or 'user:<name>' without whitespace/control chars)"
            ));
        }
        if let Some(rest) = trimmed.strip_prefix("sub:") {
            if rest.is_empty() {
                return Err(format!("empty 'sub:' principal binding on key '{key_id}'"));
            }
        } else if let Some(rest) = trimmed.strip_prefix("user:")
            && rest.is_empty()
        {
            return Err(format!("empty 'user:' principal binding on key '{key_id}'"));
        }
        if !seen.insert(trimmed.to_ascii_lowercase()) {
            return Err(format!(
                "duplicate principal binding '{trimmed}' on key '{key_id}'"
            ));
        }
    }
    Ok(())
}

pub fn verify_client_release_envelope(
    env: &SignedEnvelope,
    keyset: &VerifiedKeyset,
    expected_origin: Option<&str>,
    min_revision: u64,
    check_expiry: bool,
    insecure_dev: bool,
) -> Result<VerifiedClientRelease, String> {
    if check_expiry {
        keyset.check_not_expired()?;
    }
    let client_keys = keyset.keys_for_role("client");
    let (payload_bytes, signers) = verify_envelope_threshold(
        env,
        CTX_CLIENT,
        &client_keys,
        keyset.payload.thresholds.client,
    )
    .map_err(|e| format!("client release verification failed: {e}"))?;

    let payload: ClientReleasePayload = serde_json::from_slice(&payload_bytes)
        .map_err(|e| format!("parse client release payload: {e}"))?;

    if payload.schema != 1 {
        return Err(format!(
            "unsupported client release schema {} (expected 1)",
            payload.schema
        ));
    }
    if payload.revision < 1 {
        return Err("client release revision must be >= 1".into());
    }
    if payload.revision < min_revision {
        return Err(format!(
            "client release rollback rejected: revision {} < minimum {}",
            payload.revision, min_revision
        ));
    }
    if payload.version.trim().is_empty() || payload.version.len() > 64 {
        return Err("client release version must be 1..64 non-empty characters".into());
    }
    let origin_check = expected_origin.unwrap_or(&keyset.payload.origin);
    normalize_and_check_origin(&payload.origin, Some(origin_check), insecure_dev)?;
    parse_required_rfc3339(&payload.generated, "generated")?;
    let expires = parse_required_rfc3339(&payload.expires, "expires")?;
    if check_expiry && Utc::now() > expires {
        return Err(format!(
            "client release expired at {} (refusing stale/frozen release)",
            payload.expires
        ));
    }
    if payload.min_java < 17 {
        return Err(format!(
            "client release min_java {} must be >= 17",
            payload.min_java
        ));
    }
    if !SHA256_RE.is_match(&payload.sha256) {
        return Err(format!("invalid client release sha256 '{}'", payload.sha256));
    }
    if payload.size == 0 || payload.size > MAX_CORE_JAR_BYTES {
        return Err(format!(
            "client release size {} out of bounds (1..={MAX_CORE_JAR_BYTES})",
            payload.size
        ));
    }
    validate_public_base_url(&payload.url, insecure_dev)?;
    let url_origin = canonical_origin_key(&payload.url)
        .ok_or_else(|| format!("invalid client release url '{}'", payload.url))?;
    if url_origin != payload.origin {
        return Err(format!(
            "client release url origin '{url_origin}' does not match release origin '{}'",
            payload.origin
        ));
    }
    let expected_url = format!("{}/files/{}", payload.origin, payload.sha256);
    if payload.url != expected_url {
        return Err(format!(
            "client release url '{}' must equal canonical blob URL '{expected_url}'",
            payload.url
        ));
    }

    Ok(VerifiedClientRelease { payload, signers })
}

// =============================================================================
// On-Disk State Loading, GC Roots, & Verify Integration
// =============================================================================

pub struct LoadedClientTrust {
    pub root: Option<VerifiedRoot>,
    pub keyset: Option<VerifiedKeyset>,
    pub keyset_error: Option<String>,
    pub release: Option<VerifiedClientRelease>,
    pub release_error: Option<String>,
    /// Revision read from on-disk `keys.json` even when it no longer verifies against a rotated Root,
    /// so monotonic anti-rollback is preserved during emergency Root rotation recovery.
    pub disk_keyset_revision: u64,
    /// Revision read from on-disk `release.json` even when it no longer verifies against rotated `keys.json`,
    /// so monotonic anti-rollback is preserved during emergency key revocation recovery.
    pub disk_release_revision: u64,
}

fn read_disk_revision(path: &Path) -> u64 {
    crate::storage::decode_envelope_payload(path)
        .ok()
        .and_then(|(_, val)| val.get("revision").and_then(Value::as_u64))
        .unwrap_or(0)
}

/// Loads and verifies ONLY the Root chain and `data/client/keys.json` (ignoring `release.json`).
/// Used by `AppState::refresh_dynamic_keys_from_disk()` so revoking compromised operational `client` keys
/// immediately refreshes the server's in-memory keyset without deadlocking on an old `release.json`.
pub fn load_verified_keyset_only(
    data_dir: &Path,
    pinned_root_path: Option<&Path>,
    expected_origin: Option<&str>,
    check_expiry: bool,
    insecure_dev: bool,
) -> Result<Option<VerifiedKeyset>, String> {
    let kp = keys_path(data_dir);
    if !kp.is_file() {
        return Ok(None);
    }
    let root = load_verified_root_chain(data_dir, pinned_root_path, expected_origin, insecure_dev)?
        .ok_or_else(|| "data/client/keys.json exists without any verified root metadata".to_string())?;
    let raw = fs::read_to_string(&kp).map_err(|e| format!("read {}: {e}", kp.display()))?;
    let env: SignedEnvelope =
        serde_json::from_str(&raw).map_err(|e| format!("parse {}: {e}", kp.display()))?;
    verify_keyset_envelope(&env, &root, expected_origin, 1, check_expiry, insecure_dev).map(Some)
}

/// Loads Root, operational keyset, and client release independently so a rotated Root or revoked
/// operational key never deadlocks uploading the replacement `keys.json` or `release.json`.
pub fn load_client_trust_state(
    data_dir: &Path,
    pinned_root_path: Option<&Path>,
    expected_origin: Option<&str>,
    check_expiry: bool,
    insecure_dev: bool,
) -> Result<LoadedClientTrust, String> {
    let root = load_verified_root_chain(data_dir, pinned_root_path, expected_origin, insecure_dev)?;
    let kp = keys_path(data_dir);
    let rp = release_path(data_dir);

    let disk_keyset_revision = if kp.is_file() { read_disk_revision(&kp) } else { 0 };
    let disk_release_revision = if rp.is_file() { read_disk_revision(&rp) } else { 0 };

    let (keyset, keyset_error) = if kp.is_file() {
        match root {
            None => (
                None,
                Some("data/client/keys.json exists without any verified root metadata".into()),
            ),
            Some(ref r) => match fs::read_to_string(&kp)
                .map_err(|e| format!("read {}: {e}", kp.display()))
                .and_then(|raw| {
                    serde_json::from_str::<SignedEnvelope>(&raw)
                        .map_err(|e| format!("parse {}: {e}", kp.display()))
                })
                .and_then(|env| {
                    verify_keyset_envelope(
                        &env,
                        r,
                        expected_origin,
                        1,
                        check_expiry,
                        insecure_dev,
                    )
                }) {
                Ok(ks) => (Some(ks), None),
                Err(e) => (None, Some(e)),
            },
        }
    } else {
        (None, None)
    };

    let (release, release_error) = if rp.is_file() {
        match keyset {
            None => (
                None,
                Some(
                    "data/client/release.json cannot be verified until data/client/keys.json is valid (re-sign keys.json first if Root rotated)"
                        .into(),
                ),
            ),
            Some(ref ks) => match fs::read_to_string(&rp)
                .map_err(|e| format!("read {}: {e}", rp.display()))
                .and_then(|raw| {
                    serde_json::from_str::<SignedEnvelope>(&raw)
                        .map_err(|e| format!("parse {}: {e}", rp.display()))
                })
                .and_then(|env| {
                    verify_client_release_envelope(
                        &env,
                        ks,
                        expected_origin,
                        1,
                        check_expiry,
                        insecure_dev,
                    )
                }) {
                Ok(rel) => (Some(rel), None),
                Err(e) => (None, Some(e)),
            },
        }
    } else {
        (None, None)
    };

    Ok(LoadedClientTrust {
        root,
        keyset,
        keyset_error,
        release,
        release_error,
        disk_keyset_revision,
        disk_release_revision,
    })
}

/// Collects live client-core blob SHA-256 hashes (current release + previous release grace pin)
/// so `packsync-srv gc` never deletes an active or rolling-back `packsync-core.jar`.
pub fn collect_client_release_blobs(data_dir: &Path) -> HashSet<String> {
    let mut out = HashSet::new();
    let rp = release_path(data_dir);
    if rp.is_file()
        && let Ok((_, val)) = crate::storage::decode_envelope_payload(&rp)
        && let Some(sha) = val.get("sha256").and_then(Value::as_str)
        && SHA256_RE.is_match(sha)
    {
        out.insert(sha.to_string());
    }
    let prev = prev_release_sha_path(data_dir);
    if prev.is_file()
        && let Ok(raw) = fs::read_to_string(&prev)
    {
        let trimmed = raw.trim();
        if SHA256_RE.is_match(trimmed) {
            out.insert(trimmed.to_string());
        }
    }
    out
}

/// Verifies `data/client/` (Root chain, keys.json, release.json, and release blob hash/size) for `packsync-srv verify`.
pub fn verify_client_trust_on_disk(
    data_dir: &Path,
    pinned_root_path: Option<&Path>,
    expected_origin: Option<&str>,
    insecure_dev: bool,
) -> Vec<String> {
    let mut errors = Vec::new();
    let cdir = client_dir(data_dir);
    if !cdir.is_dir() && pinned_root_path.is_none() {
        return errors;
    }
    match load_client_trust_state(data_dir, pinned_root_path, expected_origin, true, insecure_dev) {
        Ok(state) => {
            if let Some(ref ke) = state.keyset_error {
                errors.push(format!("client keyset verification failed: {ke}"));
            }
            if let Some(ref re) = state.release_error {
                errors.push(format!("client release verification failed: {re}"));
            }
            if let Some(ref rel) = state.release {
                let blob = data_dir.join("blobs").join(&rel.payload.sha256);
                if !blob.is_file() {
                    errors.push(format!(
                        "client release v{} (rev {}) references missing blob {}",
                        rel.payload.version, rel.payload.revision, rel.payload.sha256
                    ));
                } else {
                    match sha256_file(&blob) {
                        Ok((actual, sz)) => {
                            if actual != rel.payload.sha256 {
                                errors.push(format!(
                                    "CORRUPT client core blob {}: actual sha256 is {actual}",
                                    rel.payload.sha256
                                ));
                            } else if sz != rel.payload.size {
                                errors.push(format!(
                                    "client core blob {} size mismatch: disk={sz}, release={}",
                                    rel.payload.sha256, rel.payload.size
                                ));
                            }
                        }
                        Err(e) => errors.push(format!("cannot hash client core blob: {e}")),
                    }
                }
            }
        }
        Err(e) => errors.push(format!("client trust verification failed: {e}")),
    }
    errors
}

fn days_until(ts: &str) -> Option<i64> {
    let dt = DateTime::parse_from_rfc3339(ts).ok()?.with_timezone(&Utc);
    Some(dt.signed_duration_since(Utc::now()).num_days())
}

fn is_expired_ts(ts: &str) -> bool {
    match DateTime::parse_from_rfc3339(ts) {
        Ok(dt) => Utc::now() > dt.with_timezone(&Utc),
        Err(_) => true,
    }
}

pub fn build_client_status_json(
    data_dir: &Path,
    pinned_root_path: Option<&Path>,
    expected_origin: Option<&str>,
    insecure_dev: bool,
) -> Value {
    match load_client_trust_state(
        data_dir,
        pinned_root_path,
        expected_origin,
        false,
        insecure_dev,
    ) {
        Ok(state) => {
            let root_json = state.root.as_ref().map(|r| {
                json!({
                    "version": r.payload.version,
                    "origin": r.payload.origin,
                    "generated": r.payload.generated,
                    "threshold": r.payload.threshold,
                    "keys": r.payload.keys.iter().map(|k| json!({
                        "key_id": k.key_id,
                        "label": k.label,
                        "alg": k.alg,
                    })).collect::<Vec<_>>(),
                })
            });
            let keys_json = state.keyset.as_ref().map(|ks| {
                let days = days_until(&ks.payload.expires);
                let expired = is_expired_ts(&ks.payload.expires);
                json!({
                    "revision": ks.payload.revision,
                    "origin": ks.payload.origin,
                    "generated": ks.payload.generated,
                    "expires": ks.payload.expires,
                    "days_remaining": days,
                    "expiry_warning": expired || days.map(|d| d < EXPIRY_WARNING_DAYS).unwrap_or(true),
                    "expired": expired,
                    "thresholds": ks.payload.thresholds,
                    "signers": ks.signers,
                    "keys": ks.payload.keys.iter().map(|k| json!({
                        "key_id": k.key_id,
                        "label": k.label,
                        "roles": k.roles,
                        "packs": k.packs,
                        "principals": k.principals,
                    })).collect::<Vec<_>>(),
                })
            });
            let release_json = state.release.as_ref().map(|rel| {
                let days = days_until(&rel.payload.expires);
                let expired = is_expired_ts(&rel.payload.expires);
                let blob_present = data_dir.join("blobs").join(&rel.payload.sha256).is_file();
                json!({
                    "revision": rel.payload.revision,
                    "version": rel.payload.version,
                    "origin": rel.payload.origin,
                    "generated": rel.payload.generated,
                    "expires": rel.payload.expires,
                    "days_remaining": days,
                    "expiry_warning": expired || days.map(|d| d < EXPIRY_WARNING_DAYS).unwrap_or(true),
                    "expired": expired,
                    "min_java": rel.payload.min_java,
                    "sha256": rel.payload.sha256,
                    "size": rel.payload.size,
                    "url": rel.payload.url,
                    "notes": rel.payload.notes,
                    "blob_present": blob_present,
                    "signers": rel.signers,
                })
            });
            json!({
                "configured": state.root.is_some(),
                "error": null,
                "keyset_error": state.keyset_error,
                "release_error": state.release_error,
                "root": root_json,
                "keys": keys_json,
                "release": release_json,
            })
        }
        Err(e) => json!({
            "configured": false,
            "error": e,
            "keyset_error": null,
            "release_error": null,
            "root": null,
            "keys": null,
            "release": null,
        }),
    }
}

// =============================================================================
// Proposal Preview & Atomic Commit (Server-Side, Zero Private Keys)
// =============================================================================

#[derive(Debug, Serialize)]
pub struct ProposalPreview {
    pub kind: String,
    pub ctx: String,
    pub ready_to_apply: bool,
    pub verified_signers: Vec<String>,
    pub required_threshold: usize,
    pub missing_signatures: usize,
    pub validation_error: Option<String>,
    pub summary: Value,
    pub diff: Value,
}

#[derive(Debug, Serialize)]
pub struct ProposalApplyResult {
    pub kind: String,
    pub committed_path: String,
    pub version_or_revision: u64,
    pub verified_signers: Vec<String>,
    pub summary: Value,
}

fn validate_proposal_header(prop: &ProposalFile) -> Result<(), String> {
    if prop.format != PROPOSAL_FORMAT {
        return Err(format!(
            "unsupported proposal format '{}' (expected '{PROPOSAL_FORMAT}')",
            prop.format
        ));
    }
    let expected_ctx = match prop.kind.as_str() {
        "root" => CTX_ROOT,
        "keys" => CTX_KEYS,
        "client" => CTX_CLIENT,
        other => return Err(format!("unsupported proposal kind '{other}'")),
    };
    if prop.ctx != expected_ctx {
        return Err(format!(
            "proposal ctx '{}' does not match kind '{}' (expected '{expected_ctx}')",
            prop.ctx, prop.kind
        ));
    }
    if prop.envelope.format != ENVELOPE_FORMAT {
        return Err(format!(
            "unsupported envelope format '{}'",
            prop.envelope.format
        ));
    }
    Ok(())
}

fn count_valid_signers(
    env: &SignedEnvelope,
    ctx: &str,
    allowed_keys: &[HybridPublicKey],
) -> Result<Vec<String>, String> {
    if env.signatures.len() > MAX_SIGNATURES_PER_ENVELOPE {
        return Err(format!(
            "signed envelope has too many signatures ({} > {MAX_SIGNATURES_PER_ENVELOPE})",
            env.signatures.len()
        ));
    }
    let payload = B64
        .decode(&env.payload_b64)
        .map_err(|e| format!("invalid payload_b64: {e}"))?;
    let mut seen = HashSet::new();
    let mut verified = Vec::new();
    for sig in &env.signatures {
        if !seen.insert(sig.key_id.to_ascii_lowercase()) {
            return Err(format!(
                "duplicate signature key_id '{}' in envelope",
                sig.key_id
            ));
        }
        if let Some(pk) = allowed_keys.iter().find(|k| k.key_id == sig.key_id)
            && pk.verify_entry(&payload, ctx, sig).is_ok()
        {
            verified.push(pk.key_id.clone());
        }
    }
    Ok(verified)
}

pub fn preview_client_proposal(
    data_dir: &Path,
    pinned_root_path: Option<&Path>,
    expected_origin: Option<&str>,
    prop: &ProposalFile,
    insecure_dev: bool,
) -> Result<ProposalPreview, String> {
    validate_proposal_header(prop)?;
    let state = load_client_trust_state(
        data_dir,
        pinned_root_path,
        expected_origin,
        false,
        insecure_dev,
    )?;
    let payload_bytes = B64
        .decode(&prop.envelope.payload_b64)
        .map_err(|e| format!("invalid payload_b64: {e}"))?;

    match prop.kind.as_str() {
        "root" => {
            let next: RootPayload = serde_json::from_slice(&payload_bytes)
                .map_err(|e| format!("parse root proposal payload: {e}"))?;
            let next_keys = validate_root_payload(&next, expected_origin, insecure_dev)?;
            if next.version == 1 {
                if root_version_path(data_dir, 1).is_file() {
                    return Err("root v1 already exists and is immutable".into());
                }
                let valid = count_valid_signers(&prop.envelope, CTX_ROOT, &next_keys)?;
                let missing = next.threshold.saturating_sub(valid.len());
                let mut validation_error = if missing > 0 {
                    Some(format!(
                        "needs {missing} more root signature(s) ({}/{})",
                        valid.len(),
                        next.threshold
                    ))
                } else {
                    None
                };
                if validation_error.is_none() {
                    match pinned_root_path {
                        Some(pin_path) => match load_pinned_root_file(pin_path, insecure_dev) {
                            Ok(pinned) => {
                                if pinned.payload.version != 1
                                    || pinned.payload.threshold != next.threshold
                                    || pinned.payload.origin != next.origin
                                    || pinned.keys.iter().map(|k| &k.key_id).collect::<BTreeSet<_>>()
                                        != next_keys.iter().map(|k| &k.key_id).collect::<BTreeSet<_>>()
                                {
                                    validation_error = Some(
                                        "root v1 proposal does not match server's pinned packsync-root.json"
                                            .into(),
                                    );
                                }
                            }
                            Err(e) => {
                                validation_error = Some(format!("failed to read server pinned root: {e}"));
                            }
                        },
                        None if !insecure_dev => {
                            validation_error = Some(
                                "refusing to bootstrap unpinned Root v1 via API without PACKSYNC_ROOT_KEYS configured"
                                    .into(),
                            );
                        }
                        None => {}
                    }
                }
                Ok(ProposalPreview {
                    kind: "root".into(),
                    ctx: CTX_ROOT.into(),
                    ready_to_apply: validation_error.is_none(),
                    verified_signers: valid,
                    required_threshold: next.threshold,
                    missing_signatures: missing,
                    validation_error,
                    summary: json!({
                        "version": next.version,
                        "origin": next.origin,
                        "threshold": next.threshold,
                        "keys": next.keys.iter().map(|k| json!({"key_id": k.key_id, "label": k.label})).collect::<Vec<_>>(),
                    }),
                    diff: json!({
                        "initial": true,
                        "added_keys": next.keys.iter().map(|k| json!({"key_id": k.key_id, "label": k.label})).collect::<Vec<_>>(),
                        "removed_keys": [],
                    }),
                })
            } else {
                let Some(cur) = state.root else {
                    return Err("cannot rotate root before root v1 is initialized".into());
                };
                if next.version != cur.payload.version + 1 {
                    return Err(format!(
                        "root version must be {} (got {})",
                        cur.payload.version + 1,
                        next.version
                    ));
                }
                let valid_old = count_valid_signers(&prop.envelope, CTX_ROOT, &cur.keys)?;
                let valid_new = count_valid_signers(&prop.envelope, CTX_ROOT, &next_keys)?;
                let miss_old = cur.payload.threshold.saturating_sub(valid_old.len());
                let miss_new = next.threshold.saturating_sub(valid_new.len());
                let mut all_valid: BTreeSet<String> = valid_old.iter().cloned().collect();
                all_valid.extend(valid_new.iter().cloned());

                let old_ids: HashMap<&str, Option<&str>> = cur
                    .payload
                    .keys
                    .iter()
                    .map(|k| (k.key_id.as_str(), k.label.as_deref()))
                    .collect();
                let new_ids: HashMap<&str, Option<&str>> = next
                    .keys
                    .iter()
                    .map(|k| (k.key_id.as_str(), k.label.as_deref()))
                    .collect();
                let added: Vec<Value> = next
                    .keys
                    .iter()
                    .filter(|k| !old_ids.contains_key(k.key_id.as_str()))
                    .map(|k| json!({"key_id": k.key_id, "label": k.label}))
                    .collect();
                let removed: Vec<Value> = cur
                    .payload
                    .keys
                    .iter()
                    .filter(|k| !new_ids.contains_key(k.key_id.as_str()))
                    .map(|k| json!({"key_id": k.key_id, "label": k.label}))
                    .collect();

                let err = if miss_old > 0 || miss_new > 0 {
                    Some(format!(
                        "old root signatures: {}/{}, new root signatures: {}/{}",
                        valid_old.len(),
                        cur.payload.threshold,
                        valid_new.len(),
                        next.threshold
                    ))
                } else {
                    None
                };

                Ok(ProposalPreview {
                    kind: "root".into(),
                    ctx: CTX_ROOT.into(),
                    ready_to_apply: err.is_none(),
                    verified_signers: all_valid.into_iter().collect(),
                    required_threshold: cur.payload.threshold.max(next.threshold),
                    missing_signatures: miss_old.max(miss_new),
                    validation_error: err,
                    summary: json!({
                        "from_version": cur.payload.version,
                        "version": next.version,
                        "origin": next.origin,
                        "threshold": next.threshold,
                    }),
                    diff: json!({
                        "threshold_before": cur.payload.threshold,
                        "threshold_after": next.threshold,
                        "added_keys": added,
                        "removed_keys": removed,
                    }),
                })
            }
        }
        "keys" => {
            let Some(cur_root) = state.root else {
                return Err("cannot preview/apply keys.json before root v1 is initialized".into());
            };
            let next: OperationalKeysetPayload = serde_json::from_slice(&payload_bytes)
                .map_err(|e| format!("parse keys proposal payload: {e}"))?;
            let min_rev = state
                .keyset
                .as_ref()
                .map(|k| k.payload.revision)
                .unwrap_or(0)
                .max(state.disk_keyset_revision)
                .saturating_add(1);
            let valid = count_valid_signers(&prop.envelope, CTX_KEYS, &cur_root.keys)?;
            let missing = cur_root.payload.threshold.saturating_sub(valid.len());
            let mut validation_error = if missing > 0 {
                Some(format!(
                    "needs {missing} more root signature(s) ({}/{})",
                    valid.len(),
                    cur_root.payload.threshold
                ))
            } else {
                verify_keyset_envelope(
                    &prop.envelope,
                    &cur_root,
                    expected_origin,
                    min_rev,
                    true,
                    insecure_dev,
                )
                .err()
            };
            if validation_error.is_none() && next.revision < min_rev {
                validation_error = Some(format!(
                    "keyset revision {} must be >= {min_rev}",
                    next.revision
                ));
            }
            let diff = diff_keysets(state.keyset.as_ref().map(|k| &k.payload), &next);
            Ok(ProposalPreview {
                kind: "keys".into(),
                ctx: CTX_KEYS.into(),
                ready_to_apply: validation_error.is_none(),
                verified_signers: valid,
                required_threshold: cur_root.payload.threshold,
                missing_signatures: missing,
                validation_error,
                summary: json!({
                    "revision": next.revision,
                    "origin": next.origin,
                    "expires": next.expires,
                    "days_remaining": days_until(&next.expires),
                    "thresholds": next.thresholds,
                    "key_count": next.keys.len(),
                }),
                diff,
            })
        }
        "client" => {
            let Some(cur_keys) = state.keyset else {
                let detail = state
                    .keyset_error
                    .map(|e| format!(" ({e})"))
                    .unwrap_or_default();
                return Err(format!(
                    "cannot preview/apply release.json without a valid keys.json{detail}"
                ));
            };
            let next: ClientReleasePayload = serde_json::from_slice(&payload_bytes)
                .map_err(|e| format!("parse client release proposal payload: {e}"))?;
            let min_rev = state
                .release
                .as_ref()
                .map(|r| r.payload.revision)
                .unwrap_or(0)
                .max(state.disk_release_revision)
                .saturating_add(1);
            let client_keys = cur_keys.keys_for_role("client");
            let valid = count_valid_signers(&prop.envelope, CTX_CLIENT, &client_keys)?;
            let missing = cur_keys
                .payload
                .thresholds
                .client
                .saturating_sub(valid.len());
            let mut validation_error = if missing > 0 {
                Some(format!(
                    "needs {missing} more client-key signature(s) ({}/{})",
                    valid.len(),
                    cur_keys.payload.thresholds.client
                ))
            } else {
                verify_client_release_envelope(
                    &prop.envelope,
                    &cur_keys,
                    expected_origin,
                    min_rev,
                    true,
                    insecure_dev,
                )
                .err()
            };

            let sha_valid = SHA256_RE.is_match(&next.sha256);
            if !sha_valid && validation_error.is_none() {
                validation_error = Some(format!("invalid client release sha256 '{}'", next.sha256));
            }
            let blob_on_disk = sha_valid && data_dir.join("blobs").join(&next.sha256).is_file();
            let blob_embedded = prop.core_jar_b64.is_some();
            if validation_error.is_none() && !blob_on_disk && !blob_embedded {
                validation_error = Some(format!(
                    "core JAR blob {} is neither already uploaded to /files/ nor attached in proposal",
                    next.sha256
                ));
            }
            if validation_error.is_none()
                && let Some(ref b64) = prop.core_jar_b64
            {
                if b64.len() > MAX_CORE_JAR_B64_BYTES {
                    validation_error = Some(format!(
                        "attached core_jar_b64 exceeds maximum allowed size ({} > {MAX_CORE_JAR_B64_BYTES} bytes)",
                        b64.len()
                    ));
                } else {
                    match B64.decode(b64) {
                        Ok(bytes) => {
                            let got_sha = hex::encode(Sha256::digest(&bytes));
                            if got_sha != next.sha256 || bytes.len() as u64 != next.size {
                                validation_error = Some(format!(
                                    "attached core JAR mismatch: got sha256={got_sha} size={}, expected sha256={} size={}",
                                    bytes.len(),
                                    next.sha256,
                                    next.size
                                ));
                            }
                        }
                        Err(e) => {
                            validation_error = Some(format!("invalid core_jar_b64: {e}"));
                        }
                    }
                }
            }

            let prev = state.release.as_ref().map(|r| &r.payload);
            Ok(ProposalPreview {
                kind: "client".into(),
                ctx: CTX_CLIENT.into(),
                ready_to_apply: validation_error.is_none(),
                verified_signers: valid,
                required_threshold: cur_keys.payload.thresholds.client,
                missing_signatures: missing,
                validation_error,
                summary: json!({
                    "revision": next.revision,
                    "version": next.version,
                    "origin": next.origin,
                    "expires": next.expires,
                    "days_remaining": days_until(&next.expires),
                    "min_java": next.min_java,
                    "sha256": next.sha256,
                    "size": next.size,
                    "notes": next.notes,
                    "blob_ready": blob_on_disk || blob_embedded,
                }),
                diff: json!({
                    "previous_revision": prev.map(|p| p.revision),
                    "previous_version": prev.map(|p| p.version.as_str()),
                    "previous_sha256": prev.map(|p| p.sha256.as_str()),
                    "new_revision": next.revision,
                    "new_version": next.version,
                    "new_sha256": next.sha256,
                }),
            })
        }
        other => Err(format!("unsupported proposal kind '{other}'")),
    }
}

fn diff_keysets(prev: Option<&OperationalKeysetPayload>, next: &OperationalKeysetPayload) -> Value {
    let prev_map: HashMap<&str, &OperationalKeyEntry> = prev
        .map(|p| p.keys.iter().map(|k| (k.key_id.as_str(), k)).collect())
        .unwrap_or_default();
    let next_map: HashMap<&str, &OperationalKeyEntry> = next
        .keys
        .iter()
        .map(|k| (k.key_id.as_str(), k))
        .collect();

    let mut added = Vec::new();
    let mut changed = Vec::new();
    let mut removed = Vec::new();

    for k in &next.keys {
        match prev_map.get(k.key_id.as_str()) {
            None => added.push(json!({
                "key_id": k.key_id,
                "label": k.label,
                "roles": k.roles,
                "packs": k.packs,
                "principals": k.principals,
            })),
            Some(old) => {
                if old.roles != k.roles
                    || old.packs != k.packs
                    || old.label != k.label
                    || old.principals != k.principals
                {
                    changed.push(json!({
                        "key_id": k.key_id,
                        "label_before": old.label,
                        "label_after": k.label,
                        "roles_before": old.roles,
                        "roles_after": k.roles,
                        "packs_before": old.packs,
                        "packs_after": k.packs,
                        "principals_before": old.principals,
                        "principals_after": k.principals,
                    }));
                }
            }
        }
    }
    if let Some(p) = prev {
        for old in &p.keys {
            if !next_map.contains_key(old.key_id.as_str()) {
                removed.push(json!({
                    "key_id": old.key_id,
                    "label": old.label,
                    "roles": old.roles,
                }));
            }
        }
    }
    json!({
        "previous_revision": prev.map(|p| p.revision),
        "new_revision": next.revision,
        "added_keys": added,
        "changed_keys": changed,
        "removed_keys": removed,
    })
}

pub fn apply_client_proposal(
    data_dir: &Path,
    pinned_root_path: Option<&Path>,
    expected_origin: Option<&str>,
    prop: &ProposalFile,
    insecure_dev: bool,
    actor: &str,
) -> Result<ProposalApplyResult, String> {
    validate_proposal_header(prop)?;
    let _lock = PublishLock::acquire(data_dir)?;
    let state = load_client_trust_state(
        data_dir,
        pinned_root_path,
        expected_origin,
        false,
        insecure_dev,
    )?;
    let payload_bytes = B64
        .decode(&prop.envelope.payload_b64)
        .map_err(|e| format!("invalid payload_b64: {e}"))?;

    match prop.kind.as_str() {
        "root" => {
            let next: RootPayload = serde_json::from_slice(&payload_bytes)
                .map_err(|e| format!("parse root payload: {e}"))?;
            let (verified_signers, dest) = if next.version == 1 {
                let dest = root_version_path(data_dir, 1);
                if dest.is_file() {
                    return Err("root v1 already exists and is immutable".into());
                }
                let next_keys = validate_root_payload(&next, expected_origin, insecure_dev)?;
                let (_, signers) =
                    verify_envelope_threshold(&prop.envelope, CTX_ROOT, &next_keys, next.threshold)?;
                match pinned_root_path {
                    Some(pin_path) => {
                        let pinned = load_pinned_root_file(pin_path, insecure_dev)?;
                        if pinned.payload.version != 1
                            || pinned.payload.threshold != next.threshold
                            || pinned.payload.origin != next.origin
                            || pinned.keys.iter().map(|k| &k.key_id).collect::<BTreeSet<_>>()
                                != next_keys.iter().map(|k| &k.key_id).collect::<BTreeSet<_>>()
                        {
                            return Err(
                                "root v1 proposal does not match server's pinned packsync-root.json"
                                    .into(),
                            );
                        }
                    }
                    None if !insecure_dev => {
                        return Err(
                            "refusing to bootstrap unpinned Root v1 via API without PACKSYNC_ROOT_KEYS configured"
                                .into(),
                        );
                    }
                    None => {}
                }
                (signers, dest)
            } else {
                let Some(cur) = state.root else {
                    return Err("cannot rotate root before root v1 is initialized".into());
                };
                let verified =
                    verify_root_transition(&cur, &prop.envelope, expected_origin, insecure_dev)?;
                let dest = root_version_path(data_dir, verified.payload.version);
                if dest.is_file() {
                    return Err(format!(
                        "root v{} already exists and is immutable",
                        verified.payload.version
                    ));
                }
                let (_, old_signers) = verify_envelope_threshold(
                    &prop.envelope,
                    CTX_ROOT,
                    &cur.keys,
                    cur.payload.threshold,
                )?;
                let (_, new_signers) = verify_envelope_threshold(
                    &prop.envelope,
                    CTX_ROOT,
                    &verified.keys,
                    verified.payload.threshold,
                )?;
                let mut all: BTreeSet<String> = old_signers.into_iter().collect();
                all.extend(new_signers);
                (all.into_iter().collect(), dest)
            };

            atomic_write_json(&dest, &prop.envelope)?;
            let summary = json!({
                "version": next.version,
                "origin": next.origin,
                "threshold": next.threshold,
                "key_ids": next.keys.iter().map(|k| &k.key_id).collect::<Vec<_>>(),
            });
            append_audit_log(
                data_dir,
                &AuditLogEntry {
                    timestamp: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
                    user: actor.to_string(),
                    action: "client-root-update".into(),
                    key_ids: verified_signers.clone(),
                    details: summary.clone(),
                },
            )?;
            Ok(ProposalApplyResult {
                kind: "root".into(),
                committed_path: format!("/client/root/{}.json", next.version),
                version_or_revision: next.version,
                verified_signers,
                summary,
            })
        }
        "keys" => {
            let Some(cur_root) = state.root else {
                return Err("cannot commit keys.json before root v1 is initialized".into());
            };
            let min_rev = state
                .keyset
                .as_ref()
                .map(|k| k.payload.revision)
                .unwrap_or(0)
                .max(state.disk_keyset_revision)
                .saturating_add(1);
            let verified = verify_keyset_envelope(
                &prop.envelope,
                &cur_root,
                expected_origin,
                min_rev,
                true,
                insecure_dev,
            )?;
            let dest = keys_path(data_dir);
            atomic_write_json(&dest, &prop.envelope)?;
            let summary = json!({
                "revision": verified.payload.revision,
                "origin": verified.payload.origin,
                "expires": verified.payload.expires,
                "thresholds": verified.payload.thresholds,
                "key_ids": verified.payload.keys.iter().map(|k| &k.key_id).collect::<Vec<_>>(),
            });
            append_audit_log(
                data_dir,
                &AuditLogEntry {
                    timestamp: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
                    user: actor.to_string(),
                    action: "client-keys-update".into(),
                    key_ids: verified.signers.clone(),
                    details: summary.clone(),
                },
            )?;
            Ok(ProposalApplyResult {
                kind: "keys".into(),
                committed_path: "/client/keys.json".into(),
                version_or_revision: verified.payload.revision,
                verified_signers: verified.signers,
                summary,
            })
        }
        "client" => {
            let Some(cur_keys) = state.keyset else {
                let detail = state
                    .keyset_error
                    .map(|e| format!(" ({e})"))
                    .unwrap_or_default();
                return Err(format!(
                    "cannot commit release.json without a valid keys.json{detail}"
                ));
            };
            let min_rev = state
                .release
                .as_ref()
                .map(|r| r.payload.revision)
                .unwrap_or(0)
                .max(state.disk_release_revision)
                .saturating_add(1);
            let verified = verify_client_release_envelope(
                &prop.envelope,
                &cur_keys,
                expected_origin,
                min_rev,
                true,
                insecure_dev,
            )?;
            let blobs_dir = data_dir.join("blobs");
            fs::create_dir_all(&blobs_dir)
                .map_err(|e| format!("create blobs dir {}: {e}", blobs_dir.display()))?;
            let blob_dest = blobs_dir.join(&verified.payload.sha256);

            if let Some(ref jar_b64) = prop.core_jar_b64 {
                if jar_b64.len() > MAX_CORE_JAR_B64_BYTES {
                    return Err(format!(
                        "attached core_jar_b64 exceeds maximum allowed size ({} > {MAX_CORE_JAR_B64_BYTES} bytes)",
                        jar_b64.len()
                    ));
                }
                let jar_bytes = B64
                    .decode(jar_b64)
                    .map_err(|e| format!("decode core_jar_b64: {e}"))?;
                if jar_bytes.len() as u64 != verified.payload.size {
                    return Err(format!(
                        "attached core JAR size mismatch: got {}, signed {}",
                        jar_bytes.len(),
                        verified.payload.size
                    ));
                }
                let got_sha = hex::encode(Sha256::digest(&jar_bytes));
                if got_sha != verified.payload.sha256 {
                    return Err(format!(
                        "attached core JAR sha256 mismatch: got {got_sha}, signed {}",
                        verified.payload.sha256
                    ));
                }
                let need_write = if blob_dest.is_file() {
                    match sha256_file(&blob_dest) {
                        Ok((existing_sha, existing_sz)) => {
                            existing_sha != verified.payload.sha256
                                || existing_sz != verified.payload.size
                        }
                        Err(_) => true,
                    }
                } else {
                    true
                };
                if need_write {
                    atomic_write_bytes(&blob_dest, &jar_bytes)?;
                }
            } else {
                if !blob_dest.is_file() {
                    let draft_blob = data_dir
                        .join(crate::storage::DRAFT_BLOBS_DIR)
                        .join(&verified.payload.sha256);
                    if draft_blob.is_file() {
                        let (actual_sha, actual_size) = sha256_file(&draft_blob)?;
                        if actual_sha != verified.payload.sha256 || actual_size != verified.payload.size {
                            return Err(format!(
                                "staged draft blob {} does not match signed release metadata",
                                verified.payload.sha256
                            ));
                        }
                        crate::storage::promote_draft_blob(data_dir, &verified.payload.sha256)?;
                    } else {
                        return Err(format!(
                            "missing core JAR blob {} (attach JAR in proposal or upload via /api/admin/blobs/{})",
                            verified.payload.sha256, verified.payload.sha256
                        ));
                    }
                }
                let (actual_sha, actual_size) = sha256_file(&blob_dest)?;
                if actual_sha != verified.payload.sha256 || actual_size != verified.payload.size {
                    return Err(format!(
                        "on-disk blob {} does not match signed release metadata",
                        verified.payload.sha256
                    ));
                }
            }

            // Record previous release sha256 for GC grace protection
            if let Some(ref prev_rel) = state.release
                && prev_rel.payload.sha256 != verified.payload.sha256
            {
                let _ = atomic_write_bytes(
                    &prev_release_sha_path(data_dir),
                    format!("{}\n", prev_rel.payload.sha256).as_bytes(),
                );
            }

            let dest = release_path(data_dir);
            atomic_write_json(&dest, &prop.envelope)?;
            let summary = json!({
                "revision": verified.payload.revision,
                "version": verified.payload.version,
                "sha256": verified.payload.sha256,
                "size": verified.payload.size,
                "min_java": verified.payload.min_java,
                "expires": verified.payload.expires,
                "notes": verified.payload.notes,
            });
            append_audit_log(
                data_dir,
                &AuditLogEntry {
                    timestamp: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
                    user: actor.to_string(),
                    action: "client-release-update".into(),
                    key_ids: verified.signers.clone(),
                    details: summary.clone(),
                },
            )?;
            Ok(ProposalApplyResult {
                kind: "client".into(),
                committed_path: "/client/release.json".into(),
                version_or_revision: verified.payload.revision,
                verified_signers: verified.signers,
                summary,
            })
        }
        other => Err(format!("unsupported proposal kind '{other}'")),
    }
}

// =============================================================================
// Offline Co-Signing CLI Workflows (root / keyset / client propose + cosign)
// =============================================================================

fn read_single_or_bundle_pubkeys(paths: &[PathBuf]) -> Result<Vec<PublicKeyEntry>, String> {
    let mut out = Vec::new();
    for p in paths {
        let raw = fs::read_to_string(p)
            .map_err(|e| format!("read public key {}: {e}", p.display()))?;
        let pks = parse_public_keys_json(&raw)?;
        for pk in pks {
            out.push(pk.to_entry());
        }
    }
    Ok(out)
}

fn trust_http_agent(timeout_secs: u64) -> ureq::Agent {
    let cfg = ureq::Agent::config_builder()
        .timeout_global(Some(StdDuration::from_secs(timeout_secs)))
        .http_status_as_error(false)
        .max_redirects(0)
        .build();
    ureq::Agent::new_with_config(cfg)
}

fn fetch_remote_json<T: for<'de> Deserialize<'de>>(url: &str) -> Result<Option<T>, String> {
    let agent = trust_http_agent(60);
    let resp = agent
        .get(url)
        .header("User-Agent", "packsync-srv-cli/2.0")
        .call()
        .map_err(|e| format!("GET {url}: {e}"))?;
    let status = resp.status().as_u16();
    if status == 404 {
        return Ok(None);
    }
    if (300..400).contains(&status) {
        return Err(format!(
            "GET {url} returned HTTP {status} redirect (redirects are refused for trust metadata)"
        ));
    }
    if status != 200 {
        return Err(format!("GET {url} returned HTTP {status}"));
    }
    let body = resp
        .into_body()
        .with_config()
        .limit(MAX_METADATA_FETCH_BYTES)
        .read_to_string()
        .map_err(|e| format!("read {url}: {e}"))?;
    let parsed: T = serde_json::from_str(&body).map_err(|e| format!("parse {url}: {e}"))?;
    Ok(Some(parsed))
}

// =============================================================================
// Local Verified Maintainer Trust Cache (Eliminates Unauthenticated Fetches & Repeated Key Paths)
// =============================================================================

pub fn default_trust_cache_dir() -> PathBuf {
    if let Ok(v) = std::env::var("PACKSYNC_TRUST_CACHE")
        && !v.trim().is_empty()
    {
        return PathBuf::from(v.trim());
    }
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.trim().is_empty()
    {
        return PathBuf::from(xdg.trim()).join("packsync").join("trust");
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        return PathBuf::from(home.trim())
            .join(".config")
            .join("packsync")
            .join("trust");
    }
    PathBuf::from(".packsync-trust-cache")
}

pub fn origin_trust_cache_dir(cache_root: &Path, canonical_origin: &str) -> PathBuf {
    let tag = hex::encode(&Sha256::digest(canonical_origin.as_bytes())[..8]);
    cache_root.join(tag)
}

#[derive(Clone)]
pub struct TrustSyncOptions {
    pub server_origin: String,
    pub root_keys: Option<PathBuf>,
    pub trust_cache: Option<PathBuf>,
    pub trust_on_first_use: bool,
    pub interactive: bool,
    pub insecure_dev: bool,
}

pub struct SyncedRemoteTrust {
    pub origin: String,
    pub cache_dir: PathBuf,
    pub root: Option<VerifiedRoot>,
    pub keyset: Option<VerifiedKeyset>,
    pub keyset_error: Option<String>,
    pub release: Option<VerifiedClientRelease>,
    pub release_error: Option<String>,
    pub remote_keyset_revision: u64,
    pub remote_release_revision: u64,
}

fn load_cached_root_chain(
    cache_dir: &Path,
    expected_origin: &str,
    insecure_dev: bool,
) -> Result<Option<VerifiedRoot>, String> {
    let rdir = cache_dir.join("roots");
    if !rdir.is_dir() {
        return Ok(None);
    }
    // Find lowest cached version (typically v1)
    let mut versions: Vec<u64> = Vec::new();
    for entry in fs::read_dir(&rdir).map_err(|e| format!("read {}: {e}", rdir.display()))? {
        let entry = entry.map_err(|e| format!("read dir entry: {e}"))?;
        let fname = entry.file_name().to_string_lossy().into_owned();
        if let Some(stem) = fname.strip_suffix(".json")
            && let Ok(v) = stem.parse::<u64>()
            && v >= 1
        {
            versions.push(v);
        }
    }
    versions.sort_unstable();
    let Some(&start_ver) = versions.first() else {
        return Ok(None);
    };
    let start_path = rdir.join(format!("{start_ver}.json"));
    let raw = fs::read_to_string(&start_path)
        .map_err(|e| format!("read cached root {}: {e}", start_path.display()))?;
    let mut current = parse_pinned_root(&raw, insecure_dev)?;
    normalize_and_check_origin(&current.payload.origin, Some(expected_origin), insecure_dev)?;
    for _ in 0..MAX_ROOT_CHAIN_HOPS {
        let next_ver = current.payload.version + 1;
        let next_path = rdir.join(format!("{next_ver}.json"));
        if !next_path.is_file() {
            break;
        }
        let nraw = fs::read_to_string(&next_path)
            .map_err(|e| format!("read cached root {}: {e}", next_path.display()))?;
        let env: SignedEnvelope = serde_json::from_str(&nraw)
            .map_err(|e| format!("parse cached root {}: {e}", next_path.display()))?;
        current = verify_root_transition(&current, &env, Some(expected_origin), insecure_dev)?;
    }
    Ok(Some(current))
}

fn print_root_tofu_warning(root: &VerifiedRoot, cache_dir: &Path) {
    eprintln!("========================================================================");
    eprintln!("WARNING: INITIAL TRUST-ON-FIRST-USE (TOFU) ROOT CACHE POPULATION");
    eprintln!("========================================================================");
    eprintln!("  Origin:    {}", sanitize_terminal_str(&root.payload.origin));
    eprintln!(
        "  Root:      v{} (threshold {}-of-{})",
        root.payload.version,
        root.payload.threshold,
        root.payload.keys.len()
    );
    eprintln!("  Cache dir: {}", sanitize_terminal_str(&cache_dir.display().to_string()));
    eprintln!("  Root Keys (VERIFY THESE FINGERPRINTS OUT-OF-BAND BEFORE ACCEPTING):");
    for k in &root.payload.keys {
        eprintln!(
            "    * {} ({})",
            sanitize_terminal_str(&k.key_id),
            sanitize_terminal_str(k.label.as_deref().unwrap_or("unlabeled"))
        );
    }
    eprintln!("  Once cached, all future commands (push, sign, propose, cosign) will");
    eprintln!("  cryptographically verify Root chains, keys.json, and releases automatically");
    eprintln!("  without needing --root-keys or --pub.");
    eprintln!("========================================================================");
}

fn persist_cached_root(cache_dir: &Path, origin: &str, root: &VerifiedRoot) -> Result<(), String> {
    let rdir = cache_dir.join("roots");
    fs::create_dir_all(&rdir).map_err(|e| format!("create {}: {e}", rdir.display()))?;
    let _ = crate::storage::ensure_private_dir(cache_dir);
    let _ = crate::storage::ensure_private_dir(&rdir);
    atomic_write_bytes(&cache_dir.join("origin.txt"), format!("{origin}\n").as_bytes())?;
    let step = rdir.join(format!("{}.json", root.payload.version));
    if root.envelope.signatures.is_empty() {
        atomic_write_json(&step, &root.payload)?;
    } else {
        atomic_write_json(&step, &root.envelope)?;
    }
    Ok(())
}

/// Synchronizes and cryptographically verifies remote `/client/root/*`, `/client/keys.json`,
/// and `/client/release.json` against the local verified trust cache (or explicit `--root-keys`).
/// Never trusts any unverified remote JSON payload.
pub fn sync_remote_trust(opts: &TrustSyncOptions) -> Result<SyncedRemoteTrust, String> {
    let origin = normalize_and_check_origin(&opts.server_origin, None, opts.insecure_dev)?;
    let cache_root = opts
        .trust_cache
        .clone()
        .unwrap_or_else(default_trust_cache_dir);
    let cache_dir = origin_trust_cache_dir(&cache_root, &origin);

    let mut current_root = load_cached_root_chain(&cache_dir, &origin, opts.insecure_dev)?;

    let mut pending_higher_pinned: Option<(PathBuf, VerifiedRoot)> = None;
    if let Some(ref rk_path) = opts.root_keys {
        let pinned = load_pinned_root_file(rk_path, opts.insecure_dev)?;
        normalize_and_check_origin(&pinned.payload.origin, Some(&origin), opts.insecure_dev)?;
        if let Some(ref existing) = current_root {
            // Verify the cached root chain matches the provided --root-keys anchor at pinned.payload.version
            let anchor_to_check = if existing.payload.version == pinned.payload.version {
                Some(existing.clone())
            } else if existing.payload.version > pinned.payload.version {
                let cached_step = cache_dir
                    .join("roots")
                    .join(format!("{}.json", pinned.payload.version));
                if cached_step.is_file() {
                    let raw_step = fs::read_to_string(&cached_step)
                        .map_err(|e| format!("read {}: {e}", cached_step.display()))?;
                    Some(parse_pinned_root(&raw_step, opts.insecure_dev)?)
                } else {
                    return Err(format!(
                        "SECURITY ERROR: cached Root chain in {} starts above provided --root-keys v{} (cannot prove continuity)",
                        cache_dir.display(),
                        pinned.payload.version
                    ));
                }
            } else {
                // Cached Root is older than provided --root-keys; defer continuity verification until after
                // sequential online chaining so conflicting higher-version pins are never silently ignored.
                pending_higher_pinned = Some((rk_path.clone(), pinned.clone()));
                None
            };
            if let Some(ref anchor) = anchor_to_check {
                let existing_ids: BTreeSet<&str> =
                    anchor.keys.iter().map(|k| k.key_id.as_str()).collect();
                let pinned_ids: BTreeSet<&str> =
                    pinned.keys.iter().map(|k| k.key_id.as_str()).collect();
                if existing_ids != pinned_ids || anchor.payload.threshold != pinned.payload.threshold {
                    return Err(format!(
                        "SECURITY ERROR: provided --root-keys ({}) conflicts with cached Root v{} for '{origin}' in {}",
                        rk_path.display(),
                        anchor.payload.version,
                        cache_dir.display()
                    ));
                }
            }
        } else {
            persist_cached_root(&cache_dir, &origin, &pinned)?;
            eprintln!(
                "Cached verified pinned Root v{} for {} in {} (future commands will verify automatically)",
                pinned.payload.version,
                sanitize_terminal_str(&origin),
                sanitize_terminal_str(&cache_dir.display().to_string())
            );
            current_root = Some(pinned);
        }
    }

    // If no root cached yet, attempt initial TOFU fetch of /client/root/1.json with explicit warning & confirmation
    if current_root.is_none() {
        let v1_url = format!("{origin}/client/root/1.json");
        let Some(env) = fetch_remote_json::<SignedEnvelope>(&v1_url)? else {
            return Ok(SyncedRemoteTrust {
                origin,
                cache_dir,
                root: None,
                keyset: None,
                keyset_error: None,
                release: None,
                release_error: None,
                remote_keyset_revision: 0,
                remote_release_revision: 0,
            });
        };
        let raw_v1 = serde_json::to_string(&env).map_err(|e| format!("serialize root v1: {e}"))?;
        let v1_root = parse_pinned_root(&raw_v1, opts.insecure_dev)
            .map_err(|e| format!("remote {v1_url} failed self-verification: {e}"))?;
        if v1_root.payload.version != 1 {
            return Err(format!(
                "remote {v1_url} has version {}, expected 1",
                v1_root.payload.version
            ));
        }
        normalize_and_check_origin(&v1_root.payload.origin, Some(&origin), opts.insecure_dev)?;
        print_root_tofu_warning(&v1_root, &cache_dir);
        if !opts.trust_on_first_use {
            if !opts.interactive || !io::stdin().is_terminal() {
                return Err(format!(
                    "no cached Root trust anchor for '{origin}'; run `packsync-srv trust init --server {origin} --root-keys <packsync-root.json>` (or pass `--root-keys` / `--trust-on-first-use`)"
                ));
            }
            eprint!("Trust and cache this Root v1 for {origin}? [y/N]: ");
            io::stderr().flush().map_err(|e| e.to_string())?;
            let mut ans = String::new();
            io::stdin()
                .read_line(&mut ans)
                .map_err(|e| format!("read confirmation: {e}"))?;
            let a = ans.trim().to_ascii_lowercase();
            if a != "y" && a != "yes" {
                return Err("aborted: Root v1 was not trusted".into());
            }
        }
        persist_cached_root(&cache_dir, &origin, &v1_root)?;
        eprintln!(
            "Cached Root v1 for {} in {}",
            sanitize_terminal_str(&origin),
            sanitize_terminal_str(&cache_dir.display().to_string())
        );
        current_root = Some(v1_root);
    }

    let mut root = current_root.unwrap();

    // 1. Sequentially chain any newer /client/root/<V+1>.json with full dual-threshold verification
    for _ in 0..MAX_ROOT_CHAIN_HOPS {
        let next_ver = root.payload.version + 1;
        let url = format!("{origin}/client/root/{next_ver}.json");
        let Some(env) = fetch_remote_json::<SignedEnvelope>(&url)? else {
            break;
        };
        let next_root = verify_root_transition(&root, &env, Some(&origin), opts.insecure_dev)
            .map_err(|e| format!("SECURITY ERROR: remote {url} failed verification: {e}"))?;
        persist_cached_root(&cache_dir, &origin, &next_root)?;
        root = next_root;
    }

    if let Some((rk_path, pinned)) = pending_higher_pinned {
        if root.payload.version < pinned.payload.version {
            return Err(format!(
                "SECURITY ERROR: provided --root-keys ({}) is at Root v{}, but verified chain for '{origin}' only reached v{} (cannot prove continuity)",
                rk_path.display(),
                pinned.payload.version,
                root.payload.version
            ));
        }
        let step_path = cache_dir
            .join("roots")
            .join(format!("{}.json", pinned.payload.version));
        let anchor = if root.payload.version == pinned.payload.version {
            root.clone()
        } else {
            let raw_step = fs::read_to_string(&step_path)
                .map_err(|e| format!("read {}: {e}", step_path.display()))?;
            parse_pinned_root(&raw_step, opts.insecure_dev)?
        };
        let existing_ids: BTreeSet<&str> = anchor.keys.iter().map(|k| k.key_id.as_str()).collect();
        let pinned_ids: BTreeSet<&str> = pinned.keys.iter().map(|k| k.key_id.as_str()).collect();
        if existing_ids != pinned_ids || anchor.payload.threshold != pinned.payload.threshold {
            return Err(format!(
                "SECURITY ERROR: provided --root-keys ({}) conflicts with verified Root v{} for '{origin}' in {}",
                rk_path.display(),
                anchor.payload.version,
                cache_dir.display()
            ));
        }
    }

    // Load cached keyset revision for monotonic anti-rollback
    let cached_keys_path = cache_dir.join("keys.json");
    let mut cached_keyset: Option<VerifiedKeyset> = None;
    let mut min_keys_rev = 1u64;
    if cached_keys_path.is_file() {
        min_keys_rev = read_disk_revision(&cached_keys_path).max(1);
        if let Ok(raw) = fs::read_to_string(&cached_keys_path)
            && let Ok(env) = serde_json::from_str::<SignedEnvelope>(&raw)
            && let Ok(ks) = verify_keyset_envelope(
                &env,
                &root,
                Some(&origin),
                1,
                false,
                opts.insecure_dev,
            )
        {
            min_keys_rev = min_keys_rev.max(ks.payload.revision);
            cached_keyset = Some(ks);
        }
    }

    // 2. Fetch & cryptographically verify /client/keys.json against verified Root
    // If Root recently rotated and remote keys.json is awaiting re-signing, surface `keyset_error`
    // without deadlocking recovery CLI commands (`keyset propose`, `cosign --push`, `trust sync`).
    let keys_url = format!("{origin}/client/keys.json");
    let mut remote_keyset_revision = if cached_keys_path.is_file() {
        read_disk_revision(&cached_keys_path)
    } else {
        0
    };
    let (keyset, keyset_error) = match fetch_remote_json::<SignedEnvelope>(&keys_url)? {
        Some(env) => {
            // Never trust unverified remote revision fields before signature verification
            // (defends against a compromised server setting revision=u64::MAX to DoS cosign/propose).
            match verify_keyset_envelope(
                &env,
                &root,
                Some(&origin),
                min_keys_rev,
                false,
                opts.insecure_dev,
            ) {
                Ok(ks) => {
                    atomic_write_json(&cached_keys_path, &env)?;
                    remote_keyset_revision = remote_keyset_revision.max(ks.payload.revision);
                    (Some(ks), None)
                }
                Err(e) => {
                    eprintln!(
                        "WARNING: remote {keys_url} does not verify under Root v{}: {e}",
                        root.payload.version
                    );
                    (None, Some(e))
                }
            }
        }
        None => (cached_keyset, None),
    };

    // 3. Fetch & cryptographically verify /client/release.json against verified Keyset
    let cached_rel_path = cache_dir.join("release.json");
    let mut cached_release: Option<VerifiedClientRelease> = None;
    let mut min_rel_rev = 1u64;
    let mut remote_release_revision = if cached_rel_path.is_file() {
        read_disk_revision(&cached_rel_path)
    } else {
        0
    };
    if cached_rel_path.is_file() {
        min_rel_rev = remote_release_revision.max(1);
        if let Some(ref ks) = keyset
            && let Ok(raw) = fs::read_to_string(&cached_rel_path)
            && let Ok(env) = serde_json::from_str::<SignedEnvelope>(&raw)
            && let Ok(rel) = verify_client_release_envelope(
                &env,
                ks,
                Some(&origin),
                1,
                false,
                opts.insecure_dev,
            )
        {
            min_rel_rev = min_rel_rev.max(rel.payload.revision);
            remote_release_revision = remote_release_revision.max(rel.payload.revision);
            cached_release = Some(rel);
        }
    }

    let (release, release_error) = if let Some(ref ks) = keyset {
        let rel_url = format!("{origin}/client/release.json");
        match fetch_remote_json::<SignedEnvelope>(&rel_url)? {
            Some(env) => {
                // Never trust unverified remote revision fields before signature verification.
                match verify_client_release_envelope(
                    &env,
                    ks,
                    Some(&origin),
                    min_rel_rev,
                    false,
                    opts.insecure_dev,
                ) {
                    Ok(rel) => {
                        atomic_write_json(&cached_rel_path, &env)?;
                        remote_release_revision = remote_release_revision.max(rel.payload.revision);
                        (Some(rel), None)
                    }
                    Err(e) => {
                        eprintln!("WARNING: remote {rel_url} does not verify under current keys.json: {e}");
                        (None, Some(e))
                    }
                }
            }
            None => (cached_release, None),
        }
    } else {
        (None, None)
    };

    Ok(SyncedRemoteTrust {
        origin,
        cache_dir,
        root: Some(root),
        keyset,
        keyset_error,
        release,
        release_error,
        remote_keyset_revision,
        remote_release_revision,
    })
}

/// Resolves verified operational keys for `--server` from the local verified trust cache
/// (syncing Root chains + `/client/keys.json` automatically). Used by `push`, `sign`, `bundle`,
/// and `bundle-unpublish` so maintainers never need to pass `--pub` or `--root-keys` after initial setup.
/// Fails closed if `/client/keys.json` is invalid or expired.
pub fn resolve_trusted_keys_for_server(
    server_url: &str,
    root_keys: Option<&Path>,
    trust_cache: Option<&Path>,
    trust_on_first_use: bool,
    interactive: bool,
    insecure_dev: bool,
) -> Result<Option<VerifiedKeyset>, String> {
    let origin = canonical_origin_key(server_url)
        .ok_or_else(|| format!("invalid server URL '{server_url}'"))?;
    let cache_root = trust_cache
        .map(Path::to_path_buf)
        .unwrap_or_else(default_trust_cache_dir);
    let cache_dir = origin_trust_cache_dir(&cache_root, &origin);
    let already_cached = cache_dir.join("roots").is_dir();

    // If neither cached nor explicitly seeded with --root-keys / TOFU, probe whether server even has /client/root/1.json
    if !already_cached && root_keys.is_none() && !trust_on_first_use && !interactive {
        return Ok(None);
    }

    let synced = sync_remote_trust(&TrustSyncOptions {
        server_origin: origin,
        root_keys: root_keys.map(Path::to_path_buf),
        trust_cache: Some(cache_root),
        trust_on_first_use,
        interactive,
        insecure_dev,
    })?;
    if let Some(ref ke) = synced.keyset_error {
        return Err(format!(
            "SECURITY ERROR: remote {}/client/keys.json failed verification: {ke}",
            synced.origin
        ));
    }
    if let Some(ref ks) = synced.keyset {
        ks.check_not_expired()?;
    }
    Ok(synced.keyset)
}

pub fn run_trust_init(opts: &TrustSyncOptions) -> Result<(), String> {
    let synced = sync_remote_trust(opts)?;
    let Some(ref root) = synced.root else {
        return Err(format!(
            "server {} does not serve /client/root/1.json yet (pass --root-keys <packsync-root.json> to seed locally before first deploy)",
            synced.origin
        ));
    };
    println!(
        "TRUST CACHE READY for {} ({})",
        sanitize_terminal_str(&synced.origin),
        sanitize_terminal_str(&synced.cache_dir.display().to_string())
    );
    println!(
        "  Root:    v{} ({}-of-{} threshold)",
        root.payload.version,
        root.payload.threshold,
        root.payload.keys.len()
    );
    if let Some(ref ks) = synced.keyset {
        println!(
            "  Keys:    rev {} ({} key(s), expires {})",
            ks.payload.revision,
            ks.payload.keys.len(),
            sanitize_terminal_str(&ks.payload.expires)
        );
    } else if let Some(ref ke) = synced.keyset_error {
        println!(
            "  Keys:    NEEDS RE-SIGNING ({})",
            sanitize_terminal_str(ke)
        );
    } else {
        println!("  Keys:    (not published on server yet)");
    }
    if let Some(ref rel) = synced.release {
        println!(
            "  Release: v{} (rev {}, sha256 {})",
            sanitize_terminal_str(&rel.payload.version),
            rel.payload.revision,
            rel.payload.sha256
        );
    } else if let Some(ref re) = synced.release_error {
        println!(
            "  Release: NEEDS RE-SIGNING ({})",
            sanitize_terminal_str(re)
        );
    }
    Ok(())
}

pub fn run_trust_status(trust_cache: Option<&Path>, server_filter: Option<&str>, insecure_dev: bool) -> Result<(), String> {
    let cache_root = trust_cache
        .map(Path::to_path_buf)
        .unwrap_or_else(default_trust_cache_dir);
    if !cache_root.is_dir() {
        println!(
            "No cached trust anchors found in {} (run `packsync-srv trust init --server <url>`).",
            cache_root.display()
        );
        return Ok(());
    }
    let filter_origin = match server_filter {
        Some(s) => Some(normalize_and_check_origin(s, None, insecure_dev)?),
        None => None,
    };
    let mut found = 0usize;
    for entry in fs::read_dir(&cache_root).map_err(|e| format!("read {}: {e}", cache_root.display()))? {
        let entry = entry.map_err(|e| format!("read dir entry: {e}"))?;
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let origin_file = dir.join("origin.txt");
        let Ok(origin_raw) = fs::read_to_string(&origin_file) else {
            continue;
        };
        let origin = origin_raw.trim().to_string();
        if let Some(ref want) = filter_origin
            && &origin != want
        {
            continue;
        }
        found += 1;
        println!("Origin: {} ({})", sanitize_terminal_str(&origin), dir.display());
        match load_cached_root_chain(&dir, &origin, insecure_dev) {
            Ok(Some(r)) => {
                println!(
                    "  Root:    v{} (threshold {}-of-{})",
                    r.payload.version,
                    r.payload.threshold,
                    r.payload.keys.len()
                );
                for k in &r.payload.keys {
                    println!(
                        "    - {} ({})",
                        sanitize_terminal_str(&k.key_id),
                        sanitize_terminal_str(k.label.as_deref().unwrap_or("unlabeled"))
                    );
                }
                let kp = dir.join("keys.json");
                if kp.is_file()
                    && let Ok(raw) = fs::read_to_string(&kp)
                    && let Ok(env) = serde_json::from_str::<SignedEnvelope>(&raw)
                    && let Ok(ks) = verify_keyset_envelope(&env, &r, Some(&origin), 1, false, insecure_dev)
                {
                    println!(
                        "  Keys:    rev {} ({} key(s), expires {})",
                        ks.payload.revision,
                        ks.payload.keys.len(),
                        sanitize_terminal_str(&ks.payload.expires)
                    );
                    for (ok, _) in &ks.keys {
                        let princ = ok
                            .principals
                            .as_ref()
                            .filter(|ps| !ps.is_empty())
                            .map(|ps| format!(" principals=[{}]", ps.join(",")))
                            .unwrap_or_default();
                        println!(
                            "    - {} ({}) roles=[{}] packs={}{}",
                            sanitize_terminal_str(&ok.key_id),
                            sanitize_terminal_str(ok.label.as_deref().unwrap_or("unlabeled")),
                            sanitize_terminal_str(&ok.roles.join(",")),
                            sanitize_terminal_str(
                                &ok.packs
                                    .as_ref()
                                    .map(|ps| ps.join(","))
                                    .unwrap_or_else(|| "*".into())
                            ),
                            sanitize_terminal_str(&princ)
                        );
                    }
                }
            }
            Ok(None) => println!("  Root:    (empty)"),
            Err(e) => println!("  ERROR:   {e}"),
        }
    }
    if found == 0 {
        println!("No matching cached trust anchors in {}.", cache_root.display());
    }
    Ok(())
}

fn validate_expires_days(days: u64) -> Result<String, String> {
    if days == 0 || days > MAX_EXPIRES_DAYS {
        return Err(format!(
            "--expires-days must be between 1 and {MAX_EXPIRES_DAYS} (got {days})"
        ));
    }
    let dt = Utc::now() + Duration::days(days as i64);
    Ok(dt.to_rfc3339_opts(SecondsFormat::Secs, true))
}

pub struct RootInitOptions<'a> {
    pub origin: String,
    pub threshold: usize,
    pub pub_files: Vec<PathBuf>,
    pub signers: Vec<&'a HybridKeyPair>,
    pub out: PathBuf,
    pub raw_envelope_out: Option<PathBuf>,
    pub insecure_dev: bool,
}

pub fn run_root_init(opts: RootInitOptions<'_>) -> Result<(), String> {
    let origin = normalize_and_check_origin(&opts.origin, None, opts.insecure_dev)?;
    let mut keys = read_single_or_bundle_pubkeys(&opts.pub_files)?;
    for s in &opts.signers {
        let entry = s.public_entry();
        if !keys.iter().any(|k| k.key_id == entry.key_id) {
            keys.push(entry);
        }
    }
    let payload = RootPayload {
        schema: 1,
        version: 1,
        generated: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        origin,
        threshold: opts.threshold,
        keys,
    };
    validate_root_payload(&payload, None, opts.insecure_dev)?;
    let payload_bytes =
        serde_json::to_vec_pretty(&payload).map_err(|e| format!("serialize root v1: {e}"))?;
    let env = sign_envelope(&payload_bytes, CTX_ROOT, &opts.signers)?;
    let proposal = ProposalFile {
        format: PROPOSAL_FORMAT.into(),
        kind: "root".into(),
        ctx: CTX_ROOT.into(),
        envelope: env.clone(),
        core_jar_b64: None,
    };
    atomic_write_json(&opts.out, &proposal)?;
    if let Some(ref raw_out) = opts.raw_envelope_out {
        atomic_write_json(raw_out, &env)?;
        if env.signatures.len() < payload.threshold {
            eprintln!(
                "NOTE: {} currently has {}/{} signature(s) and is NOT ready as PACKSYNC_ROOT_KEYS or --root yet.",
                raw_out.display(),
                env.signatures.len(),
                payload.threshold
            );
            eprintln!(
                "      After co-signing, export the fully signed trust anchor with: packsync-srv cosign {} --key <other-root.key> --raw-out {}",
                opts.out.display(),
                raw_out.display()
            );
        }
    }
    println!(
        "Created Root v1 proposal {} ({} key(s), threshold {}, {}/{} signature(s))",
        opts.out.display(),
        payload.keys.len(),
        payload.threshold,
        env.signatures.len(),
        payload.threshold
    );
    Ok(())
}

pub struct RootProposeOptions<'a> {
    pub server: Option<String>,
    pub current_root: Option<PathBuf>,
    pub root_keys: Option<PathBuf>,
    pub trust_cache: Option<PathBuf>,
    pub trust_on_first_use: bool,
    pub replace_key: Option<String>,
    pub with_pub: Option<PathBuf>,
    pub add_pubs: Vec<PathBuf>,
    pub remove_keys: Vec<String>,
    pub threshold: Option<usize>,
    pub signers: Vec<&'a HybridKeyPair>,
    pub out: PathBuf,
    pub insecure_dev: bool,
}

pub fn run_root_propose(opts: RootProposeOptions<'_>) -> Result<(), String> {
    let cur = if let Some(ref path) = opts.current_root {
        load_pinned_root_file(path, opts.insecure_dev)?.payload
    } else if let Some(ref srv) = opts.server {
        let synced = sync_remote_trust(&TrustSyncOptions {
            server_origin: srv.clone(),
            root_keys: opts.root_keys.clone(),
            trust_cache: opts.trust_cache.clone(),
            trust_on_first_use: opts.trust_on_first_use,
            interactive: true,
            insecure_dev: opts.insecure_dev,
        })?;
        synced
            .root
            .ok_or_else(|| format!("no verified /client/root/1.json found on {}", synced.origin))?
            .payload
    } else {
        return Err("either --server or --current-root is required".into());
    };

    let mut keys = cur.keys.clone();
    if let Some(ref old_id) = opts.replace_key {
        let with_path = opts
            .with_pub
            .as_ref()
            .ok_or_else(|| "--replace-key requires --with <pub.json>".to_string())?;
        let new_entries = read_single_or_bundle_pubkeys(std::slice::from_ref(with_path))?;
        if new_entries.len() != 1 {
            return Err("--with must contain exactly 1 public key".into());
        }
        let before = keys.len();
        keys.retain(|k| !k.key_id.eq_ignore_ascii_case(old_id));
        if keys.len() == before {
            return Err(format!("key_id '{old_id}' not found in current root"));
        }
        keys.push(new_entries.into_iter().next().unwrap());
    }
    for rem in &opts.remove_keys {
        let before = keys.len();
        keys.retain(|k| !k.key_id.eq_ignore_ascii_case(rem));
        if keys.len() == before {
            return Err(format!("key_id '{rem}' not found in current root"));
        }
    }
    for entry in read_single_or_bundle_pubkeys(&opts.add_pubs)? {
        if !keys.iter().any(|k| k.key_id == entry.key_id) {
            keys.push(entry);
        }
    }

    let next = RootPayload {
        schema: 1,
        version: cur.version + 1,
        generated: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        origin: cur.origin.clone(),
        threshold: opts.threshold.unwrap_or(cur.threshold),
        keys,
    };
    validate_root_payload(&next, Some(&cur.origin), opts.insecure_dev)?;
    let payload_bytes =
        serde_json::to_vec_pretty(&next).map_err(|e| format!("serialize root proposal: {e}"))?;
    let env = sign_envelope(&payload_bytes, CTX_ROOT, &opts.signers)?;
    let proposal = ProposalFile {
        format: PROPOSAL_FORMAT.into(),
        kind: "root".into(),
        ctx: CTX_ROOT.into(),
        envelope: env,
        core_jar_b64: None,
    };
    atomic_write_json(&opts.out, &proposal)?;
    println!(
        "Created Root v{} rotation proposal {} ({} key(s), threshold {})",
        next.version,
        opts.out.display(),
        next.keys.len(),
        next.threshold
    );
    Ok(())
}

pub struct KeysetProposeOptions<'a> {
    pub server: Option<String>,
    pub origin: Option<String>,
    pub current_keys: Option<PathBuf>,
    pub root_keys: Option<PathBuf>,
    pub trust_cache: Option<PathBuf>,
    pub trust_on_first_use: bool,
    pub add_pubs: Vec<PathBuf>,
    pub roles: Option<Vec<String>>,
    pub packs: Option<Vec<String>>,
    pub principals: Option<Vec<String>>,
    pub allow_non_sub_principals: bool,
    pub revoke: Vec<String>,
    pub revision_override: Option<u64>,
    pub client_threshold: Option<usize>,
    pub pack_threshold: Option<usize>,
    pub index_threshold: Option<usize>,
    pub expires_days: u64,
    pub signers: Vec<&'a HybridKeyPair>,
    pub out: PathBuf,
    pub insecure_dev: bool,
}

pub fn run_keyset_propose(opts: KeysetProposeOptions<'_>) -> Result<(), String> {
    let mut remote_rev_floor = 0u64;
    let cur: Option<OperationalKeysetPayload> = if let Some(ref path) = opts.current_keys {
        let (_, val) = crate::storage::decode_envelope_payload(path)?;
        Some(serde_json::from_value(val).map_err(|e| format!("parse {}: {e}", path.display()))?)
    } else if let Some(ref srv) = opts.server {
        let synced = sync_remote_trust(&TrustSyncOptions {
            server_origin: srv.clone(),
            root_keys: opts.root_keys.clone(),
            trust_cache: opts.trust_cache.clone(),
            trust_on_first_use: opts.trust_on_first_use,
            interactive: true,
            insecure_dev: opts.insecure_dev,
        })?;
        if let Some(ref ke) = synced.keyset_error {
            return Err(format!(
                "SECURITY ERROR: remote {}/client/keys.json failed verification: {ke} (if recovering from an emergency Root rotation, pass --current-keys <local-keys.json> or --origin <url> --revision {} to build the replacement keyset explicitly)",
                synced.origin,
                synced.remote_keyset_revision.saturating_add(1)
            ));
        }
        remote_rev_floor = synced.remote_keyset_revision;
        synced.keyset.map(|ks| ks.payload)
    } else {
        None
    };

    let origin = if let Some(ref o) = opts.origin {
        normalize_and_check_origin(o, None, opts.insecure_dev)?
    } else if let Some(ref c) = cur {
        c.origin.clone()
    } else if let Some(ref srv) = opts.server {
        normalize_and_check_origin(srv, None, opts.insecure_dev)?
    } else {
        return Err("specify --server or --origin".into());
    };

    let mut keys = cur.as_ref().map(|c| c.keys.clone()).unwrap_or_default();
    for rev_id in &opts.revoke {
        let before = keys.len();
        keys.retain(|k| !k.key_id.eq_ignore_ascii_case(rev_id));
        if keys.len() == before {
            return Err(format!("key_id '{rev_id}' not found in current keyset"));
        }
    }

    let explicit_roles = opts.roles.as_ref().filter(|r| !r.is_empty()).cloned();
    if let Some(ref ps) = opts.principals {
        for p in ps {
            if !p.trim().starts_with("sub:") {
                if !opts.allow_non_sub_principals {
                    return Err(format!(
                        "refusing non-'sub:' principal '{}': /client/keys.json is public, so use opaque 'sub:<authentik_sub>' (or pass --allow-non-sub-principal to acknowledge publishing a username)",
                        sanitize_terminal_str(p)
                    ));
                }
                eprintln!(
                    "WARNING: publishing non-'sub:' principal '{}' into public /client/keys.json (--allow-non-sub-principal)",
                    sanitize_terminal_str(p)
                );
            }
        }
    }
    let add_entries = read_single_or_bundle_pubkeys(&opts.add_pubs)?;
    if opts.principals.as_ref().is_some_and(|p| !p.is_empty()) && add_entries.len() > 1 {
        return Err(
            "--principal can only be specified when adding/updating a single key at a time (run separate --add calls or edit per key)"
                .into(),
        );
    }
    for entry in add_entries {
        let prev_entry = keys.iter().find(|k| k.key_id == entry.key_id).cloned();
        let effective_roles = explicit_roles
            .clone()
            .or_else(|| prev_entry.as_ref().map(|k| k.roles.clone()))
            .unwrap_or_else(|| vec!["client".into(), "pack".into(), "index".into()]);
        let effective_packs = opts
            .packs
            .clone()
            .or_else(|| prev_entry.as_ref().and_then(|k| k.packs.clone()));
        let effective_principals = opts
            .principals
            .clone()
            .or_else(|| prev_entry.as_ref().and_then(|k| k.principals.clone()));
        let effective_label = entry
            .label
            .or_else(|| prev_entry.as_ref().and_then(|k| k.label.clone()));
        keys.retain(|k| k.key_id != entry.key_id);
        keys.push(OperationalKeyEntry {
            key_id: entry.key_id,
            alg: entry.alg,
            label: effective_label,
            roles: effective_roles,
            packs: effective_packs,
            principals: effective_principals,
            ed25519: entry.ed25519,
            ml_dsa_87: entry.ml_dsa_87,
        });
    }

    let prev_thr = cur.as_ref().map(|c| &c.thresholds);
    let thresholds = RoleThresholds {
        client: opts
            .client_threshold
            .or_else(|| prev_thr.map(|t| t.client))
            .unwrap_or(2),
        pack: opts
            .pack_threshold
            .or_else(|| prev_thr.map(|t| t.pack))
            .unwrap_or(1),
        index: opts
            .index_threshold
            .or_else(|| prev_thr.map(|t| t.index))
            .unwrap_or(1),
    };
    let next_rev = opts.revision_override.unwrap_or_else(|| {
        cur.as_ref()
            .map(|c| c.revision)
            .unwrap_or(0)
            .max(remote_rev_floor)
            .saturating_add(1)
    });
    let expires = validate_expires_days(opts.expires_days)?;

    let next = OperationalKeysetPayload {
        schema: 1,
        revision: next_rev,
        origin,
        generated: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        expires,
        thresholds,
        keys,
    };

    validate_keyset_payload_structure(&next, opts.insecure_dev)?;

    let payload_bytes =
        serde_json::to_vec_pretty(&next).map_err(|e| format!("serialize keyset proposal: {e}"))?;
    let env = sign_envelope(&payload_bytes, CTX_KEYS, &opts.signers)?;
    let proposal = ProposalFile {
        format: PROPOSAL_FORMAT.into(),
        kind: "keys".into(),
        ctx: CTX_KEYS.into(),
        envelope: env,
        core_jar_b64: None,
    };
    atomic_write_json(&opts.out, &proposal)?;
    println!(
        "Created operational keyset rev {} proposal {} ({} key(s), expires {})",
        next.revision,
        opts.out.display(),
        next.keys.len(),
        next.expires
    );
    Ok(())
}

fn validate_keyset_payload_structure(
    payload: &OperationalKeysetPayload,
    insecure_dev: bool,
) -> Result<(), String> {
    if payload.schema != 1 {
        return Err(format!("unsupported keyset schema {}", payload.schema));
    }
    if payload.revision < 1 {
        return Err("keyset revision must be >= 1".into());
    }
    normalize_and_check_origin(&payload.origin, None, insecure_dev)?;
    parse_required_rfc3339(&payload.generated, "generated")?;
    parse_required_rfc3339(&payload.expires, "expires")?;
    if payload.thresholds.client < 1 || payload.thresholds.pack < 1 || payload.thresholds.index < 1 {
        return Err("all keyset role thresholds (client, pack, index) must be >= 1".into());
    }
    let mut seen = HashSet::new();
    let mut client_n = 0usize;
    let mut pack_n = 0usize;
    let mut index_n = 0usize;
    for entry in &payload.keys {
        let pk = entry.to_hybrid_public_key()?;
        if !seen.insert(pk.key_id.clone()) {
            return Err(format!("duplicate key_id '{}' in keyset", pk.key_id));
        }
        if entry.roles.is_empty() {
            return Err(format!("operational key '{}' has no roles", pk.key_id));
        }
        let mut seen_roles = HashSet::new();
        for r in &entry.roles {
            if !matches!(r.as_str(), "client" | "pack" | "index") {
                return Err(format!("unknown operational key role '{r}' on key '{}'", pk.key_id));
            }
            if !seen_roles.insert(r.as_str()) {
                return Err(format!("duplicate role '{r}' on key '{}'", pk.key_id));
            }
        }
        if let Some(ref packs) = entry.packs {
            for p in packs {
                if p != "*" && !is_valid_pack_name(p) {
                    return Err(format!("invalid pack scope '{p}' on key '{}'", pk.key_id));
                }
            }
        }
        if let Some(ref principals) = entry.principals {
            validate_principal_list(principals, &pk.key_id)?;
        }
        if entry.has_role("client") {
            client_n += 1;
        }
        if entry.has_role("pack") {
            pack_n += 1;
        }
        if entry.has_role("index") {
            index_n += 1;
        }
    }
    if client_n < payload.thresholds.client {
        return Err(format!(
            "keyset has {client_n} 'client' key(s), fewer than threshold {}",
            payload.thresholds.client
        ));
    }
    if pack_n < payload.thresholds.pack {
        return Err(format!(
            "keyset has {pack_n} 'pack' key(s), fewer than threshold {}",
            payload.thresholds.pack
        ));
    }
    if index_n < payload.thresholds.index {
        return Err(format!(
            "keyset has {index_n} 'index' key(s), fewer than threshold {}",
            payload.thresholds.index
        ));
    }
    Ok(())
}

pub struct ClientProposeOptions<'a> {
    pub core_jar: PathBuf,
    pub version: String,
    pub min_java: u32,
    pub expires_days: u64,
    pub notes: Option<String>,
    pub server: Option<String>,
    pub origin: Option<String>,
    pub root_keys: Option<PathBuf>,
    pub trust_cache: Option<PathBuf>,
    pub trust_on_first_use: bool,
    pub revision_override: Option<u64>,
    pub embed_jar: bool,
    pub signers: Vec<&'a HybridKeyPair>,
    pub out: PathBuf,
    pub insecure_dev: bool,
}

pub fn run_client_propose(opts: ClientProposeOptions<'_>) -> Result<(), String> {
    if !opts.core_jar.is_file() {
        return Err(format!("core JAR '{}' not found", opts.core_jar.display()));
    }
    let (sha256, size) = sha256_file(&opts.core_jar)?;
    if size == 0 || size > MAX_CORE_JAR_BYTES {
        return Err(format!(
            "core JAR size {size} out of allowed bounds (1..={MAX_CORE_JAR_BYTES})"
        ));
    }

    let origin = if let Some(ref o) = opts.origin {
        normalize_and_check_origin(o, None, opts.insecure_dev)?
    } else if let Some(ref srv) = opts.server {
        normalize_and_check_origin(srv, None, opts.insecure_dev)?
    } else {
        return Err("specify --server or --origin".into());
    };

    let revision = if let Some(r) = opts.revision_override {
        r
    } else if let Some(ref srv) = opts.server {
        let synced = sync_remote_trust(&TrustSyncOptions {
            server_origin: srv.clone(),
            root_keys: opts.root_keys.clone(),
            trust_cache: opts.trust_cache.clone(),
            trust_on_first_use: opts.trust_on_first_use,
            interactive: true,
            insecure_dev: opts.insecure_dev,
        })?;
        synced
            .release
            .map(|r| r.payload.revision)
            .unwrap_or(synced.remote_release_revision)
            .saturating_add(1)
    } else {
        1
    };

    let expires = validate_expires_days(opts.expires_days)?;
    let url = format!("{origin}/files/{sha256}");
    let next = ClientReleasePayload {
        schema: 1,
        revision,
        version: opts.version,
        origin,
        generated: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        expires,
        min_java: opts.min_java,
        sha256: sha256.clone(),
        size,
        url,
        notes: opts.notes,
    };

    let payload_bytes =
        serde_json::to_vec_pretty(&next).map_err(|e| format!("serialize client release: {e}"))?;
    let env = sign_envelope(&payload_bytes, CTX_CLIENT, &opts.signers)?;
    let core_jar_b64 = if opts.embed_jar {
        let raw = fs::read(&opts.core_jar)
            .map_err(|e| format!("read {}: {e}", opts.core_jar.display()))?;
        Some(B64.encode(raw))
    } else {
        None
    };

    let proposal = ProposalFile {
        format: PROPOSAL_FORMAT.into(),
        kind: "client".into(),
        ctx: CTX_CLIENT.into(),
        envelope: env,
        core_jar_b64,
    };
    atomic_write_json(&opts.out, &proposal)?;
    println!(
        "Created client release v{} (rev {}) proposal {} (sha256 {}, {} bytes)",
        next.version,
        next.revision,
        opts.out.display(),
        sha256,
        size
    );
    Ok(())
}

pub struct CosignOptions<'a> {
    pub input: PathBuf,
    pub out: Option<PathBuf>,
    pub raw_envelope_out: Option<PathBuf>,
    pub signer: &'a HybridKeyPair,
    pub push: bool,
    pub server: Option<String>,
    pub root_keys: Option<PathBuf>,
    pub trust_cache: Option<PathBuf>,
    pub trust_on_first_use: bool,
    pub token: Option<String>,
    pub yes: bool,
    pub insecure_dev: bool,
}

fn format_sig_status(
    env: &SignedEnvelope,
    ctx: &str,
    payload_bytes: &[u8],
    known_keys: &[HybridPublicKey],
) -> Vec<String> {
    env.signatures
        .iter()
        .map(|s| {
            let status = if let Some(pk) = known_keys.iter().find(|k| k.key_id == s.key_id) {
                match pk.verify_entry(payload_bytes, ctx, s) {
                    Ok(()) => "VALID",
                    Err(_) => "INVALID SIGNATURE!",
                }
            } else {
                "UNKNOWN KEY"
            };
            format!("{} [{}]", sanitize_terminal_str(&s.key_id), status)
        })
        .collect()
}

/// Validates proposal invariants, cryptographically verifies remote baseline state from the local
/// trust cache (when `--server` is given), verifies existing signatures, renders a sanitized diff
/// (including modified roles/packs/thresholds), prompts for confirmation, appends the maintainer's
/// hybrid signature, writes the updated file, and optionally pushes to `/api/admin/client/proposal/apply`.
pub fn run_cosign(opts: CosignOptions<'_>) -> Result<(), String> {
    let raw = fs::read_to_string(&opts.input)
        .map_err(|e| format!("read {}: {e}", opts.input.display()))?;
    let mut prop: ProposalFile = serde_json::from_str(&raw)
        .map_err(|e| format!("parse {}: {e}", opts.input.display()))?;
    validate_proposal_header(&prop)?;
    if prop.envelope.signatures.len() > MAX_SIGNATURES_PER_ENVELOPE {
        return Err(format!(
            "proposal has too many signatures ({} > {MAX_SIGNATURES_PER_ENVELOPE})",
            prop.envelope.signatures.len()
        ));
    }

    let payload_bytes = B64
        .decode(&prop.envelope.payload_b64)
        .map_err(|e| format!("decode payload_b64: {e}"))?;

    let synced = match &opts.server {
        Some(s) => Some(sync_remote_trust(&TrustSyncOptions {
            server_origin: s.clone(),
            root_keys: opts.root_keys.clone(),
            trust_cache: opts.trust_cache.clone(),
            trust_on_first_use: opts.trust_on_first_use,
            interactive: !opts.yes,
            insecure_dev: opts.insecure_dev,
        })?),
        None => None,
    };

    println!("=== packsync Co-Sign Proposal Review ===");
    println!("  File:       {}", sanitize_terminal_str(&opts.input.display().to_string()));
    println!("  Kind:       {}", sanitize_terminal_str(&prop.kind));
    println!("  Context:    {}", sanitize_terminal_str(&prop.ctx));
    println!(
        "  Your key:   {} ({})",
        sanitize_terminal_str(&opts.signer.key_id),
        sanitize_terminal_str(opts.signer.label.as_deref().unwrap_or("unlabeled"))
    );

    match prop.kind.as_str() {
        "root" => {
            let next: RootPayload = serde_json::from_slice(&payload_bytes)
                .map_err(|e| format!("parse root payload: {e}"))?;
            let exp_origin = synced.as_ref().map(|s| s.origin.as_str());
            let next_pks = validate_root_payload(&next, exp_origin, opts.insecure_dev)?;
            let mut prev = synced.as_ref().and_then(|s| s.root.as_ref());
            if let Some(p) = prev {
                if next.version == 1 && p.payload.version == 1 {
                    // If local trust cache was pre-seeded with Root v1 before initial server commit,
                    // allow co-signing Root v1 iff remote /client/root/1.json does not exist yet
                    // AND the proposal matches the cached pinned Root v1.
                    let remote_v1_url = format!("{}/client/root/1.json", synced.as_ref().unwrap().origin);
                    let remote_v1_exists = fetch_remote_json::<SignedEnvelope>(&remote_v1_url)?.is_some();
                    if remote_v1_exists {
                        return Err(format!(
                            "SECURITY ERROR: root proposal version is v1, expected sequential v2 (server already has Root v1)"
                        ));
                    }
                    let cached_ids: BTreeSet<&str> = p.keys.iter().map(|k| k.key_id.as_str()).collect();
                    let prop_ids: BTreeSet<&str> = next_pks.iter().map(|k| k.key_id.as_str()).collect();
                    if cached_ids != prop_ids || p.payload.threshold != next.threshold || p.payload.origin != next.origin {
                        return Err(
                            "SECURITY ERROR: Root v1 proposal does not match cached pinned Root v1".into()
                        );
                    }
                    prev = None;
                } else if next.version != p.payload.version + 1 {
                    return Err(format!(
                        "SECURITY ERROR: root proposal version is v{}, expected sequential v{} (server is at v{})",
                        next.version,
                        p.payload.version + 1,
                        p.payload.version
                    ));
                }
            } else if synced.is_some() && next.version != 1 {
                return Err(format!(
                    "SECURITY ERROR: root proposal version is v{}, expected v1 for initial bootstrap",
                    next.version
                ));
            }
            let mut verify_pool = next_pks.clone();
            if let Some(p) = prev {
                for pk in &p.keys {
                    if !verify_pool.iter().any(|k| k.key_id == pk.key_id) {
                        verify_pool.push(pk.clone());
                    }
                }
            }
            let sig_lines = format_sig_status(&prop.envelope, CTX_ROOT, &payload_bytes, &verify_pool);
            println!("  Signatures: {}", sig_lines.join(", "));
            println!("  Version:    v{}", next.version);
            println!("  Origin:     {}", sanitize_terminal_str(&next.origin));
            if let Some(p) = prev {
                if p.payload.threshold != next.threshold {
                    println!(
                        "  Threshold:  {} -> {} of {} [CHANGED]",
                        p.payload.threshold,
                        next.threshold,
                        next.keys.len()
                    );
                } else {
                    println!("  Threshold:  {} of {}", next.threshold, next.keys.len());
                }
            } else {
                println!("  Threshold:  {} of {}", next.threshold, next.keys.len());
            }
            let prev_map: HashMap<&str, &PublicKeyEntry> = prev
                .map(|p| p.payload.keys.iter().map(|k| (k.key_id.as_str(), k)).collect())
                .unwrap_or_default();
            for k in &next.keys {
                match prev_map.get(k.key_id.as_str()) {
                    None if prev.is_some() => println!(
                        "    + {} ({}) [ADDED]",
                        sanitize_terminal_str(&k.key_id),
                        sanitize_terminal_str(k.label.as_deref().unwrap_or("unlabeled"))
                    ),
                    Some(old) if old.label != k.label => println!(
                        "    ~ {} ({} -> {}) [MODIFIED]",
                        sanitize_terminal_str(&k.key_id),
                        sanitize_terminal_str(old.label.as_deref().unwrap_or("unlabeled")),
                        sanitize_terminal_str(k.label.as_deref().unwrap_or("unlabeled"))
                    ),
                    _ => println!(
                        "      {} ({})",
                        sanitize_terminal_str(&k.key_id),
                        sanitize_terminal_str(k.label.as_deref().unwrap_or("unlabeled"))
                    ),
                }
            }
            if let Some(p) = prev {
                let next_ids: HashSet<&str> = next.keys.iter().map(|k| k.key_id.as_str()).collect();
                for k in &p.payload.keys {
                    if !next_ids.contains(k.key_id.as_str()) {
                        println!(
                            "    - {} ({}) [REMOVED]",
                            sanitize_terminal_str(&k.key_id),
                            sanitize_terminal_str(k.label.as_deref().unwrap_or("unlabeled"))
                        );
                    }
                }
            }
        }
        "keys" => {
            let next: OperationalKeysetPayload = serde_json::from_slice(&payload_bytes)
                .map_err(|e| format!("parse keyset payload: {e}"))?;
            validate_keyset_payload_structure(&next, opts.insecure_dev)?;
            let exp_origin = synced.as_ref().map(|s| s.origin.as_str());
            normalize_and_check_origin(&next.origin, exp_origin, opts.insecure_dev)?;
            let exp_dt = parse_required_rfc3339(&next.expires, "expires")?;
            if Utc::now() > exp_dt {
                return Err(format!(
                    "SECURITY ERROR: refusing to co-sign already-expired keyset proposal (expired at {})",
                    next.expires
                ));
            }
            let prev_root = synced.as_ref().and_then(|s| s.root.as_ref());
            let prev = synced.as_ref().and_then(|s| s.keyset.as_ref()).map(|k| &k.payload);
            if let Some(ref s) = synced {
                let min_rev = prev
                    .map(|p| p.revision)
                    .unwrap_or(0)
                    .max(s.remote_keyset_revision)
                    .saturating_add(1);
                if next.revision < min_rev {
                    return Err(format!(
                        "SECURITY ERROR: keyset proposal revision {} is not strictly newer than server revision {}",
                        next.revision,
                        min_rev - 1
                    ));
                }
            }
            let verify_pool: Vec<HybridPublicKey> = prev_root
                .map(|r| r.keys.clone())
                .unwrap_or_default();
            let sig_lines = format_sig_status(&prop.envelope, CTX_KEYS, &payload_bytes, &verify_pool);
            println!("  Signatures: {}", sig_lines.join(", "));
            println!("  Revision:   {}", next.revision);
            println!("  Origin:     {}", sanitize_terminal_str(&next.origin));
            println!("  Expires:    {}", sanitize_terminal_str(&next.expires));
            if let Some(p) = prev
                && (p.thresholds.client != next.thresholds.client
                    || p.thresholds.pack != next.thresholds.pack
                    || p.thresholds.index != next.thresholds.index)
            {
                println!(
                    "  Thresholds: client {}->{}, pack {}->{}, index {}->{} [CHANGED]",
                    p.thresholds.client,
                    next.thresholds.client,
                    p.thresholds.pack,
                    next.thresholds.pack,
                    p.thresholds.index,
                    next.thresholds.index
                );
            } else {
                println!(
                    "  Thresholds: client={}, pack={}, index={}",
                    next.thresholds.client, next.thresholds.pack, next.thresholds.index
                );
            }
            let prev_map: HashMap<&str, &OperationalKeyEntry> = prev
                .map(|p| p.keys.iter().map(|k| (k.key_id.as_str(), k)).collect())
                .unwrap_or_default();
            for k in &next.keys {
                let packs_str = k
                    .packs
                    .as_ref()
                    .map(|ps| ps.join(","))
                    .unwrap_or_else(|| "*".into());
                let princ_str = k
                    .principals
                    .as_ref()
                    .filter(|ps| !ps.is_empty())
                    .map(|ps| ps.join(","))
                    .unwrap_or_else(|| "-".into());
                match prev_map.get(k.key_id.as_str()) {
                    None if prev.is_some() => println!(
                        "    + {} ({}) roles=[{}] packs={} principals=[{}] [ADDED]",
                        sanitize_terminal_str(&k.key_id),
                        sanitize_terminal_str(k.label.as_deref().unwrap_or("unlabeled")),
                        sanitize_terminal_str(&k.roles.join(",")),
                        sanitize_terminal_str(&packs_str),
                        sanitize_terminal_str(&princ_str)
                    ),
                    Some(old)
                        if old.roles != k.roles
                            || old.packs != k.packs
                            || old.label != k.label
                            || old.principals != k.principals =>
                    {
                        let old_packs = old
                            .packs
                            .as_ref()
                            .map(|ps| ps.join(","))
                            .unwrap_or_else(|| "*".into());
                        let old_princ = old
                            .principals
                            .as_ref()
                            .filter(|ps| !ps.is_empty())
                            .map(|ps| ps.join(","))
                            .unwrap_or_else(|| "-".into());
                        println!(
                            "    ~ {} ({} -> {}) roles=[{} -> {}] packs=[{} -> {}] principals=[{} -> {}] [MODIFIED]",
                            sanitize_terminal_str(&k.key_id),
                            sanitize_terminal_str(old.label.as_deref().unwrap_or("unlabeled")),
                            sanitize_terminal_str(k.label.as_deref().unwrap_or("unlabeled")),
                            sanitize_terminal_str(&old.roles.join(",")),
                            sanitize_terminal_str(&k.roles.join(",")),
                            sanitize_terminal_str(&old_packs),
                            sanitize_terminal_str(&packs_str),
                            sanitize_terminal_str(&old_princ),
                            sanitize_terminal_str(&princ_str)
                        );
                    }
                    _ => println!(
                        "      {} ({}) roles=[{}] packs={} principals=[{}]",
                        sanitize_terminal_str(&k.key_id),
                        sanitize_terminal_str(k.label.as_deref().unwrap_or("unlabeled")),
                        sanitize_terminal_str(&k.roles.join(",")),
                        sanitize_terminal_str(&packs_str),
                        sanitize_terminal_str(&princ_str)
                    ),
                }
            }
            if let Some(p) = prev {
                let next_ids: HashSet<&str> = next.keys.iter().map(|k| k.key_id.as_str()).collect();
                for k in &p.keys {
                    if !next_ids.contains(k.key_id.as_str()) {
                        println!(
                            "    - {} ({}) [REVOKED]",
                            sanitize_terminal_str(&k.key_id),
                            sanitize_terminal_str(k.label.as_deref().unwrap_or("unlabeled"))
                        );
                    }
                }
            }
        }
        "client" => {
            let next: ClientReleasePayload = serde_json::from_slice(&payload_bytes)
                .map_err(|e| format!("parse client release payload: {e}"))?;
            if next.schema != 1 || next.revision < 1 || next.min_java < 17 {
                return Err("client release proposal failed structural validation".into());
            }
            let exp_origin = synced.as_ref().map(|s| s.origin.as_str());
            normalize_and_check_origin(&next.origin, exp_origin, opts.insecure_dev)?;
            parse_required_rfc3339(&next.generated, "generated")?;
            let exp_dt = parse_required_rfc3339(&next.expires, "expires")?;
            if Utc::now() > exp_dt {
                return Err(format!(
                    "SECURITY ERROR: refusing to co-sign already-expired client release proposal (expired at {})",
                    next.expires
                ));
            }
            if let Some(ref s) = synced {
                let min_rev = s
                    .release
                    .as_ref()
                    .map(|r| r.payload.revision)
                    .unwrap_or(0)
                    .max(s.remote_release_revision)
                    .saturating_add(1);
                if next.revision < min_rev {
                    return Err(format!(
                        "SECURITY ERROR: client release proposal revision {} is not strictly newer than server revision {}",
                        next.revision,
                        min_rev - 1
                    ));
                }
            }
            if !SHA256_RE.is_match(&next.sha256) || next.size == 0 || next.size > MAX_CORE_JAR_BYTES {
                return Err("client release proposal has invalid sha256 or size".into());
            }
            validate_public_base_url(&next.url, opts.insecure_dev)?;
            let url_orig = canonical_origin_key(&next.url)
                .ok_or_else(|| format!("invalid release url '{}'", next.url))?;
            if url_orig != next.origin {
                return Err(format!(
                    "client release url origin '{url_orig}' does not match release origin '{}'",
                    next.origin
                ));
            }
            let expected_url = format!("{}/files/{}", next.origin, next.sha256);
            if next.url != expected_url {
                return Err(format!(
                    "client release url '{}' must equal canonical blob URL '{expected_url}'",
                    next.url
                ));
            }
            let verify_pool: Vec<HybridPublicKey> = synced
                .as_ref()
                .and_then(|s| s.keyset.as_ref())
                .map(|ks| ks.keys_for_role("client"))
                .unwrap_or_default();
            let sig_lines = format_sig_status(&prop.envelope, CTX_CLIENT, &payload_bytes, &verify_pool);
            println!("  Signatures: {}", sig_lines.join(", "));
            println!("  Revision:   {}", next.revision);
            println!("  Version:    {}", sanitize_terminal_str(&next.version));
            println!("  Origin:     {}", sanitize_terminal_str(&next.origin));
            println!("  Min Java:   {}", next.min_java);
            println!("  Expires:    {}", sanitize_terminal_str(&next.expires));
            println!("  SHA-256:    {}", sanitize_terminal_str(&next.sha256));
            println!("  Size:       {} bytes", next.size);
            println!("  URL:        {}", sanitize_terminal_str(&next.url));
            if let Some(ref notes) = next.notes {
                println!("  Notes:      {}", sanitize_terminal_str(notes));
            }
            if let Some(ref b64) = prop.core_jar_b64 {
                if b64.len() > MAX_CORE_JAR_B64_BYTES {
                    return Err("SECURITY ERROR: attached core_jar_b64 exceeds maximum allowed size".into());
                }
                let bytes = B64
                    .decode(b64)
                    .map_err(|e| format!("decode attached core_jar_b64: {e}"))?;
                let got_sha = hex::encode(Sha256::digest(&bytes));
                if got_sha != next.sha256 || bytes.len() as u64 != next.size {
                    return Err(format!(
                        "SECURITY ERROR: attached core JAR does not match signed metadata (got {got_sha}, {} bytes)",
                        bytes.len()
                    ));
                }
                println!("  Attachment: verified embedded packsync-core.jar (SHA-256 & size match)");
            }
        }
        _ => unreachable!(),
    }

    if !opts.yes {
        print!("Sign this proposal with key {}? [y/N]: ", opts.signer.key_id);
        io::stdout().flush().map_err(|e| e.to_string())?;
        let mut answer = String::new();
        io::stdin()
            .read_line(&mut answer)
            .map_err(|e| format!("read confirmation: {e}"))?;
        let a = answer.trim().to_ascii_lowercase();
        if a != "y" && a != "yes" {
            return Err("co-signing cancelled by user".into());
        }
    }

    append_signature(&mut prop.envelope, &prop.ctx, opts.signer)?;
    let out_path = opts.out.unwrap_or(opts.input);
    atomic_write_json(&out_path, &prop)?;
    println!(
        "Appended signature from {} -> {} ({} signature(s) total)",
        opts.signer.key_id,
        out_path.display(),
        prop.envelope.signatures.len()
    );
    if let Some(ref raw_out) = opts.raw_envelope_out {
        atomic_write_json(raw_out, &prop.envelope)?;
        println!(
            "Wrote raw signed envelope ({} signature(s)) -> {}",
            prop.envelope.signatures.len(),
            raw_out.display()
        );
    }

    if opts.push {
        let server = synced
            .map(|s| s.origin)
            .ok_or_else(|| "--push requires --server https://your.server".to_string())?;
        let token = opts
            .token
            .filter(|t| !t.trim().is_empty())
            .ok_or_else(|| "--push requires --token or --token-env".to_string())?;
        let endpoint = format!("{server}/api/admin/client/proposal/apply");
        let body = serde_json::to_vec(&prop).map_err(|e| format!("serialize proposal: {e}"))?;
        let agent = trust_http_agent(120);
        let resp = agent
            .post(&endpoint)
            .header("Authorization", &format!("Bearer {}", token.trim()))
            .header("Content-Type", "application/json")
            .header("User-Agent", "packsync-srv-cli/2.0")
            .send(&body[..])
            .map_err(|e| format!("POST {endpoint}: {e}"))?;
        let status = resp.status().as_u16();
        if (300..400).contains(&status) {
            return Err(format!(
                "POST {endpoint} returned HTTP {status} redirect (refusing to redirect authenticated proposal push)"
            ));
        }
        let resp_body = resp
            .into_body()
            .with_config()
            .limit(MAX_METADATA_FETCH_BYTES)
            .read_to_string()
            .unwrap_or_default();
        if status != 200 {
            return Err(format!("POST {endpoint} failed (HTTP {status}): {resp_body}"));
        }
        println!("Pushed & committed proposal to {endpoint}: {resp_body}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_root(origin: &str, ver: u64, threshold: usize, signers: &[&HybridKeyPair], keys: &[&HybridKeyPair]) -> SignedEnvelope {
        let payload = RootPayload {
            schema: 1,
            version: ver,
            generated: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            origin: origin.to_string(),
            threshold,
            keys: keys.iter().map(|k| k.public_entry()).collect(),
        };
        let bytes = serde_json::to_vec_pretty(&payload).unwrap();
        sign_envelope(&bytes, CTX_ROOT, signers).unwrap()
    }

    #[test]
    fn full_root_chain_keyset_and_release_lifecycle() {
        let dir = tempfile::tempdir().unwrap();
        let origin = "https://packs.example.com";

        // 3 cold root keys + 3 operational keys
        let r1 = HybridKeyPair::generate(Some("r1".into())).unwrap();
        let r2 = HybridKeyPair::generate(Some("r2".into())).unwrap();
        let r3 = HybridKeyPair::generate(Some("r3".into())).unwrap();
        let r4 = HybridKeyPair::generate(Some("r4-new".into())).unwrap();

        let op1 = HybridKeyPair::generate(Some("op1".into())).unwrap();
        let op2 = HybridKeyPair::generate(Some("op2".into())).unwrap();
        let op3 = HybridKeyPair::generate(Some("op3".into())).unwrap();

        // 1. Commit Root v1 (2-of-3)
        let root1_env = make_root(origin, 1, 2, &[&r1, &r2], &[&r1, &r2, &r3]);
        let prop_r1 = ProposalFile {
            format: PROPOSAL_FORMAT.into(),
            kind: "root".into(),
            ctx: CTX_ROOT.into(),
            envelope: root1_env.clone(),
            core_jar_b64: None,
        };
        let pinned_path = dir.path().join("pinned-root.json");
        atomic_write_json(&pinned_path, &root1_env).unwrap();

        let data = dir.path().join("data");
        apply_client_proposal(&data, Some(&pinned_path), Some(origin), &prop_r1, false, "test").unwrap();

        // 2. Rotate Root v1 -> v2 (replace r3 with r4). Must fail with only old signers if new threshold not met!
        let bad_r2_env = make_root(origin, 2, 2, &[&r1, &r3], &[&r1, &r2, &r4]);
        let bad_prop = ProposalFile {
            format: PROPOSAL_FORMAT.into(),
            kind: "root".into(),
            ctx: CTX_ROOT.into(),
            envelope: bad_r2_env,
            core_jar_b64: None,
        };
        assert!(apply_client_proposal(&data, Some(&pinned_path), Some(origin), &bad_prop, false, "test").is_err());

        // Valid rotation signed by r1 + r2 (satisfies both old 2-of-3 and new 2-of-3)
        let good_r2_env = make_root(origin, 2, 2, &[&r1, &r2], &[&r1, &r2, &r4]);
        let prop_r2 = ProposalFile {
            format: PROPOSAL_FORMAT.into(),
            kind: "root".into(),
            ctx: CTX_ROOT.into(),
            envelope: good_r2_env,
            core_jar_b64: None,
        };
        apply_client_proposal(&data, Some(&pinned_path), Some(origin), &prop_r2, false, "test").unwrap();

        // 3. Commit keys.json rev 1 signed by v2 roots (r2 + r4)
        let ks_payload = OperationalKeysetPayload {
            schema: 1,
            revision: 1,
            origin: origin.into(),
            generated: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            expires: (Utc::now() + Duration::days(180)).to_rfc3339_opts(SecondsFormat::Secs, true),
            thresholds: RoleThresholds {
                client: 2,
                pack: 1,
                index: 1,
            },
            keys: [&op1, &op2, &op3]
                .iter()
                .map(|k| {
                    let e = k.public_entry();
                    OperationalKeyEntry {
                        key_id: e.key_id,
                        alg: e.alg,
                        label: e.label,
                        roles: vec!["client".into(), "pack".into(), "index".into()],
                        packs: Some(vec!["*".into()]),
                        principals: None,
                        ed25519: e.ed25519,
                        ml_dsa_87: e.ml_dsa_87,
                    }
                })
                .collect(),
        };
        let ks_env = sign_envelope(&serde_json::to_vec_pretty(&ks_payload).unwrap(), CTX_KEYS, &[&r2, &r4]).unwrap();
        let prop_ks = ProposalFile {
            format: PROPOSAL_FORMAT.into(),
            kind: "keys".into(),
            ctx: CTX_KEYS.into(),
            envelope: ks_env,
            core_jar_b64: None,
        };
        apply_client_proposal(&data, Some(&pinned_path), Some(origin), &prop_ks, false, "test").unwrap();

        // 4. Commit client release rev 1 signed by 2-of-3 operational client keys (op1 + op2)
        let core_bytes = b"fake-packsync-core-jar-content";
        let core_sha = hex::encode(Sha256::digest(core_bytes));
        let rel_payload = ClientReleasePayload {
            schema: 1,
            revision: 1,
            version: "2.2.0".into(),
            origin: origin.into(),
            generated: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            expires: (Utc::now() + Duration::days(180)).to_rfc3339_opts(SecondsFormat::Secs, true),
            min_java: 17,
            sha256: core_sha.clone(),
            size: core_bytes.len() as u64,
            url: format!("{origin}/files/{core_sha}"),
            notes: Some("Initial self-updating core".into()),
        };
        let mut rel_env = sign_envelope(&serde_json::to_vec_pretty(&rel_payload).unwrap(), CTX_CLIENT, &[&op1]).unwrap();
        // Single signature must fail threshold 2
        let prop_rel_1sig = ProposalFile {
            format: PROPOSAL_FORMAT.into(),
            kind: "client".into(),
            ctx: CTX_CLIENT.into(),
            envelope: rel_env.clone(),
            core_jar_b64: Some(B64.encode(core_bytes)),
        };
        let prev = preview_client_proposal(&data, Some(&pinned_path), Some(origin), &prop_rel_1sig, false).unwrap();
        assert!(!prev.ready_to_apply);
        assert_eq!(prev.missing_signatures, 1);

        // Co-sign with op2 -> succeeds
        append_signature(&mut rel_env, CTX_CLIENT, &op2).unwrap();
        let prop_rel_2sig = ProposalFile {
            format: PROPOSAL_FORMAT.into(),
            kind: "client".into(),
            ctx: CTX_CLIENT.into(),
            envelope: rel_env.clone(),
            core_jar_b64: Some(B64.encode(core_bytes)),
        };
        apply_client_proposal(&data, Some(&pinned_path), Some(origin), &prop_rel_2sig, false, "test").unwrap();

        // Rollback (same revision 1) must be rejected
        assert!(apply_client_proposal(&data, Some(&pinned_path), Some(origin), &prop_rel_2sig, false, "test").is_err());

        // On-disk verification must pass cleanly
        let errs = verify_client_trust_on_disk(&data, Some(&pinned_path), Some(origin), false);
        assert!(errs.is_empty(), "unexpected errors: {errs:?}");

        // GC live roots must include the client core blob
        let gc_roots = collect_client_release_blobs(&data);
        assert!(gc_roots.contains(&core_sha));

        // Corrupting the blob on disk must be caught by verify
        fs::write(data.join("blobs").join(&core_sha), b"tampered").unwrap();
        let errs2 = verify_client_trust_on_disk(&data, Some(&pinned_path), Some(origin), false);
        assert!(errs2.iter().any(|e| e.contains("CORRUPT client core blob")));
    }

    #[test]
    fn expired_keyset_rejected() {
        let origin = "https://packs.example.com";
        let r1 = HybridKeyPair::generate(Some("r1".into())).unwrap();
        let op1 = HybridKeyPair::generate(Some("op1".into())).unwrap();
        let root_env = make_root(origin, 1, 1, &[&r1], &[&r1]);
        let root = parse_pinned_root(&serde_json::to_string(&root_env).unwrap(), false).unwrap();

        let e = op1.public_entry();
        let expired_ks = OperationalKeysetPayload {
            schema: 1,
            revision: 1,
            origin: origin.into(),
            generated: (Utc::now() - Duration::days(200)).to_rfc3339_opts(SecondsFormat::Secs, true),
            expires: (Utc::now() - Duration::days(1)).to_rfc3339_opts(SecondsFormat::Secs, true),
            thresholds: RoleThresholds {
                client: 1,
                pack: 1,
                index: 1,
            },
            keys: vec![OperationalKeyEntry {
                key_id: e.key_id,
                alg: e.alg,
                label: e.label,
                roles: vec!["client".into(), "pack".into(), "index".into()],
                packs: None,
                principals: None,
                ed25519: e.ed25519,
                ml_dsa_87: e.ml_dsa_87,
            }],
        };
        let env = sign_envelope(&serde_json::to_vec(&expired_ks).unwrap(), CTX_KEYS, &[&r1]).unwrap();
        let err = verify_keyset_envelope(&env, &root, Some(origin), 1, true, false).err().unwrap();
        assert!(err.contains("expired"), "got: {err}");
    }

    #[test]
    fn operational_key_revocation_and_root_rotation_never_deadlock() {
        let dir = tempfile::tempdir().unwrap();
        let origin = "https://packs.example.com";
        let data = dir.path().join("data");

        let r1 = HybridKeyPair::generate(Some("r1".into())).unwrap();
        let r2 = HybridKeyPair::generate(Some("r2".into())).unwrap();
        let r3 = HybridKeyPair::generate(Some("r3".into())).unwrap();
        let r4 = HybridKeyPair::generate(Some("r4".into())).unwrap();
        let r5 = HybridKeyPair::generate(Some("r5".into())).unwrap();

        let op1 = HybridKeyPair::generate(Some("op1".into())).unwrap();
        let op2 = HybridKeyPair::generate(Some("op2".into())).unwrap();
        let op3 = HybridKeyPair::generate(Some("op3".into())).unwrap();
        let op4 = HybridKeyPair::generate(Some("op4".into())).unwrap();

        let root1_env = make_root(origin, 1, 2, &[&r1, &r2], &[&r1, &r2, &r3]);
        let pinned_path = dir.path().join("pinned-root.json");
        atomic_write_json(&pinned_path, &root1_env).unwrap();

        // Unpinned Root v1 in prod mode MUST be rejected
        let prop_r1 = ProposalFile {
            format: PROPOSAL_FORMAT.into(),
            kind: "root".into(),
            ctx: CTX_ROOT.into(),
            envelope: root1_env.clone(),
            core_jar_b64: None,
        };
        assert!(apply_client_proposal(&data, None, Some(origin), &prop_r1, false, "test").is_err());

        // With pinned root -> succeeds
        apply_client_proposal(&data, Some(&pinned_path), Some(origin), &prop_r1, false, "test").unwrap();

        let mk_entry = |k: &HybridKeyPair, roles: &[&str], packs: Option<Vec<String>>| {
            let e = k.public_entry();
            OperationalKeyEntry {
                key_id: e.key_id,
                alg: e.alg,
                label: e.label,
                roles: roles.iter().map(|r| r.to_string()).collect(),
                packs,
                principals: None,
                ed25519: e.ed25519,
                ml_dsa_87: e.ml_dsa_87,
            }
        };

        // Commit keys rev 1 (op1, op2, op3)
        let ks1 = OperationalKeysetPayload {
            schema: 1,
            revision: 1,
            origin: origin.into(),
            generated: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            expires: (Utc::now() + Duration::days(180)).to_rfc3339_opts(SecondsFormat::Secs, true),
            thresholds: RoleThresholds { client: 2, pack: 1, index: 1 },
            keys: vec![
                mk_entry(&op1, &["client", "pack", "index"], Some(vec!["pack-a".into()])),
                mk_entry(&op2, &["client", "pack"], Some(vec!["*".into()])),
                mk_entry(&op3, &["index"], None),
            ],
        };
        let ks1_env = sign_envelope(&serde_json::to_vec(&ks1).unwrap(), CTX_KEYS, &[&r1, &r2]).unwrap();
        apply_client_proposal(
            &data,
            Some(&pinned_path),
            Some(origin),
            &ProposalFile { format: PROPOSAL_FORMAT.into(), kind: "keys".into(), ctx: CTX_KEYS.into(), envelope: ks1_env, core_jar_b64: None },
            false,
            "test",
        ).unwrap();

        // Role & pack-scope enforcement on VerifiedKeyset
        let loaded_ks1 = load_verified_keyset_only(&data, Some(&pinned_path), Some(origin), true, false).unwrap().unwrap();
        let mf_a = sign_envelope(b"{\"schema\":2}", CTX_MANIFEST, &[&op1]).unwrap();
        assert!(loaded_ks1.verify_pack_manifest_envelope(&mf_a, "pack-a", None).is_ok());
        // op1 is restricted to pack-a -> MUST fail for pack-b!
        assert!(loaded_ks1.verify_pack_manifest_envelope(&mf_a, "pack-b", None).is_err());
        // op3 has ONLY index role -> MUST fail for pack manifest!
        let mf_op3 = sign_envelope(b"{\"schema\":2}", CTX_MANIFEST, &[&op3]).unwrap();
        assert!(loaded_ks1.verify_pack_manifest_envelope(&mf_op3, "pack-a", None).is_err());
        // op2 lacks index role -> MUST fail for index!
        let idx_op2 = sign_envelope(b"{\"schema\":2}", CTX_INDEX, &[&op2]).unwrap();
        assert!(loaded_ks1.verify_index_envelope(&idx_op2, None).is_err());

        // Commit client release rev 1 signed by op1 + op2
        let core1 = b"core-v1";
        let sha1 = hex::encode(Sha256::digest(core1));
        let rel1 = ClientReleasePayload {
            schema: 1, revision: 1, version: "1.0.0".into(), origin: origin.into(),
            generated: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            expires: (Utc::now() + Duration::days(180)).to_rfc3339_opts(SecondsFormat::Secs, true),
            min_java: 17, sha256: sha1.clone(), size: core1.len() as u64,
            url: format!("{origin}/files/{sha1}"), notes: None,
        };
        let rel1_env = sign_envelope(&serde_json::to_vec(&rel1).unwrap(), CTX_CLIENT, &[&op1, &op2]).unwrap();
        apply_client_proposal(
            &data,
            Some(&pinned_path),
            Some(origin),
            &ProposalFile { format: PROPOSAL_FORMAT.into(), kind: "client".into(), ctx: CTX_CLIENT.into(), envelope: rel1_env, core_jar_b64: Some(B64.encode(core1)) },
            false,
            "test",
        ).unwrap();

        // EMERGENCY REVOCATION: revoke BOTH op1 and op2 (who signed release rev 1!), replace with op3 + op4
        let ks2 = OperationalKeysetPayload {
            schema: 1, revision: 2, origin: origin.into(),
            generated: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            expires: (Utc::now() + Duration::days(180)).to_rfc3339_opts(SecondsFormat::Secs, true),
            thresholds: RoleThresholds { client: 2, pack: 1, index: 1 },
            keys: vec![
                mk_entry(&op3, &["client", "pack", "index"], None),
                mk_entry(&op4, &["client", "pack", "index"], None),
            ],
        };
        let ks2_env = sign_envelope(&serde_json::to_vec(&ks2).unwrap(), CTX_KEYS, &[&r1, &r2]).unwrap();
        apply_client_proposal(
            &data,
            Some(&pinned_path),
            Some(origin),
            &ProposalFile { format: PROPOSAL_FORMAT.into(), kind: "keys".into(), ctx: CTX_KEYS.into(), envelope: ks2_env, core_jar_b64: None },
            false,
            "test",
        ).unwrap();

        // load_verified_keyset_only MUST SUCCEED immediately (no deadlock on stale release rev 1!)
        let loaded_ks2 = load_verified_keyset_only(&data, Some(&pinned_path), Some(origin), true, false).unwrap().unwrap();
        assert_eq!(loaded_ks2.payload.revision, 2);
        assert!(loaded_ks2.verify_pack_manifest_envelope(&mf_a, "pack-a", None).is_err());

        // Uploading replacement release rev 2 MUST SUCCEED (no deadlock!) and rev 1 rollback MUST FAIL
        let rel2 = ClientReleasePayload {
            schema: 1, revision: 2, version: "1.0.1".into(), origin: origin.into(),
            generated: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            expires: (Utc::now() + Duration::days(180)).to_rfc3339_opts(SecondsFormat::Secs, true),
            min_java: 17, sha256: sha1.clone(), size: core1.len() as u64,
            url: format!("{origin}/files/{sha1}"), notes: None,
        };
        let rel2_env = sign_envelope(&serde_json::to_vec(&rel2).unwrap(), CTX_CLIENT, &[&op3, &op4]).unwrap();
        apply_client_proposal(
            &data,
            Some(&pinned_path),
            Some(origin),
            &ProposalFile { format: PROPOSAL_FORMAT.into(), kind: "client".into(), ctx: CTX_CLIENT.into(), envelope: rel2_env, core_jar_b64: None },
            false,
            "test",
        ).unwrap();

        // EMERGENCY ROOT ROTATION: replace r1 and r2 with r4 and r5 (so keys.json rev 2 signed by r1+r2 no longer verifies under Root v2!)
        let root2_env = make_root(origin, 2, 2, &[&r1, &r2, &r4, &r5], &[&r3, &r4, &r5]);
        apply_client_proposal(
            &data,
            Some(&pinned_path),
            Some(origin),
            &ProposalFile { format: PROPOSAL_FORMAT.into(), kind: "root".into(), ctx: CTX_ROOT.into(), envelope: root2_env, core_jar_b64: None },
            false,
            "test",
        ).unwrap();

        // Committing keys rev 3 signed by new Root v2 (r4 + r5) MUST SUCCEED (no deadlock!)
        let mut ks3 = ks2.clone();
        ks3.revision = 3;
        let ks3_env = sign_envelope(&serde_json::to_vec(&ks3).unwrap(), CTX_KEYS, &[&r4, &r5]).unwrap();
        apply_client_proposal(
            &data,
            Some(&pinned_path),
            Some(origin),
            &ProposalFile { format: PROPOSAL_FORMAT.into(), kind: "keys".into(), ctx: CTX_KEYS.into(), envelope: ks3_env, core_jar_b64: None },
            false,
            "test",
        ).unwrap();
        assert!(verify_client_trust_on_disk(&data, Some(&pinned_path), Some(origin), false).is_empty());
    }

    #[test]
    fn preview_rejects_excessive_signatures() {
        let dir = tempfile::tempdir().unwrap();
        let origin = "https://packs.example.com";
        let r1 = HybridKeyPair::generate(Some("r1".into())).unwrap();
        let mut root1_env = make_root(origin, 1, 1, &[&r1], &[&r1]);
        root1_env.signatures = vec![root1_env.signatures[0].clone(); MAX_SIGNATURES_PER_ENVELOPE + 1];
        let prop = ProposalFile {
            format: PROPOSAL_FORMAT.into(),
            kind: "root".into(),
            ctx: CTX_ROOT.into(),
            envelope: root1_env,
            core_jar_b64: None,
        };
        let err = preview_client_proposal(&dir.path().join("data"), None, Some(origin), &prop, false).unwrap_err();
        assert!(err.contains("too many signatures"), "got: {err}");
    }

    #[test]
    fn signed_principals_enforced_and_expired_keyset_blocks_client_release() {
        let dir = tempfile::tempdir().unwrap();
        let origin = "https://packs.example.com";
        let data = dir.path().join("data");

        let r1 = HybridKeyPair::generate(Some("r1".into())).unwrap();
        let op1 = HybridKeyPair::generate(Some("op1".into())).unwrap();
        let op2 = HybridKeyPair::generate(Some("op2".into())).unwrap();
        let op1_new = HybridKeyPair::generate(Some("op1-new".into())).unwrap();

        let root_env = make_root(origin, 1, 1, &[&r1], &[&r1]);
        let pinned_path = dir.path().join("pinned-root.json");
        atomic_write_json(&pinned_path, &root_env).unwrap();

        // Preview unpinned Root v1 in prod mode must report ready_to_apply=false (matching apply)
        let prop_r1 = ProposalFile {
            format: PROPOSAL_FORMAT.into(),
            kind: "root".into(),
            ctx: CTX_ROOT.into(),
            envelope: root_env.clone(),
            core_jar_b64: None,
        };
        let prev_unpinned = preview_client_proposal(&data, None, Some(origin), &prop_r1, false).unwrap();
        assert!(!prev_unpinned.ready_to_apply);
        assert!(prev_unpinned.validation_error.as_deref().unwrap_or("").contains("PACKSYNC_ROOT_KEYS"));

        // Apply with pinned root
        apply_client_proposal(&data, Some(&pinned_path), Some(origin), &prop_r1, false, "test").unwrap();

        // Build keyset with signed `principals` (including dual-key transition for sub:alice)
        let mk_entry = |k: &HybridKeyPair, principals: Option<Vec<String>>| {
            let e = k.public_entry();
            OperationalKeyEntry {
                key_id: e.key_id,
                alg: e.alg,
                label: e.label,
                roles: vec!["client".into(), "pack".into(), "index".into()],
                packs: Some(vec!["*".into()]),
                principals,
                ed25519: e.ed25519,
                ml_dsa_87: e.ml_dsa_87,
            }
        };
        let ks_payload = OperationalKeysetPayload {
            schema: 1,
            revision: 1,
            origin: origin.into(),
            generated: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            expires: (Utc::now() + Duration::days(30)).to_rfc3339_opts(SecondsFormat::Secs, true),
            thresholds: RoleThresholds { client: 1, pack: 1, index: 1 },
            keys: vec![
                mk_entry(&op1, Some(vec!["sub:alice-sub-1".into()])),
                mk_entry(&op1_new, Some(vec!["sub:alice-sub-1".into()])),
                mk_entry(&op2, Some(vec!["sub:bob-sub-2".into()])),
            ],
        };
        let ks_env = sign_envelope(&serde_json::to_vec(&ks_payload).unwrap(), CTX_KEYS, &[&r1]).unwrap();
        apply_client_proposal(
            &data,
            Some(&pinned_path),
            Some(origin),
            &ProposalFile { format: PROPOSAL_FORMAT.into(), kind: "keys".into(), ctx: CTX_KEYS.into(), envelope: ks_env, core_jar_b64: None },
            false,
            "test",
        ).unwrap();

        let loaded = load_verified_keyset_only(&data, Some(&pinned_path), Some(origin), true, false)
            .unwrap()
            .unwrap();
        assert!(loaded.has_signed_principals());

        let alice = crate::oidc::AuthIdentity {
            sid: None,
            sub: Some("alice-sub-1".into()),
            user: "alice".into(),
            email: None,
            groups: vec!["maintainers".into()],
            csrf_token: None,
            via_cli_token: false,
            cli_scope: None,
        };
        let unbound = crate::oidc::AuthIdentity {
            sid: None,
            sub: Some("eve-sub-9".into()),
            user: "eve".into(),
            email: None,
            groups: vec!["maintainers".into()],
            csrf_token: None,
            via_cli_token: false,
            cli_scope: None,
        };
        let alice_keys = loaded.required_keys_for_identity(&alice).unwrap().unwrap();
        assert_eq!(alice_keys.len(), 2);
        assert!(alice_keys.contains(&op1.key_id));
        assert!(alice_keys.contains(&op1_new.key_id));
        assert!(loaded.required_keys_for_identity(&unbound).is_err());

        // Alice can verify manifests signed by either her old or new transition key, but NOT Bob's key
        let mf_old = sign_envelope(b"{}", CTX_MANIFEST, &[&op1]).unwrap();
        let mf_new = sign_envelope(b"{}", CTX_MANIFEST, &[&op1_new]).unwrap();
        let mf_bob = sign_envelope(b"{}", CTX_MANIFEST, &[&op2]).unwrap();
        assert!(loaded.verify_pack_manifest_envelope(&mf_old, "my-pack", Some(&alice_keys)).is_ok());
        assert!(loaded.verify_pack_manifest_envelope(&mf_new, "my-pack", Some(&alice_keys)).is_ok());
        assert!(loaded.verify_pack_manifest_envelope(&mf_bob, "my-pack", Some(&alice_keys)).is_err());

        // Write an expired keys.json (1 hour in the past — tests both 24h blind-spot fix and release rejection)
        let mut exp_ks = ks_payload.clone();
        exp_ks.revision = 2;
        exp_ks.expires = (Utc::now() - Duration::hours(1)).to_rfc3339_opts(SecondsFormat::Secs, true);
        let exp_ks_env = sign_envelope(&serde_json::to_vec(&exp_ks).unwrap(), CTX_KEYS, &[&r1]).unwrap();
        atomic_write_json(&keys_path(&data), &exp_ks_env).unwrap();

        // Status JSON must report expired=true even when expired only 1 hour ago
        let status = build_client_status_json(&data, Some(&pinned_path), Some(origin), false);
        assert_eq!(status["keys"]["expired"], json!(true));
        assert_eq!(status["keys"]["expiry_warning"], json!(true));

        // Client release proposal signed under expired keys.json MUST be rejected by both preview and apply
        let core_bytes = b"core-jar-under-expired-keys";
        let core_sha = hex::encode(Sha256::digest(core_bytes));
        let rel_payload = ClientReleasePayload {
            schema: 1,
            revision: 1,
            version: "2.2.1".into(),
            origin: origin.into(),
            generated: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            expires: (Utc::now() + Duration::days(30)).to_rfc3339_opts(SecondsFormat::Secs, true),
            min_java: 17,
            sha256: core_sha.clone(),
            size: core_bytes.len() as u64,
            url: format!("{origin}/files/{core_sha}"),
            notes: None,
        };
        let rel_env = sign_envelope(&serde_json::to_vec(&rel_payload).unwrap(), CTX_CLIENT, &[&op1]).unwrap();
        let rel_prop = ProposalFile {
            format: PROPOSAL_FORMAT.into(),
            kind: "client".into(),
            ctx: CTX_CLIENT.into(),
            envelope: rel_env,
            core_jar_b64: Some(B64.encode(core_bytes)),
        };
        let prev_rel = preview_client_proposal(&data, Some(&pinned_path), Some(origin), &rel_prop, false).unwrap();
        assert!(!prev_rel.ready_to_apply);
        assert!(prev_rel.validation_error.as_deref().unwrap_or("").contains("expired"));
        let err = apply_client_proposal(&data, Some(&pinned_path), Some(origin), &rel_prop, false, "test").unwrap_err();
        assert!(err.contains("expired"), "got: {err}");
    }

    #[test]
    fn preview_blocks_path_traversal_sha256_oracle() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path();
        let origin = "https://packs.example.com";
        let r1 = HybridKeyPair::generate(Some("r1".into())).unwrap();
        let r2 = HybridKeyPair::generate(Some("r2".into())).unwrap();
        let op1 = HybridKeyPair::generate(Some("op1".into())).unwrap();
        let op2 = HybridKeyPair::generate(Some("op2".into())).unwrap();

        let root_env = make_root(origin, 1, 2, &[&r1, &r2], &[&r1, &r2]);
        let pinned_path = data.join("pinned-root.json");
        atomic_write_json(&pinned_path, &root_env).unwrap();
        apply_client_proposal(
            data,
            Some(&pinned_path),
            Some(origin),
            &ProposalFile {
                format: PROPOSAL_FORMAT.into(),
                kind: "root".into(),
                ctx: CTX_ROOT.into(),
                envelope: root_env,
                core_jar_b64: None,
            },
            false,
            "alice",
        )
        .unwrap();

        let keys_payload = OperationalKeysetPayload {
            schema: 1,
            revision: 1,
            origin: origin.into(),
            generated: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            expires: (Utc::now() + Duration::days(30)).to_rfc3339_opts(SecondsFormat::Secs, true),
            thresholds: RoleThresholds { client: 2, pack: 1, index: 1 },
            keys: vec![
                OperationalKeyEntry {
                    key_id: op1.key_id.clone(),
                    alg: "ed25519+ml-dsa-87".into(),
                    label: op1.label.clone(),
                    roles: vec!["client".into(), "pack".into(), "index".into()],
                    packs: None,
                    principals: None,
                    ed25519: op1.public_entry().ed25519,
                    ml_dsa_87: op1.public_entry().ml_dsa_87,
                },
                OperationalKeyEntry {
                    key_id: op2.key_id.clone(),
                    alg: "ed25519+ml-dsa-87".into(),
                    label: op2.label.clone(),
                    roles: vec!["client".into(), "pack".into(), "index".into()],
                    packs: None,
                    principals: None,
                    ed25519: op2.public_entry().ed25519,
                    ml_dsa_87: op2.public_entry().ml_dsa_87,
                },
            ],
        };
        let keys_env = sign_envelope(&serde_json::to_vec(&keys_payload).unwrap(), CTX_KEYS, &[&r1, &r2]).unwrap();
        apply_client_proposal(
            data,
            Some(&pinned_path),
            Some(origin),
            &ProposalFile {
                format: PROPOSAL_FORMAT.into(),
                kind: "keys".into(),
                ctx: CTX_KEYS.into(),
                envelope: keys_env,
                core_jar_b64: None,
            },
            false,
            "alice",
        )
        .unwrap();

        // Create a real file outside blobs/ and probe it via unsigned client proposal with path traversal sha256
        let secret_probe = data.join("secret.txt");
        fs::write(&secret_probe, b"top-secret").unwrap();
        let evil_rel = ClientReleasePayload {
            schema: 1,
            revision: 1,
            version: "2.2.0".into(),
            origin: origin.into(),
            generated: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            expires: (Utc::now() + Duration::days(30)).to_rfc3339_opts(SecondsFormat::Secs, true),
            min_java: 17,
            sha256: "../secret.txt".into(),
            size: 10,
            url: format!("{origin}/files/{}", "a".repeat(64)),
            notes: None,
        };
        let evil_env = SignedEnvelope {
            format: ENVELOPE_FORMAT.into(),
            payload_b64: B64.encode(serde_json::to_vec(&evil_rel).unwrap()),
            signatures: Vec::new(),
        };
        let prev = preview_client_proposal(
            data,
            Some(&pinned_path),
            Some(origin),
            &ProposalFile {
                format: PROPOSAL_FORMAT.into(),
                kind: "client".into(),
                ctx: CTX_CLIENT.into(),
                envelope: evil_env,
                core_jar_b64: None,
            },
            false,
        )
        .unwrap();
        assert!(!prev.ready_to_apply);
        assert_eq!(prev.summary["blob_ready"], json!(false), "must never leak existence of files outside blobs/");
    }

    #[test]
    fn root_init_and_cosign_raw_out_produces_valid_threshold_anchor_and_rejects_expired() {
        let dir = tempfile::tempdir().unwrap();
        let origin = "https://packs.example.com";
        let r1 = HybridKeyPair::generate(Some("r1".into())).unwrap();
        let r2 = HybridKeyPair::generate(Some("r2".into())).unwrap();
        let r3 = HybridKeyPair::generate(Some("r3".into())).unwrap();
        let r2_pub = dir.path().join("r2.pub.json");
        let r3_pub = dir.path().join("r3.pub.json");
        atomic_write_json(&r2_pub, &r2.public_entry()).unwrap();
        atomic_write_json(&r3_pub, &r3.public_entry()).unwrap();

        let prop_path = dir.path().join("root-v1.psproposal");
        let raw_anchor = dir.path().join("packsync-root.json");
        run_root_init(RootInitOptions {
            origin: origin.into(),
            threshold: 2,
            pub_files: vec![r2_pub, r3_pub],
            signers: vec![&r1],
            out: prop_path.clone(),
            raw_envelope_out: Some(raw_anchor.clone()),
            insecure_dev: false,
        })
        .unwrap();
        // Before co-signing, raw_anchor only has 1/2 signatures and must fail pinned root verification
        assert!(load_pinned_root_file(&raw_anchor, false).is_err());

        // Co-sign with r2 and --raw-out to export the 2-of-3 signed packsync-root.json
        run_cosign(CosignOptions {
            input: prop_path.clone(),
            out: None,
            raw_envelope_out: Some(raw_anchor.clone()),
            signer: &r2,
            push: false,
            server: None,
            root_keys: None,
            trust_cache: None,
            trust_on_first_use: false,
            token: None,
            yes: true,
            insecure_dev: false,
        })
        .unwrap();
        let verified_anchor = load_pinned_root_file(&raw_anchor, false).unwrap();
        assert_eq!(verified_anchor.payload.version, 1);
        assert_eq!(verified_anchor.envelope.signatures.len(), 2);

        // Cosign must refuse already-expired keyset proposals
        let op1 = HybridKeyPair::generate(Some("op1".into())).unwrap();
        let expired_ks = OperationalKeysetPayload {
            schema: 1,
            revision: 1,
            origin: origin.into(),
            generated: (Utc::now() - Duration::days(10)).to_rfc3339_opts(SecondsFormat::Secs, true),
            expires: (Utc::now() - Duration::days(1)).to_rfc3339_opts(SecondsFormat::Secs, true),
            thresholds: RoleThresholds { client: 1, pack: 1, index: 1 },
            keys: vec![OperationalKeyEntry {
                key_id: op1.key_id.clone(),
                alg: "ed25519+ml-dsa-87".into(),
                label: op1.label.clone(),
                roles: vec!["client".into(), "pack".into(), "index".into()],
                packs: None,
                principals: None,
                ed25519: op1.public_entry().ed25519,
                ml_dsa_87: op1.public_entry().ml_dsa_87,
            }],
        };
        let expired_env = sign_envelope(&serde_json::to_vec(&expired_ks).unwrap(), CTX_KEYS, &[&r1]).unwrap();
        let exp_prop = dir.path().join("expired-keys.psproposal");
        atomic_write_json(
            &exp_prop,
            &ProposalFile {
                format: PROPOSAL_FORMAT.into(),
                kind: "keys".into(),
                ctx: CTX_KEYS.into(),
                envelope: expired_env,
                core_jar_b64: None,
            },
        )
        .unwrap();
        let err = run_cosign(CosignOptions {
            input: exp_prop,
            out: None,
            raw_envelope_out: None,
            signer: &r2,
            push: false,
            server: None,
            root_keys: None,
            trust_cache: None,
            trust_on_first_use: false,
            token: None,
            yes: true,
            insecure_dev: false,
        })
        .unwrap_err();
        assert!(err.contains("expired"), "got: {err}");
    }

    #[test]
    fn keyset_propose_preserves_existing_roles_and_packs_when_omitted() {
        let dir = tempfile::tempdir().unwrap();
        let origin = "https://packs.example.com";
        let r1 = HybridKeyPair::generate(Some("r1".into())).unwrap();
        let op_scoped = HybridKeyPair::generate(Some("side-op".into())).unwrap();
        let op_admin = HybridKeyPair::generate(Some("admin-op".into())).unwrap();

        let op_scoped_pub = dir.path().join("side-op.pub.json");
        atomic_write_json(&op_scoped_pub, &op_scoped.public_entry()).unwrap();

        let cur_ks = OperationalKeysetPayload {
            schema: 1,
            revision: 3,
            origin: origin.into(),
            generated: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            expires: (Utc::now() + Duration::days(90)).to_rfc3339_opts(SecondsFormat::Secs, true),
            thresholds: RoleThresholds { client: 1, pack: 1, index: 1 },
            keys: vec![
                OperationalKeyEntry {
                    key_id: op_scoped.key_id.clone(),
                    alg: "ed25519+ml-dsa-87".into(),
                    label: op_scoped.label.clone(),
                    roles: vec!["pack".into()],
                    packs: Some(vec!["side-pack".into()]),
                    principals: None,
                    ed25519: op_scoped.public_entry().ed25519,
                    ml_dsa_87: op_scoped.public_entry().ml_dsa_87,
                },
                OperationalKeyEntry {
                    key_id: op_admin.key_id.clone(),
                    alg: "ed25519+ml-dsa-87".into(),
                    label: op_admin.label.clone(),
                    roles: vec!["client".into(), "pack".into(), "index".into()],
                    packs: Some(vec!["*".into()]),
                    principals: Some(vec!["sub:admin-sub".into()]),
                    ed25519: op_admin.public_entry().ed25519,
                    ml_dsa_87: op_admin.public_entry().ml_dsa_87,
                },
            ],
        };
        let cur_path = dir.path().join("current-keys.json");
        let cur_env = sign_envelope(&serde_json::to_vec_pretty(&cur_ks).unwrap(), CTX_KEYS, &[&r1]).unwrap();
        atomic_write_json(&cur_path, &cur_env).unwrap();

        // Update op_scoped ONLY to bind --principal, omitting --roles and --packs:
        // must NOT silently escalate to client/index or wildcard "*" packs!
        let out_prop = dir.path().join("keys-rev4.psproposal");
        run_keyset_propose(KeysetProposeOptions {
            server: None,
            origin: None,
            current_keys: Some(cur_path),
            root_keys: None,
            trust_cache: None,
            trust_on_first_use: false,
            add_pubs: vec![op_scoped_pub],
            roles: None,
            packs: None,
            principals: Some(vec!["sub:side-sub".into()]),
            allow_non_sub_principals: false,
            revoke: vec![],
            revision_override: None,
            client_threshold: None,
            pack_threshold: None,
            index_threshold: None,
            expires_days: 90,
            signers: vec![&r1],
            out: out_prop.clone(),
            insecure_dev: false,
        })
        .unwrap();

        let prop: ProposalFile = serde_json::from_str(&fs::read_to_string(&out_prop).unwrap()).unwrap();
        let bytes = B64.decode(&prop.envelope.payload_b64).unwrap();
        let next: OperationalKeysetPayload = serde_json::from_slice(&bytes).unwrap();
        let updated = next.keys.iter().find(|k| k.key_id == op_scoped.key_id).unwrap();
        assert_eq!(updated.roles, vec!["pack".to_string()]);
        assert_eq!(updated.packs, Some(vec!["side-pack".to_string()]));
        assert_eq!(updated.principals, Some(vec!["sub:side-sub".to_string()]));
    }

    #[test]
    fn unverified_remote_huge_revision_does_not_dos_cosign_or_poison_propose() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::thread;

        let dir = tempfile::tempdir().unwrap();
        let r1 = HybridKeyPair::generate(Some("r1".into())).unwrap();
        let r2 = HybridKeyPair::generate(Some("r2".into())).unwrap();
        let attacker = HybridKeyPair::generate(Some("attacker".into())).unwrap();
        let op1 = HybridKeyPair::generate(Some("op1".into())).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let origin = format!("http://127.0.0.1:{port}");

        let root1_env = make_root(&origin, 1, 2, &[&r1, &r2], &[&r1, &r2]);
        let pinned_path = dir.path().join("pinned-root.json");
        atomic_write_json(&pinned_path, &root1_env).unwrap();

        // Serve forged /client/keys.json with u64::MAX revision signed by attacker (invalid signature!)
        let forged_ks = OperationalKeysetPayload {
            schema: 1,
            revision: u64::MAX,
            origin: origin.clone(),
            generated: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            expires: (Utc::now() + Duration::days(30)).to_rfc3339_opts(SecondsFormat::Secs, true),
            thresholds: RoleThresholds { client: 1, pack: 1, index: 1 },
            keys: vec![OperationalKeyEntry {
                key_id: attacker.key_id.clone(),
                alg: "ed25519+ml-dsa-87".into(),
                label: None,
                roles: vec!["client".into(), "pack".into(), "index".into()],
                packs: None,
                principals: None,
                ed25519: attacker.public_entry().ed25519,
                ml_dsa_87: attacker.public_entry().ml_dsa_87,
            }],
        };
        let forged_env = sign_envelope(&serde_json::to_vec(&forged_ks).unwrap(), CTX_KEYS, &[&attacker]).unwrap();
        let forged_body = serde_json::to_string(&forged_env).unwrap();

        let srv = thread::spawn(move || {
            for _ in 0..8 {
                let Ok((mut stream, _)) = listener.accept() else { break };
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req.split_whitespace().nth(1).unwrap_or("/");
                let resp = if path == "/client/keys.json" {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        forged_body.len(),
                        forged_body
                    )
                } else {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                };
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let cache = dir.path().join("trust-cache");
        // Seed local trust cache with Root v1 (even while remote /client/root/1.json returns 404)
        let synced = sync_remote_trust(&TrustSyncOptions {
            server_origin: origin.clone(),
            root_keys: Some(pinned_path.clone()),
            trust_cache: Some(cache.clone()),
            trust_on_first_use: false,
            interactive: false,
            insecure_dev: true,
        })
        .unwrap();
        assert!(synced.keyset_error.is_some());
        assert_eq!(synced.remote_keyset_revision, 0, "unverified forged revision must NOT pollute remote_keyset_revision");

        // Build legitimate rev 1 keys.json proposal and cosign against --server (must NOT be DoS'd by u64::MAX forged response!)
        let legit_ks = OperationalKeysetPayload {
            schema: 1,
            revision: 1,
            origin: origin.clone(),
            generated: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            expires: (Utc::now() + Duration::days(180)).to_rfc3339_opts(SecondsFormat::Secs, true),
            thresholds: RoleThresholds { client: 1, pack: 1, index: 1 },
            keys: vec![OperationalKeyEntry {
                key_id: op1.key_id.clone(),
                alg: "ed25519+ml-dsa-87".into(),
                label: op1.label.clone(),
                roles: vec!["client".into(), "pack".into(), "index".into()],
                packs: None,
                principals: None,
                ed25519: op1.public_entry().ed25519,
                ml_dsa_87: op1.public_entry().ml_dsa_87,
            }],
        };
        let ks_prop = dir.path().join("legit-keys.psproposal");
        atomic_write_json(
            &ks_prop,
            &ProposalFile {
                format: PROPOSAL_FORMAT.into(),
                kind: "keys".into(),
                ctx: CTX_KEYS.into(),
                envelope: sign_envelope(&serde_json::to_vec_pretty(&legit_ks).unwrap(), CTX_KEYS, &[&r1]).unwrap(),
                core_jar_b64: None,
            },
        )
        .unwrap();
        run_cosign(CosignOptions {
            input: ks_prop,
            out: None,
            raw_envelope_out: None,
            signer: &r2,
            push: false,
            server: Some(origin.clone()),
            root_keys: Some(pinned_path.clone()),
            trust_cache: Some(cache.clone()),
            trust_on_first_use: false,
            token: None,
            yes: true,
            insecure_dev: true,
        })
        .unwrap();

        // Also verify pre-seeded Root v1 cache allows cosigning Root v1 proposal while remote /client/root/1.json is 404
        let r1_prop = dir.path().join("root-v1.psproposal");
        let r1_only_env = make_root(&origin, 1, 2, &[&r1], &[&r1, &r2]);
        atomic_write_json(
            &r1_prop,
            &ProposalFile {
                format: PROPOSAL_FORMAT.into(),
                kind: "root".into(),
                ctx: CTX_ROOT.into(),
                envelope: r1_only_env,
                core_jar_b64: None,
            },
        )
        .unwrap();
        run_cosign(CosignOptions {
            input: r1_prop,
            out: None,
            raw_envelope_out: None,
            signer: &r2,
            push: false,
            server: Some(origin.clone()),
            root_keys: Some(pinned_path),
            trust_cache: Some(cache),
            trust_on_first_use: false,
            token: None,
            yes: true,
            insecure_dev: true,
        })
        .unwrap();

        drop(srv);
    }

    #[test]
    fn keyset_propose_rejects_non_sub_principal_unless_explicitly_allowed() {
        let dir = tempfile::tempdir().unwrap();
        let r1 = HybridKeyPair::generate(Some("r1".into())).unwrap();
        let op = HybridKeyPair::generate(Some("op".into())).unwrap();
        let op_pub = dir.path().join("op.pub.json");
        atomic_write_json(&op_pub, &op.public_entry()).unwrap();

        let err = run_keyset_propose(KeysetProposeOptions {
            server: None,
            origin: Some("https://packs.example.com".into()),
            current_keys: None,
            root_keys: None,
            trust_cache: None,
            trust_on_first_use: false,
            add_pubs: vec![op_pub.clone()],
            roles: Some(vec!["client".into(), "pack".into(), "index".into()]),
            packs: None,
            principals: Some(vec!["user:alice".into()]),
            allow_non_sub_principals: false,
            revoke: vec![],
            revision_override: Some(1),
            client_threshold: Some(1),
            pack_threshold: Some(1),
            index_threshold: Some(1),
            expires_days: 90,
            signers: vec![&r1],
            out: dir.path().join("out1.psproposal"),
            insecure_dev: false,
        })
        .unwrap_err();
        assert!(err.contains("refusing non-'sub:' principal"), "got: {err}");

        run_keyset_propose(KeysetProposeOptions {
            server: None,
            origin: Some("https://packs.example.com".into()),
            current_keys: None,
            root_keys: None,
            trust_cache: None,
            trust_on_first_use: false,
            add_pubs: vec![op_pub],
            roles: Some(vec!["client".into(), "pack".into(), "index".into()]),
            packs: None,
            principals: Some(vec!["user:alice".into()]),
            allow_non_sub_principals: true,
            revoke: vec![],
            revision_override: Some(1),
            client_threshold: Some(1),
            pack_threshold: Some(1),
            index_threshold: Some(1),
            expires_days: 90,
            signers: vec![&r1],
            out: dir.path().join("out2.psproposal"),
            insecure_dev: false,
        })
        .unwrap();
    }

    #[test]
    fn verify_index_pack_scope_blocks_cross_pack_and_installer_mutations() {
        let r1 = HybridKeyPair::generate(Some("r1".into())).unwrap();
        let scoped = HybridKeyPair::generate(Some("scoped".into())).unwrap();
        let global = HybridKeyPair::generate(Some("global".into())).unwrap();
        let origin = "https://packs.example.com";
        let root_payload = RootPayload {
            schema: 1,
            version: 1,
            generated: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            origin: origin.into(),
            threshold: 1,
            keys: vec![r1.public_entry()],
        };
        let root_env = sign_envelope(&serde_json::to_vec(&root_payload).unwrap(), CTX_ROOT, &[&r1]).unwrap();
        let vroot = parse_pinned_root(&serde_json::to_string(&root_env).unwrap(), false).unwrap();

        let ks_payload = OperationalKeysetPayload {
            schema: 1,
            revision: 1,
            origin: origin.into(),
            generated: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            expires: (Utc::now() + Duration::days(90)).to_rfc3339_opts(SecondsFormat::Secs, true),
            thresholds: RoleThresholds { client: 1, pack: 1, index: 1 },
            keys: vec![
                OperationalKeyEntry {
                    key_id: scoped.key_id.clone(),
                    alg: "ed25519+ml-dsa-87".into(),
                    label: scoped.label.clone(),
                    roles: vec!["pack".into(), "index".into()],
                    packs: Some(vec!["pack-a".into()]),
                    principals: None,
                    ed25519: scoped.public_entry().ed25519,
                    ml_dsa_87: scoped.public_entry().ml_dsa_87,
                },
                OperationalKeyEntry {
                    key_id: global.key_id.clone(),
                    alg: "ed25519+ml-dsa-87".into(),
                    label: global.label.clone(),
                    roles: vec!["client".into(), "pack".into(), "index".into()],
                    packs: Some(vec!["*".into()]),
                    principals: None,
                    ed25519: global.public_entry().ed25519,
                    ml_dsa_87: global.public_entry().ml_dsa_87,
                },
            ],
        };
        let ks_env = sign_envelope(&serde_json::to_vec(&ks_payload).unwrap(), CTX_KEYS, &[&r1]).unwrap();
        let vks = verify_keyset_envelope(&ks_env, &vroot, Some(origin), 1, true, false).unwrap();

        let only_a: BTreeSet<String> = ["pack-a".to_string()].into_iter().collect();
        let only_b: BTreeSet<String> = ["pack-b".to_string()].into_iter().collect();
        assert!(vks.verify_index_pack_scope(&[scoped.key_id.clone()], &only_a, false).is_ok());
        let err_b = vks.verify_index_pack_scope(&[scoped.key_id.clone()], &only_b, false).unwrap_err();
        assert!(err_b.contains("pack-b"), "got: {err_b}");
        let err_inst = vks.verify_index_pack_scope(&[scoped.key_id.clone()], &only_a, true).unwrap_err();
        assert!(err_inst.contains("installer"), "got: {err_inst}");
        assert!(vks.verify_index_pack_scope(&[global.key_id.clone()], &only_b, true).is_ok());
    }

    #[test]
    fn client_proposal_promotes_staged_draft_blob() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let r1 = HybridKeyPair::generate(Some("r1".into())).unwrap();
        let op = HybridKeyPair::generate(Some("op".into())).unwrap();
        let origin = "https://packs.example.com";

        let root_payload = RootPayload {
            schema: 1,
            version: 1,
            generated: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            origin: origin.into(),
            threshold: 1,
            keys: vec![r1.public_entry()],
        };
        let root_env = sign_envelope(&serde_json::to_vec(&root_payload).unwrap(), CTX_ROOT, &[&r1]).unwrap();
        let pinned = dir.path().join("packsync-root.json");
        atomic_write_json(&pinned, &root_env).unwrap();
        apply_client_proposal(
            &data_dir,
            Some(&pinned),
            Some(origin),
            &ProposalFile {
                format: PROPOSAL_FORMAT.into(),
                kind: "root".into(),
                ctx: CTX_ROOT.into(),
                envelope: root_env,
                core_jar_b64: None,
            },
            false,
            "alice",
        )
        .unwrap();

        let ks_payload = OperationalKeysetPayload {
            schema: 1,
            revision: 1,
            origin: origin.into(),
            generated: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            expires: (Utc::now() + Duration::days(90)).to_rfc3339_opts(SecondsFormat::Secs, true),
            thresholds: RoleThresholds { client: 1, pack: 1, index: 1 },
            keys: vec![OperationalKeyEntry {
                key_id: op.key_id.clone(),
                alg: "ed25519+ml-dsa-87".into(),
                label: op.label.clone(),
                roles: vec!["client".into(), "pack".into(), "index".into()],
                packs: Some(vec!["*".into()]),
                principals: None,
                ed25519: op.public_entry().ed25519,
                ml_dsa_87: op.public_entry().ml_dsa_87,
            }],
        };
        let ks_env = sign_envelope(&serde_json::to_vec(&ks_payload).unwrap(), CTX_KEYS, &[&r1]).unwrap();
        apply_client_proposal(
            &data_dir,
            Some(&pinned),
            Some(origin),
            &ProposalFile {
                format: PROPOSAL_FORMAT.into(),
                kind: "keys".into(),
                ctx: CTX_KEYS.into(),
                envelope: ks_env,
                core_jar_b64: None,
            },
            false,
            "alice",
        )
        .unwrap();

        // Stage core JAR in draft-blobs/ (as PUT /api/admin/blobs/<sha> does), NOT blobs/
        let jar_bytes = b"PKfake-staged-core-jar";
        let jar_sha = hex::encode(Sha256::digest(jar_bytes));
        let draft_dir = data_dir.join(crate::storage::DRAFT_BLOBS_DIR);
        fs::create_dir_all(&draft_dir).unwrap();
        fs::write(draft_dir.join(&jar_sha), jar_bytes).unwrap();

        let rel_payload = ClientReleasePayload {
            schema: 1,
            revision: 1,
            version: "2.3.0".into(),
            origin: origin.into(),
            generated: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            expires: (Utc::now() + Duration::days(90)).to_rfc3339_opts(SecondsFormat::Secs, true),
            min_java: 17,
            sha256: jar_sha.clone(),
            size: jar_bytes.len() as u64,
            url: format!("{origin}/files/{jar_sha}"),
            notes: None,
        };
        let rel_env = sign_envelope(&serde_json::to_vec(&rel_payload).unwrap(), CTX_CLIENT, &[&op]).unwrap();
        apply_client_proposal(
            &data_dir,
            Some(&pinned),
            Some(origin),
            &ProposalFile {
                format: PROPOSAL_FORMAT.into(),
                kind: "client".into(),
                ctx: CTX_CLIENT.into(),
                envelope: rel_env,
                core_jar_b64: None,
            },
            false,
            "alice",
        )
        .unwrap();

        assert!(data_dir.join("blobs").join(&jar_sha).is_file());
        assert!(!draft_dir.join(&jar_sha).exists());
    }

    #[test]
    fn client_release_rejects_non_canonical_blob_url() {
        let origin = "https://packs.example.com";
        let r1 = HybridKeyPair::generate(Some("r1".into())).unwrap();
        let r2 = HybridKeyPair::generate(Some("r2".into())).unwrap();
        let op1 = HybridKeyPair::generate(Some("op1".into())).unwrap();
        let op2 = HybridKeyPair::generate(Some("op2".into())).unwrap();

        let root_payload = RootPayload {
            schema: 1,
            version: 1,
            generated: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            origin: origin.into(),
            threshold: 2,
            keys: vec![r1.public_entry(), r2.public_entry()],
        };
        let root_env = sign_envelope(&serde_json::to_vec(&root_payload).unwrap(), CTX_ROOT, &[&r1, &r2]).unwrap();
        let root = parse_pinned_root(&serde_json::to_string(&root_env).unwrap(), false).unwrap();

        let ks_payload = OperationalKeysetPayload {
            schema: 1,
            revision: 1,
            origin: origin.into(),
            generated: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            expires: (Utc::now() + Duration::days(30)).to_rfc3339_opts(SecondsFormat::Secs, true),
            thresholds: RoleThresholds { client: 2, pack: 1, index: 1 },
            keys: vec![
                OperationalKeyEntry {
                    key_id: op1.key_id.clone(),
                    alg: "ed25519+ml-dsa-87".into(),
                    label: op1.label.clone(),
                    roles: vec!["client".into(), "pack".into(), "index".into()],
                    packs: None,
                    principals: None,
                    ed25519: op1.public_entry().ed25519,
                    ml_dsa_87: op1.public_entry().ml_dsa_87,
                },
                OperationalKeyEntry {
                    key_id: op2.key_id.clone(),
                    alg: "ed25519+ml-dsa-87".into(),
                    label: op2.label.clone(),
                    roles: vec!["client".into(), "pack".into(), "index".into()],
                    packs: None,
                    principals: None,
                    ed25519: op2.public_entry().ed25519,
                    ml_dsa_87: op2.public_entry().ml_dsa_87,
                },
            ],
        };
        let ks_env = sign_envelope(&serde_json::to_vec(&ks_payload).unwrap(), CTX_KEYS, &[&r1, &r2]).unwrap();
        let ks = verify_keyset_envelope(&ks_env, &root, Some(origin), 1, true, false).unwrap();

        let sha = "a".repeat(64);
        let bad_rel = ClientReleasePayload {
            schema: 1,
            revision: 1,
            version: "2.2.0".into(),
            origin: origin.into(),
            generated: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            expires: (Utc::now() + Duration::days(30)).to_rfc3339_opts(SecondsFormat::Secs, true),
            min_java: 17,
            sha256: sha.clone(),
            size: 1024,
            url: format!("{origin}/not-files/{sha}"),
            notes: None,
        };
        let bad_env = sign_envelope(&serde_json::to_vec(&bad_rel).unwrap(), CTX_CLIENT, &[&op1, &op2]).unwrap();
        let err = verify_client_release_envelope(&bad_env, &ks, Some(origin), 1, true, false)
            .err()
            .unwrap();
        assert!(err.contains("canonical blob URL"), "got: {err}");
    }
}
