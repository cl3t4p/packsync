use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use ed25519_dalek::{Signature as EdSignature, Signer as _, SigningKey, VerifyingKey};
use fips204::ml_dsa_87;
use fips204::traits::{KeyGen, SerDes, Signer as _, Verifier as _};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use zeroize::Zeroizing;

pub const CTX_MANIFEST: &str = "packsync-manifest-v1";
pub const CTX_INDEX: &str = "packsync-index-v1";
pub const CTX_ROOT: &str = "packsync-root-v1";
pub const CTX_KEYS: &str = "packsync-keys-v1";
pub const CTX_CLIENT: &str = "packsync-client-v1";
pub const CTX_VERSION_META: &str = "packsync-version-meta-v1";
pub const ENVELOPE_FORMAT: &str = "packsync-signed-v1";
pub const KEYSET_FORMAT: &str = "packsync-keys-v1";
pub const PRIVKEY_FORMAT: &str = "packsync-privkey-v1";
pub const HYBRID_ALG: &str = "ed25519+ml-dsa-87";

pub const ED25519_PK_LEN: usize = 32;
pub const ED25519_SK_LEN: usize = 32;
pub const ED25519_SIG_LEN: usize = 64;
pub const MLDSA87_PK_LEN: usize = ml_dsa_87::PK_LEN;
pub const MLDSA87_SK_LEN: usize = ml_dsa_87::SK_LEN;
pub const MLDSA87_SIG_LEN: usize = ml_dsa_87::SIG_LEN;
pub const MAX_SIGNATURES_PER_ENVELOPE: usize = 16;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicKeyEntry {
    pub key_id: String,
    pub alg: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub ed25519: String,
    pub ml_dsa_87: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicKeyBundle {
    pub format: String,
    pub keys: Vec<PublicKeyEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KdfParams {
    pub alg: String,
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AeadBlob {
    pub alg: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedPrivateKey {
    pub format: String,
    pub key_id: String,
    pub alg: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub ed25519_pub: String,
    pub ml_dsa_87_pub: String,
    pub kdf: KdfParams,
    pub aead: AeadBlob,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureEntry {
    pub key_id: String,
    pub alg: String,
    pub ed25519: String,
    pub ml_dsa_87: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedEnvelope {
    pub format: String,
    pub payload_b64: String,
    pub signatures: Vec<SignatureEntry>,
}

pub struct HybridKeyPair {
    pub key_id: String,
    pub label: Option<String>,
    ed_sk: SigningKey,
    ed_pk: [u8; ED25519_PK_LEN],
    ml_sk_bytes: Zeroizing<Vec<u8>>,
    ml_pk_bytes: [u8; MLDSA87_PK_LEN],
}

#[derive(Clone)]
pub struct HybridPublicKey {
    pub key_id: String,
    #[allow(dead_code)]
    pub label: Option<String>,
    ed_pk: VerifyingKey,
    ed_pk_bytes: [u8; ED25519_PK_LEN],
    ml_pk: ml_dsa_87::PublicKey,
    ml_pk_bytes: [u8; MLDSA87_PK_LEN],
}

pub fn compute_key_id(ed_pk: &[u8; ED25519_PK_LEN], ml_pk: &[u8; MLDSA87_PK_LEN]) -> String {
    let mut h = Sha256::new();
    h.update(b"packsync-key-v1\0");
    h.update(ed_pk);
    h.update(ml_pk);
    let digest = h.finalize();
    hex::encode(&digest[..16])
}

fn privkey_aad(key_id: &str, ed_pk: &[u8], ml_pk: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(64 + ed_pk.len() + ml_pk.len());
    aad.extend_from_slice(PRIVKEY_FORMAT.as_bytes());
    aad.push(0);
    aad.extend_from_slice(key_id.as_bytes());
    aad.push(0);
    aad.extend_from_slice(ed_pk);
    aad.extend_from_slice(ml_pk);
    aad
}

/// Prefix-free Ed25519 domain framing: uint8(len(ctx)) || ctx || payload
fn ed25519_framed(ctx: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
    let ctx_bytes = ctx.as_bytes();
    if ctx_bytes.len() > 255 {
        return Err("context string exceeds 255 bytes".into());
    }
    let mut out = Vec::with_capacity(1 + ctx_bytes.len() + payload.len());
    out.push(ctx_bytes.len() as u8);
    out.extend_from_slice(ctx_bytes);
    out.extend_from_slice(payload);
    Ok(out)
}

impl HybridKeyPair {
    pub fn generate(label: Option<String>) -> Result<Self, String> {
        let mut rng = rand::rngs::OsRng;
        let mut ed_seed = Zeroizing::new([0u8; ED25519_SK_LEN]);
        rng.fill_bytes(&mut *ed_seed);
        let ed_sk = SigningKey::from_bytes(&ed_seed);
        let ed_pk = ed_sk.verifying_key().to_bytes();

        let (ml_pk, ml_sk) =
            ml_dsa_87::KG::try_keygen().map_err(|e| format!("ML-DSA-87 keygen failed: {e}"))?;
        let ml_pk_bytes = ml_pk.into_bytes();
        let ml_sk_bytes = Zeroizing::new(ml_sk.into_bytes().to_vec());

        let key_id = compute_key_id(&ed_pk, &ml_pk_bytes);
        Ok(Self {
            key_id,
            label,
            ed_sk,
            ed_pk,
            ml_sk_bytes,
            ml_pk_bytes,
        })
    }

    pub fn public_entry(&self) -> PublicKeyEntry {
        PublicKeyEntry {
            key_id: self.key_id.clone(),
            alg: HYBRID_ALG.to_string(),
            label: self.label.clone(),
            ed25519: B64.encode(self.ed_pk),
            ml_dsa_87: B64.encode(self.ml_pk_bytes),
        }
    }

    #[allow(dead_code)]
    pub fn to_public(&self) -> Result<HybridPublicKey, String> {
        HybridPublicKey::from_entry(&self.public_entry())
    }

    pub fn encrypt(&self, passphrase: &[u8]) -> Result<EncryptedPrivateKey, String> {
        let mut rng = rand::rngs::OsRng;
        let mut salt = [0u8; 16];
        rng.fill_bytes(&mut salt);
        let mut nonce_bytes = [0u8; 12];
        rng.fill_bytes(&mut nonce_bytes);

        let m_cost_kib = 65_536; // 64 MiB
        let t_cost = 3;
        let p_cost = 1;
        let params = Params::new(m_cost_kib, t_cost, p_cost, Some(32))
            .map_err(|e| format!("argon2 params: {e}"))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut key = Zeroizing::new([0u8; 32]);
        argon2
            .hash_password_into(passphrase, &salt, &mut *key)
            .map_err(|e| format!("argon2 derive: {e}"))?;

        let mut plaintext = Zeroizing::new(Vec::with_capacity(ED25519_SK_LEN + MLDSA87_SK_LEN));
        plaintext.extend_from_slice(&self.ed_sk.to_bytes());
        plaintext.extend_from_slice(&self.ml_sk_bytes);

        let cipher = Aes256Gcm::new_from_slice(&*key).map_err(|e| format!("aes-gcm init: {e}"))?;
        let aad = privkey_aad(&self.key_id, &self.ed_pk, &self.ml_pk_bytes);
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &plaintext,
                    aad: &aad,
                },
            )
            .map_err(|e| format!("aes-gcm encrypt: {e}"))?;

        Ok(EncryptedPrivateKey {
            format: PRIVKEY_FORMAT.to_string(),
            key_id: self.key_id.clone(),
            alg: HYBRID_ALG.to_string(),
            label: self.label.clone(),
            ed25519_pub: B64.encode(self.ed_pk),
            ml_dsa_87_pub: B64.encode(self.ml_pk_bytes),
            kdf: KdfParams {
                alg: "argon2id".to_string(),
                m_cost_kib,
                t_cost,
                p_cost,
                salt_b64: B64.encode(salt),
            },
            aead: AeadBlob {
                alg: "aes-256-gcm".to_string(),
                nonce_b64: B64.encode(nonce_bytes),
                ciphertext_b64: B64.encode(ct),
            },
        })
    }

    pub fn save_encrypted(&self, path: &Path, passphrase: &[u8]) -> Result<(), String> {
        let enc = self.encrypt(passphrase)?;
        let json = serde_json::to_string_pretty(&enc)
            .map_err(|e| format!("serialize private key: {e}"))?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| format!("create dir {}: {e}", parent.display()))?;
        }
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("create private key {}: {e}", path.display()))?;
        f.write_all(json.as_bytes())
            .and_then(|_| f.write_all(b"\n"))
            .and_then(|_| f.sync_all())
            .map_err(|e| format!("write private key {}: {e}", path.display()))?;
        Ok(())
    }

    pub fn load_encrypted(path: &Path, passphrase: &[u8]) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("read private key {}: {e}", path.display()))?;
        let enc: EncryptedPrivateKey = serde_json::from_str(&raw)
            .map_err(|e| format!("parse private key {}: {e}", path.display()))?;
        Self::decrypt(&enc, passphrase)
    }

    pub fn decrypt(enc: &EncryptedPrivateKey, passphrase: &[u8]) -> Result<Self, String> {
        if enc.format != PRIVKEY_FORMAT {
            return Err(format!("unsupported private key format '{}'", enc.format));
        }
        if enc.alg != HYBRID_ALG {
            return Err(format!("unsupported key algorithm '{}'", enc.alg));
        }
        if enc.kdf.alg != "argon2id" || enc.aead.alg != "aes-256-gcm" {
            return Err("unsupported key encryption parameters".into());
        }
        let ed_pk_vec = B64
            .decode(&enc.ed25519_pub)
            .map_err(|e| format!("bad ed25519_pub base64: {e}"))?;
        let ed_pk: [u8; ED25519_PK_LEN] = ed_pk_vec
            .try_into()
            .map_err(|_| "bad ed25519_pub length".to_string())?;
        let ml_pk_vec = B64
            .decode(&enc.ml_dsa_87_pub)
            .map_err(|e| format!("bad ml_dsa_87_pub base64: {e}"))?;
        let ml_pk_bytes: [u8; MLDSA87_PK_LEN] = ml_pk_vec
            .try_into()
            .map_err(|_| "bad ml_dsa_87_pub length".to_string())?;
        let expected_id = compute_key_id(&ed_pk, &ml_pk_bytes);
        if expected_id != enc.key_id {
            return Err("private key file metadata corrupted (key_id mismatch)".into());
        }

        let salt = B64
            .decode(&enc.kdf.salt_b64)
            .map_err(|e| format!("bad salt base64: {e}"))?;
        let nonce_vec = B64
            .decode(&enc.aead.nonce_b64)
            .map_err(|e| format!("bad nonce base64: {e}"))?;
        if nonce_vec.len() != 12 {
            return Err("bad AES-GCM nonce length".into());
        }
        let ct = B64
            .decode(&enc.aead.ciphertext_b64)
            .map_err(|e| format!("bad ciphertext base64: {e}"))?;

        const MAX_ARGON2_M_COST_KIB: u32 = 1_048_576; // 1 GiB
        const MAX_ARGON2_T_COST: u32 = 32;
        const MAX_ARGON2_P_COST: u32 = 16;
        if enc.kdf.m_cost_kib == 0
            || enc.kdf.m_cost_kib > MAX_ARGON2_M_COST_KIB
            || enc.kdf.t_cost == 0
            || enc.kdf.t_cost > MAX_ARGON2_T_COST
            || enc.kdf.p_cost == 0
            || enc.kdf.p_cost > MAX_ARGON2_P_COST
        {
            return Err(format!(
                "argon2 KDF parameters out of safe bounds (m_cost_kib={}, t_cost={}, p_cost={})",
                enc.kdf.m_cost_kib, enc.kdf.t_cost, enc.kdf.p_cost
            ));
        }
        let params = Params::new(enc.kdf.m_cost_kib, enc.kdf.t_cost, enc.kdf.p_cost, Some(32))
            .map_err(|e| format!("argon2 params: {e}"))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut key = Zeroizing::new([0u8; 32]);
        argon2
            .hash_password_into(passphrase, &salt, &mut *key)
            .map_err(|e| format!("argon2 derive: {e}"))?;

        let cipher = Aes256Gcm::new_from_slice(&*key).map_err(|e| format!("aes-gcm init: {e}"))?;
        let aad = privkey_aad(&enc.key_id, &ed_pk, &ml_pk_bytes);
        let pt = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(&nonce_vec),
                    Payload {
                        msg: &ct,
                        aad: &aad,
                    },
                )
                .map_err(|_| "failed to decrypt private key (wrong passphrase or corrupted file)".to_string())?,
        );
        if pt.len() != ED25519_SK_LEN + MLDSA87_SK_LEN {
            return Err("decrypted private key has unexpected length".into());
        }

        let ed_seed: Zeroizing<[u8; ED25519_SK_LEN]> =
            Zeroizing::new(pt[..ED25519_SK_LEN].try_into().unwrap());
        let ed_sk = SigningKey::from_bytes(&ed_seed);
        if ed_sk.verifying_key().to_bytes() != ed_pk {
            return Err("decrypted Ed25519 key does not match public key".into());
        }
        let ml_sk_arr: Zeroizing<[u8; MLDSA87_SK_LEN]> =
            Zeroizing::new(pt[ED25519_SK_LEN..].try_into().unwrap());
        // Validate ML-DSA secret key structure
        let _ = ml_dsa_87::PrivateKey::try_from_bytes(*ml_sk_arr)
            .map_err(|e| format!("invalid ML-DSA-87 secret key: {e}"))?;

        Ok(Self {
            key_id: expected_id,
            label: enc.label.clone(),
            ed_sk,
            ed_pk,
            ml_sk_bytes: Zeroizing::new(ml_sk_arr.to_vec()),
            ml_pk_bytes,
        })
    }

    pub fn sign(&self, payload: &[u8], ctx: &str) -> Result<SignatureEntry, String> {
        let framed = ed25519_framed(ctx, payload)?;
        let ed_sig = self.ed_sk.sign(&framed);

        let ml_sk_arr: Zeroizing<[u8; MLDSA87_SK_LEN]> = Zeroizing::new(
            self.ml_sk_bytes
                .as_slice()
                .try_into()
                .map_err(|_| "internal ML-DSA-87 key length error".to_string())?,
        );
        let ml_sk = ml_dsa_87::PrivateKey::try_from_bytes(*ml_sk_arr)
            .map_err(|e| format!("ML-DSA-87 sk decode: {e}"))?;
        let ml_sig = ml_sk
            .try_sign(payload, ctx.as_bytes())
            .map_err(|e| format!("ML-DSA-87 sign failed: {e}"))?;

        Ok(SignatureEntry {
            key_id: self.key_id.clone(),
            alg: HYBRID_ALG.to_string(),
            ed25519: B64.encode(ed_sig.to_bytes()),
            ml_dsa_87: B64.encode(ml_sig),
        })
    }
}

impl HybridPublicKey {
    pub fn from_entry(entry: &PublicKeyEntry) -> Result<Self, String> {
        if entry.alg != HYBRID_ALG {
            return Err(format!("unsupported key algorithm '{}'", entry.alg));
        }
        let ed_vec = B64
            .decode(&entry.ed25519)
            .map_err(|e| format!("bad ed25519 pubkey base64: {e}"))?;
        let ed_pk_bytes: [u8; ED25519_PK_LEN] = ed_vec
            .try_into()
            .map_err(|_| "bad ed25519 pubkey length".to_string())?;
        let ed_pk = VerifyingKey::from_bytes(&ed_pk_bytes)
            .map_err(|e| format!("invalid ed25519 pubkey: {e}"))?;

        let ml_vec = B64
            .decode(&entry.ml_dsa_87)
            .map_err(|e| format!("bad ml_dsa_87 pubkey base64: {e}"))?;
        let ml_pk_bytes: [u8; MLDSA87_PK_LEN] = ml_vec
            .try_into()
            .map_err(|_| "bad ml_dsa_87 pubkey length".to_string())?;
        let ml_pk = ml_dsa_87::PublicKey::try_from_bytes(ml_pk_bytes)
            .map_err(|e| format!("invalid ml_dsa_87 pubkey: {e}"))?;

        let computed = compute_key_id(&ed_pk_bytes, &ml_pk_bytes);
        if computed != entry.key_id {
            return Err(format!(
                "key_id mismatch: declared '{}', computed '{}'",
                entry.key_id, computed
            ));
        }
        Ok(Self {
            key_id: computed,
            label: entry.label.clone(),
            ed_pk,
            ed_pk_bytes,
            ml_pk,
            ml_pk_bytes,
        })
    }

    pub fn verify_entry(&self, payload: &[u8], ctx: &str, sig: &SignatureEntry) -> Result<(), String> {
        if sig.alg != HYBRID_ALG {
            return Err(format!("unexpected signature algorithm '{}'", sig.alg));
        }
        if sig.key_id != self.key_id {
            return Err("key_id mismatch".into());
        }
        let ed_sig_vec = B64
            .decode(&sig.ed25519)
            .map_err(|e| format!("bad ed25519 sig base64: {e}"))?;
        let ed_sig_bytes: [u8; ED25519_SIG_LEN] = ed_sig_vec
            .try_into()
            .map_err(|_| "bad ed25519 signature length".to_string())?;
        let ed_sig = EdSignature::from_bytes(&ed_sig_bytes);
        let framed = ed25519_framed(ctx, payload)?;
        self.ed_pk
            .verify_strict(&framed, &ed_sig)
            .map_err(|_| "Ed25519 signature verification failed".to_string())?;

        let ml_sig_vec = B64
            .decode(&sig.ml_dsa_87)
            .map_err(|e| format!("bad ml_dsa_87 sig base64: {e}"))?;
        let ml_sig_bytes: [u8; MLDSA87_SIG_LEN] = ml_sig_vec
            .try_into()
            .map_err(|_| "bad ml_dsa_87 signature length".to_string())?;
        if !self.ml_pk.verify(payload, &ml_sig_bytes, ctx.as_bytes()) {
            return Err("ML-DSA-87 signature verification failed".into());
        }
        Ok(())
    }

    #[allow(dead_code)]
    pub fn ed_pk_bytes(&self) -> &[u8; ED25519_PK_LEN] {
        &self.ed_pk_bytes
    }

    #[allow(dead_code)]
    pub fn ml_pk_bytes(&self) -> &[u8; MLDSA87_PK_LEN] {
        &self.ml_pk_bytes
    }
}

pub fn sign_envelope(payload: &[u8], ctx: &str, signers: &[&HybridKeyPair]) -> Result<SignedEnvelope, String> {
    if signers.is_empty() {
        return Err("at least one signing key is required".into());
    }
    let mut signatures = Vec::with_capacity(signers.len());
    for s in signers {
        signatures.push(s.sign(payload, ctx)?);
    }
    Ok(SignedEnvelope {
        format: ENVELOPE_FORMAT.to_string(),
        payload_b64: B64.encode(payload),
        signatures,
    })
}

pub fn verify_envelope(
    envelope: &SignedEnvelope,
    ctx: &str,
    trusted: &[HybridPublicKey],
) -> Result<(Vec<u8>, String), String> {
    verify_envelope_for_key(envelope, ctx, trusted, None)
}

/// Appends a hybrid Ed25519 + ML-DSA-87 signature to an existing `packsync-signed-v1` envelope
/// over its exact decoded `payload_b64` bytes. Rejects duplicate `key_id` entries.
pub fn append_signature(
    envelope: &mut SignedEnvelope,
    ctx: &str,
    signer: &HybridKeyPair,
) -> Result<(), String> {
    if envelope.format != ENVELOPE_FORMAT {
        return Err(format!("unsupported envelope format '{}'", envelope.format));
    }
    if envelope
        .signatures
        .iter()
        .any(|s| s.key_id.eq_ignore_ascii_case(&signer.key_id))
    {
        return Err(format!(
            "envelope is already signed by key '{}'",
            signer.key_id
        ));
    }
    if envelope.signatures.len() >= MAX_SIGNATURES_PER_ENVELOPE {
        return Err(format!(
            "envelope already has maximum allowed signatures ({MAX_SIGNATURES_PER_ENVELOPE})"
        ));
    }
    let payload = B64
        .decode(&envelope.payload_b64)
        .map_err(|e| format!("invalid payload_b64: {e}"))?;
    let sig = signer.sign(&payload, ctx)?;
    envelope.signatures.push(sig);
    Ok(())
}

/// Verifies a signed envelope with threshold semantics:
/// - Rejects empty signature arrays, excessive signature counts, and duplicate `key_id` entries.
/// - For each signature matching `allowed_keys`, verifies both Ed25519 and ML-DSA-87 (logical AND).
/// - Requires at least `threshold` distinct verified `key_id`s (`threshold >= 1`).
pub fn verify_envelope_threshold(
    envelope: &SignedEnvelope,
    expected_ctx: &str,
    allowed_keys: &[HybridPublicKey],
    threshold: usize,
) -> Result<(Vec<u8>, Vec<String>), String> {
    if threshold == 0 {
        return Err("signature threshold must be at least 1".into());
    }
    if allowed_keys.is_empty() {
        return Err("no allowed signing keys configured".into());
    }
    if envelope.format != ENVELOPE_FORMAT {
        return Err(format!("unsupported envelope format '{}'", envelope.format));
    }
    let payload = B64
        .decode(&envelope.payload_b64)
        .map_err(|e| format!("invalid payload_b64: {e}"))?;
    if envelope.signatures.is_empty() {
        return Err("signed envelope has no signatures".into());
    }
    if envelope.signatures.len() > MAX_SIGNATURES_PER_ENVELOPE {
        return Err(format!(
            "signed envelope has too many signatures ({} > {MAX_SIGNATURES_PER_ENVELOPE})",
            envelope.signatures.len()
        ));
    }
    let mut seen_key_ids = HashSet::new();
    let mut verified_key_ids = Vec::new();
    let mut last_err: Option<String> = None;
    for sig in &envelope.signatures {
        let kid_norm = sig.key_id.to_ascii_lowercase();
        if !seen_key_ids.insert(kid_norm) {
            return Err(format!(
                "duplicate signature key_id '{}' in signed envelope",
                sig.key_id
            ));
        }
        if let Some(pk) = allowed_keys.iter().find(|k| k.key_id == sig.key_id) {
            match pk.verify_entry(&payload, expected_ctx, sig) {
                Ok(()) => verified_key_ids.push(pk.key_id.clone()),
                Err(e) => last_err = Some(format!("key {}: {e}", sig.key_id)),
            }
        }
    }
    if verified_key_ids.len() < threshold {
        let detail = last_err
            .map(|e| format!(" ({e})"))
            .unwrap_or_default();
        return Err(format!(
            "insufficient valid signatures for context '{expected_ctx}': got {}, need {threshold}{detail}",
            verified_key_ids.len()
        ));
    }
    Ok((payload, verified_key_ids))
}

/// Verifies a signed envelope against `trusted` keys, optionally requiring a specific `required_key_id`
/// (which also handles dual-signed envelopes during key rotation cleanly).
pub fn verify_envelope_for_key(
    envelope: &SignedEnvelope,
    ctx: &str,
    trusted: &[HybridPublicKey],
    required_key_id: Option<&str>,
) -> Result<(Vec<u8>, String), String> {
    if envelope.format != ENVELOPE_FORMAT {
        return Err(format!("unsupported envelope format '{}'", envelope.format));
    }
    let payload = B64
        .decode(&envelope.payload_b64)
        .map_err(|e| format!("invalid payload_b64: {e}"))?;
    if envelope.signatures.is_empty() {
        return Err("signed envelope has no signatures".into());
    }
    if envelope.signatures.len() > MAX_SIGNATURES_PER_ENVELOPE {
        return Err(format!(
            "signed envelope has too many signatures ({} > {MAX_SIGNATURES_PER_ENVELOPE})",
            envelope.signatures.len()
        ));
    }
    let mut seen_key_ids = HashSet::new();
    for sig in &envelope.signatures {
        if !seen_key_ids.insert(sig.key_id.to_ascii_lowercase()) {
            return Err(format!(
                "duplicate signature key_id '{}' in signed envelope",
                sig.key_id
            ));
        }
    }
    let mut last_err = "no signature matched a trusted key".to_string();
    let mut verified_other_key: Option<String> = None;
    for sig in &envelope.signatures {
        if let Some(pk) = trusted.iter().find(|k| k.key_id == sig.key_id) {
            match pk.verify_entry(&payload, ctx, sig) {
                Ok(()) => {
                    if let Some(req) = required_key_id {
                        if pk.key_id.eq_ignore_ascii_case(req) {
                            return Ok((payload, pk.key_id.clone()));
                        }
                        verified_other_key = Some(pk.key_id.clone());
                    } else {
                        return Ok((payload, pk.key_id.clone()));
                    }
                }
                Err(e) => last_err = format!("key {}: {e}", sig.key_id),
            }
        }
    }
    if let (Some(req), Some(other)) = (required_key_id, verified_other_key) {
        return Err(format!(
            "signed by key '{other}', but your account is bound to key '{req}'"
        ));
    }
    Err(last_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_encrypt_sign_verify() {
        let kp = HybridKeyPair::generate(Some("test-key".into())).unwrap();
        let enc = kp.encrypt(b"correct horse battery staple").unwrap();
        assert!(HybridKeyPair::decrypt(&enc, b"wrong password").is_err());
        let kp2 = HybridKeyPair::decrypt(&enc, b"correct horse battery staple").unwrap();
        assert_eq!(kp.key_id, kp2.key_id);

        let payload = br#"{"schema":2,"pack":"test","variant":"full","revision":1,"files":[]}"#;
        let env = sign_envelope(payload, CTX_MANIFEST, &[&kp2]).unwrap();
        let pk = kp.to_public().unwrap();
        let (decoded, kid) = verify_envelope(&env, CTX_MANIFEST, &[pk.clone()]).unwrap();
        assert_eq!(decoded, payload);
        assert_eq!(kid, kp.key_id);

        // Wrong context must fail
        assert!(verify_envelope(&env, CTX_INDEX, &[pk.clone()]).is_err());

        // Flipped payload byte must fail
        let mut bad_payload = payload.to_vec();
        bad_payload[0] ^= 0x01;
        let mut bad_env = env.clone();
        bad_env.payload_b64 = B64.encode(&bad_payload);
        assert!(verify_envelope(&bad_env, CTX_MANIFEST, &[pk.clone()]).is_err());

        // Flipped ML-DSA signature bit must fail
        let mut bad_ml = env.clone();
        let mut ml_bytes = B64.decode(&bad_ml.signatures[0].ml_dsa_87).unwrap();
        ml_bytes[10] ^= 0x80;
        bad_ml.signatures[0].ml_dsa_87 = B64.encode(&ml_bytes);
        assert!(verify_envelope(&bad_ml, CTX_MANIFEST, &[pk.clone()]).is_err());

        // Flipped Ed25519 signature bit must fail
        let mut bad_ed = env.clone();
        let mut ed_bytes = B64.decode(&bad_ed.signatures[0].ed25519).unwrap();
        ed_bytes[5] ^= 0x04;
        bad_ed.signatures[0].ed25519 = B64.encode(&ed_bytes);
        assert!(verify_envelope(&bad_ed, CTX_MANIFEST, &[pk]).is_err());
    }

    #[test]
    fn rejects_excessive_signatures() {
        let kp = HybridKeyPair::generate(None).unwrap();
        let pk = kp.to_public().unwrap();
        let env = sign_envelope(b"hello", CTX_MANIFEST, &[&kp]).unwrap();
        let mut bloated = env.clone();
        bloated.signatures = vec![env.signatures[0].clone(); MAX_SIGNATURES_PER_ENVELOPE + 1];
        let err = verify_envelope(&bloated, CTX_MANIFEST, &[pk]).unwrap_err();
        assert!(err.contains("too many signatures"), "got: {err}");
    }

    #[test]
    fn threshold_rejects_duplicate_and_cross_context() {
        let k1 = HybridKeyPair::generate(Some("m1".into())).unwrap();
        let k2 = HybridKeyPair::generate(Some("m2".into())).unwrap();
        let k3 = HybridKeyPair::generate(Some("m3".into())).unwrap();
        let pks = vec![
            k1.to_public().unwrap(),
            k2.to_public().unwrap(),
            k3.to_public().unwrap(),
        ];
        let payload = br#"{"schema":1,"version":1}"#;

        // 1 valid signature duplicated twice MUST fail threshold=2
        let mut env = sign_envelope(payload, CTX_CLIENT, &[&k1]).unwrap();
        assert!(verify_envelope_threshold(&env, CTX_CLIENT, &pks, 2).is_err());
        let dup_sig = env.signatures[0].clone();
        env.signatures.push(dup_sig);
        let err = verify_envelope_threshold(&env, CTX_CLIENT, &pks, 2).unwrap_err();
        assert!(err.contains("duplicate signature"), "got: {err}");

        // Valid 2-of-3 co-signing via append_signature
        let mut env2 = sign_envelope(payload, CTX_CLIENT, &[&k1]).unwrap();
        assert!(append_signature(&mut env2, CTX_CLIENT, &k1).is_err());
        append_signature(&mut env2, CTX_CLIENT, &k2).unwrap();
        let (decoded, signers) = verify_envelope_threshold(&env2, CTX_CLIENT, &pks, 2).unwrap();
        assert_eq!(decoded, payload);
        assert_eq!(signers.len(), 2);

        // Domain separation: manifest envelope replayed as CTX_CLIENT must fail
        let mf_env = sign_envelope(payload, CTX_MANIFEST, &[&k1, &k2]).unwrap();
        assert!(verify_envelope_threshold(&mf_env, CTX_CLIENT, &pks, 2).is_err());
    }

    #[test]
    fn decrypt_rejects_excessive_argon2_params() {
        let kp = HybridKeyPair::generate(Some("kdf-bound".into())).unwrap();
        let mut enc = kp.encrypt(b"pass").unwrap();
        enc.kdf.m_cost_kib = 2_000_000;
        let err = HybridKeyPair::decrypt(&enc, b"pass").err().unwrap();
        assert!(err.contains("safe bounds"), "got: {err}");

        enc.kdf.m_cost_kib = 65_536;
        enc.kdf.t_cost = 64;
        let err2 = HybridKeyPair::decrypt(&enc, b"pass").err().unwrap();
        assert!(err2.contains("safe bounds"), "got: {err2}");
    }

    #[test]
    fn cross_verify_with_openssl_4() {
        // Verify ML-DSA-87 + Ed25519 signatures produced by Rust using OpenSSL 4.1.0 CLI
        let kp = HybridKeyPair::generate(None).unwrap();
        let payload = b"{\"schema\":2,\"hello\":\"post-quantum\"}";
        let sig = kp.sign(payload, CTX_MANIFEST).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let payload_path = dir.path().join("payload.bin");
        fs::write(&payload_path, payload).unwrap();

        // Build SPKI DER for ML-DSA-87: OID 2.16.840.1.101.3.4.3.19 (06 09 60 86 48 01 65 03 04 03 13)
        // SEQUENCE { SEQUENCE { OID }, BIT STRING { 0x00 || 2592-byte pk } }
        let mut der = Vec::new();
        let alg_id: &[u8] = &[0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13];
        let pk_bytes = kp.ml_pk_bytes;
        let bit_str_len = 1 + pk_bytes.len(); // 2593 = 0x0a21
        let mut bit_str = vec![0x03, 0x82, (bit_str_len >> 8) as u8, (bit_str_len & 0xff) as u8, 0x00];
        bit_str.extend_from_slice(&pk_bytes);
        let seq_len = alg_id.len() + bit_str.len();
        der.extend_from_slice(&[0x30, 0x82, (seq_len >> 8) as u8, (seq_len & 0xff) as u8]);
        der.extend_from_slice(alg_id);
        der.extend_from_slice(&bit_str);

        let pub_der_path = dir.path().join("mldsa87_pub.der");
        fs::write(&pub_der_path, &der).unwrap();
        let sig_path = dir.path().join("mldsa87.sig");
        fs::write(&sig_path, B64.decode(&sig.ml_dsa_87).unwrap()).unwrap();

        let out = std::process::Command::new("openssl")
            .args([
                "pkeyutl", "-verify",
                "-pubin", "-keyform", "DER", "-inkey", pub_der_path.to_str().unwrap(),
                "-rawin",
                "-pkeyopt", &format!("context-string:{CTX_MANIFEST}"),
                "-in", payload_path.to_str().unwrap(),
                "-sigfile", sig_path.to_str().unwrap(),
            ])
            .output()
            .expect("run openssl");
        assert!(
            out.status.success(),
            "OpenSSL ML-DSA-87 verify failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

impl HybridPublicKey {
    pub fn to_entry(&self) -> PublicKeyEntry {
        PublicKeyEntry {
            key_id: self.key_id.clone(),
            alg: HYBRID_ALG.to_string(),
            label: self.label.clone(),
            ed25519: B64.encode(self.ed_pk_bytes),
            ml_dsa_87: B64.encode(self.ml_pk_bytes),
        }
    }
}

/// Parses either a `packsync-keys-v1` bundle JSON or a single `PublicKeyEntry` JSON object.
pub fn parse_public_keys_json(raw: &str) -> Result<Vec<HybridPublicKey>, String> {
    if let Ok(bundle) = serde_json::from_str::<PublicKeyBundle>(raw) {
        if bundle.format != KEYSET_FORMAT {
            return Err(format!("unsupported keyset format '{}'", bundle.format));
        }
        return bundle.keys.iter().map(HybridPublicKey::from_entry).collect();
    }
    let entry: PublicKeyEntry = serde_json::from_str(raw)
        .map_err(|e| format!("invalid public key JSON (expected packsync-keys-v1 bundle or single key object): {e}"))?;
    Ok(vec![HybridPublicKey::from_entry(&entry)?])
}

