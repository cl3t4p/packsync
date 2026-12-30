use crate::storage::sha256_file;
use crate::validate::PackConfig;
use serde_json::{Value, json};
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

const MODRINTH_API: &str = "https://api.modrinth.com/v2/version_files";
const USER_AGENT: &str = "packsync-srv/2.0.0";

fn sha512_file(path: &Path) -> Result<String, String> {
    let mut f = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut h = Sha512::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

fn http_agent() -> ureq::Agent {
    let cfg = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(60)))
        .max_redirects(0)
        .build();
    ureq::Agent::new_with_config(cfg)
}

fn modrinth_lookup(files: &[PathBuf]) -> (HashMap<PathBuf, String>, Vec<String>) {
    let mut warnings = Vec::new();
    let mut by_hash: HashMap<String, Vec<PathBuf>> = HashMap::new();
    for f in files {
        match sha512_file(f) {
            Ok(h) => by_hash.entry(h).or_default().push(f.clone()),
            Err(e) => warnings.push(format!("Modrinth SHA-512 failed for {}: {e}", f.display())),
        }
    }

    let hashes: Vec<String> = by_hash.keys().cloned().collect();
    let mut out: HashMap<PathBuf, String> = HashMap::new();
    let agent = http_agent();

    for chunk in hashes.chunks(200) {
        let body = json!({ "hashes": chunk, "algorithm": "sha512" });
        let resp = agent
            .post(MODRINTH_API)
            .header("User-Agent", USER_AGENT)
            .send_json(&body);
        match resp {
            Ok(mut r) => match r.body_mut().read_json::<Value>() {
                Ok(Value::Object(versions)) => {
                    for version in versions.values() {
                        if let Some(vfiles) = version.get("files").and_then(Value::as_array) {
                            for vf in vfiles {
                                let url = vf.get("url").and_then(Value::as_str).unwrap_or("");
                                let sha512 = vf
                                    .get("hashes")
                                    .and_then(|h| h.get("sha512"))
                                    .and_then(Value::as_str)
                                    .unwrap_or("");
                                if crate::validate::is_modrinth_cdn_url(url)
                                    && let Some(paths) = by_hash.get(sha512)
                                {
                                    for p in paths {
                                        out.insert(p.clone(), url.to_string());
                                    }
                                }
                            }
                        }
                    }
                }
                Ok(_) => warnings.push("Modrinth API returned unexpected JSON".into()),
                Err(e) => {
                    warnings.push(format!(
                        "Modrinth response parse failed ({e}): serving remaining files locally"
                    ));
                    break;
                }
            },
            Err(e) => {
                warnings.push(format!(
                    "Modrinth lookup failed ({e}): serving remaining files locally"
                ));
                break;
            }
        }
    }
    (out, warnings)
}

fn validate_external_url(path: &str, raw: &str, insecure_dev: bool) -> Result<String, String> {
    let parsed = url::Url::parse(raw).map_err(|e| format!("urls: bad link for '{path}': {e}"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| format!("urls: link for '{path}' has no host: {raw}"))?;
    let is_local =
        host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "[::1]";
    match parsed.scheme() {
        "https" => {}
        "http" if is_local || insecure_dev => {}
        _ => {
            return Err(format!(
                "urls: link for '{path}' must be https:// (got {raw})"
            ));
        }
    }
    Ok(parsed.to_string())
}

fn sha256_url(url_str: &str, insecure_dev: bool) -> Result<String, String> {
    let agent = http_agent();
    let require_https = url_str.starts_with("https://");
    let mut current = url_str.to_string();
    let mut resp = {
        let mut out = None;
        for hop in 0..=5 {
            let r = agent
                .get(&current)
                .header("User-Agent", USER_AGENT)
                .call()
                .map_err(|e| format!("urls: cannot download {current}: {e}"))?;
            let status = r.status().as_u16();
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                if hop == 5 {
                    return Err(format!("urls: too many redirects for {url_str}"));
                }
                let loc = r
                    .headers()
                    .get("location")
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| format!("urls: redirect without Location from {current}"))?;
                let base = url::Url::parse(&current).map_err(|e| format!("urls: parse {current}: {e}"))?;
                let next = base
                    .join(loc)
                    .map_err(|e| format!("urls: invalid redirect '{loc}': {e}"))?
                    .to_string();
                if require_https && !next.starts_with("https://") {
                    return Err(format!("urls: {url_str} attempted redirect to non-HTTPS ({next})"));
                }
                let _ = validate_external_url("redirect", &next, insecure_dev)?;
                current = next;
                continue;
            }
            out = Some(r);
            break;
        }
        out.ok_or_else(|| format!("urls: redirect loop for {url_str}"))?
    };
    const MAX_EXTERNAL_FILE_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB cap
    let mut reader = resp.body_mut().as_reader();
    let mut h = sha2::Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("urls: read failed for {url_str}: {e}"))?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > MAX_EXTERNAL_FILE_BYTES {
            return Err(format!(
                "urls: {url_str} exceeds maximum allowed size ({MAX_EXTERNAL_FILE_BYTES} bytes)"
            ));
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

pub fn resolve_external_urls(
    pack: &PackConfig,
    variant_files: &BTreeMap<String, BTreeMap<String, crate::validate::BuiltFile>>,
    insecure_dev: bool,
) -> Result<(HashMap<PathBuf, String>, Vec<String>), String> {
    let mut out = HashMap::new();
    let mut warnings = Vec::new();

    if pack.modrinth {
        let mut unique: Vec<PathBuf> = variant_files
            .values()
            .flat_map(|vf| vf.values())
            .filter(|bf| {
                let l = bf.path.to_ascii_lowercase();
                l.ends_with(".jar") || l.ends_with(".zip")
            })
            .map(|bf| bf.disk_path.clone())
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        unique.sort();
        let (mr, w) = modrinth_lookup(&unique);
        warnings.extend(w);
        println!(
            "  {} of {} jar/zip files resolved to Modrinth CDN",
            mr.len(),
            unique.len()
        );
        out.extend(mr);
    }

    for (path, raw_url) in &pack.urls {
        let key = path.to_ascii_lowercase();
        let matching_files: HashSet<PathBuf> = variant_files
            .values()
            .filter_map(|vf| vf.get(&key).map(|bf| bf.disk_path.clone()))
            .collect();
        if matching_files.is_empty() {
            warnings.push(format!("urls: '{path}' is not in any variant"));
            continue;
        }
        let clean = validate_external_url(path, raw_url, insecure_dev)?;
        let remote_sha = sha256_url(&clean, insecure_dev)?;
        let mut matched_any = false;
        for f in matching_files {
            let (local_sha, _) = sha256_file(&f)?;
            if local_sha == remote_sha {
                out.insert(f, clean.clone());
                matched_any = true;
            }
        }
        if !matched_any {
            return Err(format!(
                "urls: {clean} (sha256 {remote_sha}) does not match local file for '{path}'"
            ));
        }
    }

    Ok((out, warnings))
}
