use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

pub static SHA256_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9a-f]{64}$").unwrap());
pub static PACK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9_-])?$").unwrap());
pub static VARIANT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9][a-z0-9_-]{0,63}$").unwrap());

const WIN_RESERVED: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

fn is_win_reserved(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or("").trim_end().to_ascii_lowercase();
    WIN_RESERVED.contains(&stem.as_str())
}

pub fn is_valid_pack_name(name: &str) -> bool {
    PACK_RE.is_match(name) && !is_win_reserved(name)
}

pub fn is_valid_variant_name(name: &str) -> bool {
    VARIANT_RE.is_match(name) && !is_win_reserved(name)
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PackConfig {
    pub name: String,
    #[serde(default)]
    pub minecraft: Option<String>,
    #[serde(default)]
    pub loader: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default = "default_include")]
    pub include: Vec<String>,
    #[serde(default)]
    pub clean: Option<Vec<String>>,
    #[serde(default)]
    pub variants: Option<BTreeMap<String, VariantConfig>>,
    #[serde(default)]
    pub modrinth: bool,
    #[serde(default)]
    pub urls: BTreeMap<String, String>,
    /// Optional manifest expiry in days (opt-in; omitted/null means no expiry).
    #[serde(default)]
    pub expires_days: Option<u64>,
    /// Optional freeze-defense pin: minimum verified operational keys.json revision required.
    #[serde(default)]
    pub min_keys_revision: Option<u64>,
    /// Optional freeze-defense pin: minimum verified client core release revision required.
    #[serde(default)]
    pub min_client_revision: Option<u64>,
}

fn default_include() -> Vec<String> {
    vec!["mods".to_string()]
}

pub fn is_false(b: &bool) -> bool {
    !*b
}

/// Returns true if `path` is a mod JAR under `mods/` (e.g. `mods/iris-1.8.1.jar`).
pub fn is_mod_jar(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.starts_with("mods/") && lower.ends_with(".jar")
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct VariantConfig {
    #[serde(default)]
    pub extends: Option<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub overlay: Option<String>,
    #[serde(default)]
    pub include: Option<Vec<String>>,
    #[serde(default)]
    pub clean: Option<Vec<String>>,
    /// Keep excluded mods (`mods/**/*.jar`) in the manifest with `disabled: true` so the client
    /// installs them as `.jar.disabled` by default while respecting if players later enable them.
    #[serde(default, skip_serializing_if = "is_false")]
    pub disable_excluded_mods: bool,
}

#[derive(Debug, Clone)]
pub struct ResolvedVariant {
    pub exclude: Vec<String>,
    pub overlays: Vec<String>,
    pub include: Vec<String>,
    pub clean: Vec<String>,
    pub disable_excluded_mods: bool,
}

#[derive(Debug, Clone)]
pub struct BuiltFile {
    pub path: String,
    pub disk_path: PathBuf,
    pub disabled: bool,
}

/// Returns true for ASCII/Unicode control characters (C0, DEL, C1 including 8-bit CSI U+009B)
/// and Unicode BiDi override/isolate characters that can spoof terminal or UI display.
pub fn is_disallowed_control(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
}

/// Validates a manifest relative path against SERVER.md §2 & Windows filesystem rules.
pub fn check_path(p: &str) -> Result<(), String> {
    if p.is_empty() || p.starts_with('/') || p.contains('\\') || p.contains(':') {
        return Err("must be relative with '/' separators and no ':'".into());
    }
    let segs: Vec<&str> = p.split('/').collect();
    if segs[0].eq_ignore_ascii_case(".packsync") {
        return Err(".packsync is reserved by the client".into());
    }
    if segs.len() == 1 && segs[0].eq_ignore_ascii_case("packsync.jar") {
        return Err("packsync.jar is reserved by the client".into());
    }
    for s in &segs {
        if *s == "" || *s == "." || *s == ".." {
            return Err("empty, '.' or '..' segment".into());
        }
        if s.chars()
            .any(|c| matches!(c, '<' | '>' | '"' | '|' | '?' | '*') || is_disallowed_control(c))
        {
            return Err("contains disallowed control or Windows-invalid character".into());
        }
        if s.ends_with('.') || s.ends_with(' ') {
            return Err("segment ends with '.' or space".into());
        }
        if is_win_reserved(s) {
            return Err(format!("reserved Windows device name '{s}'"));
        }
    }
    Ok(())
}

/// Rejects manifests or drafts where one path is both a file and a parent directory of another
/// (case-insensitively, mirroring the client's `Sync.parseEntries` check).
pub fn check_path_prefix_collisions<'a, I>(paths: I) -> Result<(), String>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut all_paths: Vec<&'a str> = Vec::new();
    let mut lower_set: HashSet<String> = HashSet::new();
    for p in paths {
        all_paths.push(p);
        lower_set.insert(p.to_lowercase());
    }
    for p in all_paths {
        for (idx, _) in p.rmatch_indices('/') {
            if idx > 0 && lower_set.contains(&p[..idx].to_lowercase()) {
                return Err(format!(
                    "'{}' is both a file and a parent folder (collides with '{p}')",
                    &p[..idx]
                ));
            }
        }
    }
    Ok(())
}

/// Validates that `disabled: true` entries do not already end in `.disabled`, that `<path>.disabled`
/// is a valid relative path, and that neither `<path>` nor `<path>.disabled` collides with any other
/// entry (as a duplicate or file/folder prefix collision).
pub fn check_manifest_entry_paths<'a, I>(entries: I) -> Result<(), String>
where
    I: IntoIterator<Item = (&'a str, bool)>,
{
    // Maps lowercase path -> (source_entry_path, is_disabled_sibling)
    let mut seen_ci: HashMap<String, (String, bool)> = HashMap::new();
    let mut effective_paths: Vec<String> = Vec::new();
    for (p, disabled) in entries {
        check_path(p).map_err(|e| format!("bad path '{p}': {e}"))?;
        let lower = p.to_lowercase();
        if let Some((prev, prev_is_dis)) = seen_ci.get(&lower) {
            if *prev_is_dis {
                return Err(format!(
                    "path '{p}' collides with disabled sibling of '{prev}'"
                ));
            }
            return Err(format!("duplicate path '{p}'"));
        }
        seen_ci.insert(lower.clone(), (p.to_string(), false));
        effective_paths.push(p.to_string());
        if disabled {
            if lower.ends_with(".disabled") {
                return Err(format!(
                    "disabled entry '{p}' must not already end with '.disabled'"
                ));
            }
            let dis_path = format!("{p}.disabled");
            check_path(&dis_path).map_err(|e| format!("bad disabled path '{dis_path}': {e}"))?;
            let dis_lower = dis_path.to_lowercase();
            if let Some((prev, _)) = seen_ci.get(&dis_lower) {
                return Err(format!(
                    "disabled path '{dis_path}' collides with another entry ('{prev}')"
                ));
            }
            seen_ci.insert(dis_lower, (p.to_string(), true));
            effective_paths.push(dis_path);
        }
    }
    check_path_prefix_collisions(effective_paths.iter().map(String::as_str))?;
    Ok(())
}

/// Validates a `clean` folder entry (same relative path rules, must not be empty).
pub fn check_clean_dir(d: &str) -> Result<(), String> {
    check_path(d)
}

/// Case-insensitive whole-path glob with standard globstar semantics:
/// `*` stays within one path segment, `?` matches one non-`/` char,
/// `**/` (at start or after `/`) matches zero or more directory segments,
/// and `**` elsewhere matches across segments.
pub fn glob_to_regex(glob: &str) -> Result<Regex, String> {
    let chars: Vec<char> = glob.chars().collect();
    let mut out = String::from("(?i)^");
    let mut i = 0;
    while i < chars.len() {
        if i + 1 < chars.len() && chars[i] == '*' && chars[i + 1] == '*' {
            let at_seg_start = i == 0 || chars[i - 1] == '/';
            if at_seg_start && i + 2 < chars.len() && chars[i + 2] == '/' {
                out.push_str("(?:[^/]+/)*");
                i += 3;
                while i + 2 < chars.len()
                    && chars[i] == '*'
                    && chars[i + 1] == '*'
                    && chars[i + 2] == '/'
                {
                    i += 3;
                }
            } else {
                out.push_str(".*");
                i += 2;
                while i < chars.len() && chars[i] == '*' {
                    i += 1;
                }
            }
        } else if chars[i] == '*' {
            out.push_str("[^/]*");
            i += 1;
        } else if chars[i] == '?' {
            out.push_str("[^/]");
            i += 1;
        } else {
            out.push_str(&regex::escape(&chars[i].to_string()));
            i += 1;
        }
    }
    out.push('$');
    Regex::new(&out).map_err(|e| format!("invalid glob '{glob}': {e}"))
}

pub fn resolve_variants(pack: &PackConfig) -> Result<BTreeMap<String, ResolvedVariant>, String> {
    let mut raw = pack.variants.clone().unwrap_or_default();
    if raw.is_empty() {
        raw.insert("full".to_string(), VariantConfig::default());
    }
    for name in raw.keys() {
        if !is_valid_variant_name(name) {
            return Err(format!("bad variant name '{name}'"));
        }
    }

    let mut resolved: HashMap<String, ResolvedVariant> = HashMap::new();

    fn resolve_one(
        name: &str,
        stack: &mut Vec<String>,
        raw: &BTreeMap<String, VariantConfig>,
        pack: &PackConfig,
        resolved: &mut HashMap<String, ResolvedVariant>,
    ) -> Result<ResolvedVariant, String> {
        if let Some(r) = resolved.get(name) {
            return Ok(r.clone());
        }
        if stack.iter().any(|s| s == name) {
            stack.push(name.to_string());
            return Err(format!("extends cycle: {}", stack.join(" -> ")));
        }
        let v = raw.get(name).ok_or_else(|| {
            let child = stack.last().map(String::as_str).unwrap_or("?");
            format!("variant '{child}' extends unknown variant '{name}'")
        })?;

        stack.push(name.to_string());
        let parent = if let Some(ref parent_name) = v.extends {
            resolve_one(parent_name, stack, raw, pack, resolved)?
        } else {
            ResolvedVariant {
                exclude: Vec::new(),
                overlays: Vec::new(),
                include: pack.include.clone(),
                clean: pack.clean.clone().unwrap_or_default(),
                disable_excluded_mods: false,
            }
        };
        stack.pop();

        let mut exclude = parent.exclude;
        exclude.extend(v.exclude.iter().cloned());
        let mut overlays = parent.overlays;
        if let Some(ref ov) = v.overlay {
            overlays.push(ov.clone());
        }
        let include = v.include.clone().unwrap_or(parent.include);
        let clean = v.clean.clone().unwrap_or(parent.clean);

        for c in &clean {
            check_clean_dir(c).map_err(|e| format!("[{name}] bad clean folder '{c}': {e}"))?;
        }

        let r = ResolvedVariant {
            exclude,
            overlays,
            include,
            clean,
            disable_excluded_mods: v.disable_excluded_mods,
        };
        resolved.insert(name.to_string(), r.clone());
        Ok(r)
    }

    let mut out = BTreeMap::new();
    for name in raw.keys() {
        let mut stack = Vec::new();
        let r = resolve_one(name, &mut stack, &raw, pack, &mut resolved)?;
        out.insert(name.clone(), r);
    }
    Ok(out)
}

/// Walks regular files under `base/rel_dirs`, skipping dotfiles/dot-dirs and rejecting symlinks escaping `base`.
fn walk_regular_files(
    base_canon: &Path,
    dir: &Path,
    rel_base: &Path,
    skip_dot_components: bool,
    visited_dirs: &mut HashSet<PathBuf>,
    out: &mut BTreeMap<String, (String, PathBuf)>,
) -> Result<(), String> {
    let dir_canon = fs::canonicalize(dir)
        .map_err(|e| format!("canonicalize dir {}: {e}", dir.display()))?;
    if !dir_canon.starts_with(base_canon) {
        return Err(format!(
            "directory '{}' escapes pack source directory",
            dir.display()
        ));
    }
    if !visited_dirs.insert(dir_canon.clone()) {
        return Err(format!(
            "symlink cycle detected at '{}'",
            dir.display()
        ));
    }
    let mut entries: Vec<fs::DirEntry> = fs::read_dir(dir)
        .map_err(|e| format!("read dir {}: {e}", dir.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("read dir entry in {}: {e}", dir.display()))?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let path = entry.path();
        let fname = entry.file_name();
        let fname_str = fname.to_string_lossy();
        if skip_dot_components && fname_str.starts_with('.') {
            continue;
        }
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("stat {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            let target = fs::canonicalize(&path)
                .map_err(|e| format!("broken symlink {}: {e}", path.display()))?;
            if !target.starts_with(base_canon) {
                return Err(format!(
                    "symlink '{}' escapes pack source directory",
                    path.display()
                ));
            }
            if target.is_dir() {
                walk_regular_files(base_canon, &path, rel_base, skip_dot_components, visited_dirs, out)?;
            } else if target.is_file() {
                insert_file(rel_base, &path, out)?;
            }
        } else if meta.is_dir() {
            walk_regular_files(base_canon, &path, rel_base, skip_dot_components, visited_dirs, out)?;
        } else if meta.is_file() {
            insert_file(rel_base, &path, out)?;
        }
    }
    visited_dirs.remove(&dir_canon);
    Ok(())
}

fn insert_file(
    rel_base: &Path,
    file: &Path,
    out: &mut BTreeMap<String, (String, PathBuf)>,
) -> Result<(), String> {
    let rel = file
        .strip_prefix(rel_base)
        .map_err(|e| format!("strip prefix {}: {e}", file.display()))?;
    let rel_posix = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/");
    let key = rel_posix.to_lowercase();
    if let Some((existing, _)) = out.get(&key)
        && existing != &rel_posix
    {
        return Err(format!(
            "case-insensitive path collision: '{existing}' and '{rel_posix}'"
        ));
    }
    out.insert(key, (rel_posix, file.to_path_buf()));
    Ok(())
}

/// Builds the file map `{ lowercase_path -> BuiltFile }` and returns warnings.
pub fn build_variant(
    src_dir: &Path,
    variant_name: &str,
    v: &ResolvedVariant,
) -> Result<(BTreeMap<String, BuiltFile>, Vec<String>), String> {
    let base_canon = fs::canonicalize(src_dir)
        .map_err(|e| format!("canonicalize {}: {e}", src_dir.display()))?;
    let mut warnings = Vec::new();
    let mut raw_files: BTreeMap<String, (String, PathBuf)> = BTreeMap::new();

    for inc in &v.include {
        check_path(inc).map_err(|e| format!("[{variant_name}] bad include folder '{inc}': {e}"))?;
        let top = src_dir.join(inc);
        if !top.is_dir() {
            warnings.push(format!(
                "[{variant_name}] include folder '{inc}' does not exist in {}",
                src_dir.display()
            ));
            continue;
        }
        let top_canon = fs::canonicalize(&top)
            .map_err(|e| format!("canonicalize include {}: {e}", top.display()))?;
        if !top_canon.starts_with(&base_canon) {
            return Err(format!(
                "[{variant_name}] include folder '{inc}' escapes pack source"
            ));
        }
        let mut visited = HashSet::new();
        walk_regular_files(&base_canon, &top, src_dir, true, &mut visited, &mut raw_files)?;
    }

    let mut files: BTreeMap<String, BuiltFile> = raw_files
        .into_iter()
        .map(|(k, (path, disk_path))| {
            (
                k,
                BuiltFile {
                    path,
                    disk_path,
                    disabled: false,
                },
            )
        })
        .collect();

    // Apply excludes (when disable_excluded_mods is true, excluded mods/*.jar are kept as disabled: true)
    for g in &v.exclude {
        let rx = glob_to_regex(g)?;
        let hits: Vec<String> = files
            .iter()
            .filter(|(_, bf)| !bf.disabled && rx.is_match(&bf.path))
            .map(|(k, _)| k.clone())
            .collect();
        if hits.is_empty() {
            let matched_disabled = files.values().any(|bf| bf.disabled && rx.is_match(&bf.path));
            if !matched_disabled {
                warnings.push(format!("[{variant_name}] exclude '{g}' matches nothing"));
            }
        }
        for k in hits {
            if v.disable_excluded_mods
                && let Some(bf) = files.get_mut(&k)
                && is_mod_jar(&bf.path)
            {
                bf.disabled = true;
            } else {
                files.remove(&k);
            }
        }
    }

    // Apply overlays in order (overlay files are never excluded/disabled and replace same-path case-insensitively)
    for ov in &v.overlays {
        check_path(ov).map_err(|e| format!("[{variant_name}] bad overlay folder '{ov}': {e}"))?;
        let ov_dir = src_dir.join(ov);
        if !ov_dir.is_dir() {
            return Err(format!(
                "[{variant_name}] overlay folder '{ov}' does not exist"
            ));
        }
        let ov_canon = fs::canonicalize(&ov_dir)
            .map_err(|e| format!("canonicalize overlay {}: {e}", ov_dir.display()))?;
        if !ov_canon.starts_with(&base_canon) {
            return Err(format!(
                "[{variant_name}] overlay folder '{ov}' escapes pack source"
            ));
        }
        let mut ov_files = BTreeMap::new();
        let mut ov_visited = HashSet::new();
        walk_regular_files(&base_canon, &ov_dir, &ov_dir, true, &mut ov_visited, &mut ov_files)?;
        for (k, (path, disk_path)) in ov_files {
            files.insert(
                k,
                BuiltFile {
                    path,
                    disk_path,
                    disabled: false,
                },
            );
        }
    }

    // Validate all final paths, `.disabled` siblings, and prefix collisions
    check_manifest_entry_paths(files.values().map(|bf| (bf.path.as_str(), bf.disabled)))
        .map_err(|e| format!("[{variant_name}] {e}"))?;
    if files.is_empty() && !v.clean.is_empty() {
        return Err(format!(
            "[{variant_name}] variant has 0 files but \"clean\" is set ({:?}), which the client rejects",
            v.clean
        ));
    }

    Ok((files, warnings))
}

pub fn validate_public_base_url(raw: &str, insecure_dev: bool) -> Result<String, String> {
    let parsed = url::Url::parse(raw).map_err(|e| format!("invalid PUBLIC_BASE_URL '{raw}': {e}"))?;
    let scheme = parsed.scheme();
    let host = parsed
        .host_str()
        .ok_or_else(|| format!("PUBLIC_BASE_URL '{raw}' has no host"))?;
    let is_local = host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "[::1]" || host == "::1";
    match scheme {
        "https" => {}
        "http" if is_local || insecure_dev => {}
        "http" => {
            return Err(format!(
                "refusing non-HTTPS PUBLIC_BASE_URL '{raw}': mods run with full access to players' PCs. \
                 Use https://, localhost/127.0.0.1, or pass --insecure-dev explicitly."
            ));
        }
        other => {
            return Err(format!(
                "PUBLIC_BASE_URL must use https:// (got scheme '{other}')"
            ));
        }
    }
    Ok(raw.trim_end_matches('/').to_string())
}

/// Strict HTTPS validator for production server boundaries (OIDC endpoints, signed manifest URLs, drafts).
/// Rejects ALL `http://` URLs (including loopback) unless `insecure_dev` is explicitly enabled.
pub fn validate_https_only_url(raw: &str, insecure_dev: bool) -> Result<url::Url, String> {
    let parsed = url::Url::parse(raw).map_err(|e| format!("invalid URL '{raw}': {e}"))?;
    if parsed.host_str().is_none() {
        return Err(format!("URL '{raw}' has no host"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!("URL '{raw}' must not contain userinfo"));
    }
    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" if insecure_dev => Ok(parsed),
        "http" => Err(format!(
            "refusing non-HTTPS URL '{raw}' (strict https:// required unless --insecure-dev is enabled)"
        )),
        other => Err(format!("disallowed URL scheme '{other}' in '{raw}'")),
    }
}

/// Strictly validates that `raw` is an HTTPS URL on `cdn.modrinth.com` with default port and no userinfo.
pub fn is_modrinth_cdn_url(raw: &str) -> bool {
    let Ok(parsed) = url::Url::parse(raw) else {
        return false;
    };
    parsed.scheme() == "https"
        && parsed.host_str() == Some("cdn.modrinth.com")
        && parsed.port().is_none()
        && parsed.username().is_empty()
        && parsed.password().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_validation_rules() {
        assert!(check_path("mods/sodium-0.6.5.jar").is_ok());
        assert!(check_path("config/sub/foo.json").is_ok());
        assert!(check_path("/mods/a.jar").is_err());
        assert!(check_path("mods\\a.jar").is_err());
        assert!(check_path("mods/../a.jar").is_err());
        assert!(check_path("mods/./a.jar").is_err());
        assert!(check_path("mods//a.jar").is_err());
        assert!(check_path(".packsync/state.json").is_err());
        assert!(check_path(".PACKSYNC/x").is_err());
        assert!(check_path("packsync.jar").is_err());
        assert!(check_path("PACKSYNC.JAR").is_err());
        assert!(check_path("mods/CON.jar").is_err());
        assert!(check_path("mods/CON .jar").is_err());
        assert!(check_path("mods/nul   .txt").is_err());
        assert!(check_path("mods/nul").is_err());
        assert!(check_path("mods/bad?.jar").is_err());
        assert!(check_path("mods/trailing.").is_err());
        assert!(check_path("mods/trailing ").is_err());
        assert!(check_path("mods/c:d.jar").is_err());
        assert!(check_path("mods/del\x7f.jar").is_err());
        assert!(check_path("mods/csi\u{009b}2J.jar").is_err());
        assert!(check_path("mods/bidi\u{202e}jar.exe").is_err());
    }

    #[test]
    fn prefix_collision_rejected_case_insensitively() {
        assert!(check_path_prefix_collisions(["config/a.json", "config/b/c.json"]).is_ok());
        assert!(check_path_prefix_collisions(["config/foo", "config/foo/bar.json"]).is_err());
        assert!(check_path_prefix_collisions(["CONFIG/FOO", "config/foo/sub/bar.json"]).is_err());
        assert!(check_path_prefix_collisions(["config/foo", "config/foobar/baz.json"]).is_ok());
    }

    #[test]
    fn pack_and_variant_name_rules() {
        assert!(is_valid_pack_name("survival-1.21.1"));
        assert!(is_valid_pack_name("a"));
        assert!(!is_valid_pack_name("foo."));
        assert!(!is_valid_pack_name("con"));
        assert!(!is_valid_pack_name("nul.pack"));
        assert!(!is_valid_pack_name(&"a".repeat(65)));
        assert!(is_valid_variant_name("full"));
        assert!(!is_valid_variant_name("aux"));
        assert!(!is_valid_variant_name("com1"));
        assert!(!is_valid_variant_name(&"v".repeat(65)));
    }

    #[test]
    fn glob_matching() {
        let rx1 = glob_to_regex("mods/iris-*.jar").unwrap();
        assert!(rx1.is_match("mods/iris-1.8.jar"));
        assert!(rx1.is_match("MODS/IRIS-1.8.JAR"));
        assert!(!rx1.is_match("mods/sub/iris-1.8.jar"));

        let rx2 = glob_to_regex("shaderpacks/**").unwrap();
        assert!(rx2.is_match("shaderpacks/a/b/c.zip"));
        assert!(!rx2.is_match("shaderpacks2/a.zip"));

        // Standard globstar semantics: `**/` matches zero or more directory segments
        let rx3 = glob_to_regex("mods/**/*.jar").unwrap();
        assert!(rx3.is_match("mods/iris.jar"));
        assert!(rx3.is_match("mods/1.21.1/iris.jar"));
        assert!(rx3.is_match("mods/a/b/iris.jar"));
        assert!(!rx3.is_match("mods-extra/iris.jar"));
        assert!(!rx3.is_match("mods/iris.zip"));

        let rx4 = glob_to_regex("**/iris-*.jar").unwrap();
        assert!(rx4.is_match("iris-1.8.jar"));
        assert!(rx4.is_match("mods/iris-1.8.jar"));
        assert!(rx4.is_match("a/b/iris-1.8.jar"));
        assert!(!rx4.is_match("myiris-1.8.jar"));

        let rx5 = glob_to_regex("foo**/bar.jar").unwrap();
        assert!(rx5.is_match("foo/bar.jar"));
        assert!(rx5.is_match("foobar/bar.jar"));
        assert!(rx5.is_match("foo/sub/bar.jar"));
        assert!(!rx5.is_match("fooxbar.jar"));

        let rx6 = glob_to_regex("mods/**/**/iris-*.jar").unwrap();
        assert!(rx6.is_match("mods/iris-1.8.jar"));
        assert!(rx6.is_match("mods/a/b/iris-1.8.jar"));
        assert!(!rx6.is_match("mods-extra/iris-1.8.jar"));
    }

    #[test]
    fn extends_cycle_rejected() {
        let mut variants = BTreeMap::new();
        variants.insert(
            "a".into(),
            VariantConfig {
                extends: Some("b".into()),
                ..Default::default()
            },
        );
        variants.insert(
            "b".into(),
            VariantConfig {
                extends: Some("a".into()),
                ..Default::default()
            },
        );
        let pack = PackConfig {
            name: "test".into(),
            minecraft: None,
            loader: None,
            description: None,
            include: vec!["mods".into()],
            clean: None,
            variants: Some(variants),
            modrinth: false,
            urls: BTreeMap::new(),
            expires_days: None,
            min_keys_revision: None,
            min_client_revision: None,
        };
        let err = resolve_variants(&pack).unwrap_err();
        assert!(err.contains("cycle"), "got: {err}");
    }

    #[test]
    fn include_symlink_escape_and_cycle_rejected() {
        use std::os::unix::fs::symlink;
        let outer = tempfile::tempdir().unwrap();
        let secret = outer.path().join("outside");
        fs::create_dir_all(&secret).unwrap();
        fs::write(secret.join("leak.txt"), b"secret").unwrap();

        let pack_dir = outer.path().join("pack");
        fs::create_dir_all(&pack_dir).unwrap();
        symlink(&secret, pack_dir.join("mods")).unwrap();

        let rv = ResolvedVariant {
            exclude: vec![],
            overlays: vec![],
            include: vec!["mods".into()],
            clean: vec![],
            disable_excluded_mods: false,
        };
        let err = build_variant(&pack_dir, "full", &rv).unwrap_err();
        assert!(err.contains("escapes"), "expected symlink escape error, got: {err}");

        // Cycle test inside valid include dir
        let pack_dir2 = outer.path().join("pack2");
        fs::create_dir_all(pack_dir2.join("mods/sub")).unwrap();
        symlink(pack_dir2.join("mods"), pack_dir2.join("mods/sub/loop")).unwrap();
        let err2 = build_variant(&pack_dir2, "full", &rv).unwrap_err();
        assert!(err2.contains("cycle"), "expected symlink cycle error, got: {err2}");
    }

    #[test]
    fn strict_https_and_modrinth_cdn_url_checks() {
        assert!(validate_https_only_url("https://packs.example.com/a", false).is_ok());
        assert!(validate_https_only_url("http://127.0.0.1:8080/a", false).is_err());
        assert!(validate_https_only_url("http://localhost:8080/a", false).is_err());
        assert!(validate_https_only_url("http://127.0.0.1:8080/a", true).is_ok());
        assert!(validate_https_only_url("file:///etc/passwd", true).is_err());

        assert!(is_modrinth_cdn_url("https://cdn.modrinth.com/data/abc/versions/1/mod.jar"));
        assert!(!is_modrinth_cdn_url("http://cdn.modrinth.com/data/abc/mod.jar"));
        assert!(!is_modrinth_cdn_url("https://cdn.modrinth.com.evil.com/mod.jar"));
        assert!(!is_modrinth_cdn_url("https://cdn.modrinth.com:8443/mod.jar"));
        assert!(!is_modrinth_cdn_url("https://user@cdn.modrinth.com/mod.jar"));
    }

    #[test]
    fn disable_excluded_mods_keeps_excluded_jars_disabled_and_is_per_variant() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path();
        fs::create_dir_all(src.join("mods")).unwrap();
        fs::create_dir_all(src.join("config")).unwrap();
        fs::create_dir_all(src.join("variants/lite/mods")).unwrap();
        fs::write(src.join("mods/core.jar"), b"core").unwrap();
        fs::write(src.join("mods/iris-1.8.jar"), b"iris").unwrap();
        fs::write(src.join("mods/dh-2.0.jar"), b"dh").unwrap();
        fs::write(src.join("config/keep.json"), b"{}").unwrap();
        fs::write(src.join("config/drop.json"), b"{}").unwrap();
        fs::write(src.join("variants/lite/mods/dh-2.0.jar"), b"dh-lite").unwrap();

        let mut variants = BTreeMap::new();
        variants.insert("full".into(), VariantConfig::default());
        variants.insert(
            "lite".into(),
            VariantConfig {
                exclude: vec![
                    "mods/iris-*.jar".into(),
                    "mods/dh-*.jar".into(),
                    "config/drop.json".into(),
                ],
                overlay: Some("variants/lite".into()),
                disable_excluded_mods: true,
                ..Default::default()
            },
        );
        variants.insert(
            "potato".into(),
            VariantConfig {
                extends: Some("lite".into()),
                // disable_excluded_mods defaults to false (NOT inherited from lite)
                ..Default::default()
            },
        );
        let pack = PackConfig {
            name: "demo".into(),
            minecraft: None,
            loader: None,
            description: None,
            include: vec!["mods".into(), "config".into()],
            clean: Some(vec!["mods".into()]),
            variants: Some(variants),
            modrinth: false,
            urls: BTreeMap::new(),
            expires_days: None,
            min_keys_revision: None,
            min_client_revision: None,
        };
        let resolved = resolve_variants(&pack).unwrap();
        assert!(resolved["lite"].disable_excluded_mods);
        assert!(!resolved["potato"].disable_excluded_mods);

        let (lite_files, _) = build_variant(src, "lite", &resolved["lite"]).unwrap();
        assert!(!lite_files["mods/core.jar"].disabled);
        assert!(lite_files["mods/iris-1.8.jar"].disabled);
        // Overlay overrides excluded mod back to enabled
        assert!(!lite_files["mods/dh-2.0.jar"].disabled);
        // Non-mod excluded file is still omitted
        assert!(!lite_files.contains_key("config/drop.json"));
        assert!(lite_files.contains_key("config/keep.json"));

        // Potato inherits excludes from lite, but with disable_excluded_mods=false omits iris
        let (potato_files, _) = build_variant(src, "potato", &resolved["potato"]).unwrap();
        assert!(!potato_files.contains_key("mods/iris-1.8.jar"));
        assert!(potato_files.contains_key("mods/dh-2.0.jar"));
        assert!(!potato_files["mods/dh-2.0.jar"].disabled);
    }

    #[test]
    fn disabled_path_collision_and_double_suffix_rejected() {
        assert!(check_manifest_entry_paths([("mods/iris.jar", true), ("mods/core.jar", false)]).is_ok());
        let err1 = check_manifest_entry_paths([("mods/iris.jar.disabled", true)]).unwrap_err();
        assert!(err1.contains(".disabled"), "got: {err1}");
        let err2 = check_manifest_entry_paths([
            ("mods/iris.jar", true),
            ("mods/iris.jar.disabled", false),
        ])
        .unwrap_err();
        assert!(err2.contains("collides"), "expected collision error regardless of order, got: {err2}");
        let err3 = check_manifest_entry_paths([
            ("mods/iris.jar.disabled", false),
            ("mods/iris.jar", true),
        ])
        .unwrap_err();
        assert!(err3.contains("collides"), "got: {err3}");
    }

    #[test]
    fn unicode_case_collisions_and_userinfo_urls_rejected() {
        // Unicode case-folding must align with Java Sync.java toLowerCase(Locale.ROOT)
        let err_dup = check_manifest_entry_paths([
            ("mods/Änderung.jar", false),
            ("mods/änderung.jar", false),
        ])
        .unwrap_err();
        assert!(err_dup.contains("duplicate"), "got: {err_dup}");

        let err_dis = check_manifest_entry_paths([
            ("mods/Änderung.jar", true),
            ("mods/änderung.jar.disabled", false),
        ])
        .unwrap_err();
        assert!(err_dis.contains("collides"), "got: {err_dis}");

        // Byte-length-changing Unicode fold (İ U+0130 -> "i\u{0307}") must detect prefix collision without panicking
        let err_pref = check_path_prefix_collisions(["mods/İ", "mods/i\u{0307}/sub.jar"]).unwrap_err();
        assert!(err_pref.contains("both a file and a parent folder"), "got: {err_pref}");

        // validate_https_only_url must reject embedded userinfo
        let err_u1 = validate_https_only_url("https://user@packs.example.com/files/a", false).unwrap_err();
        assert!(err_u1.contains("userinfo"), "got: {err_u1}");
        let err_u2 = validate_https_only_url("https://user:pass@packs.example.com/files/a", true).unwrap_err();
        assert!(err_u2.contains("userinfo"), "got: {err_u2}");
    }
}
