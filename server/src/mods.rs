use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use zip::ZipArchive;

const IGNORE_DEPS: &[&str] = &["minecraft", "java", "fabricloader", "quilt_loader"];
const MAX_MOD_META_BYTES: u64 = 2 * 1024 * 1024; // 2 MiB cap for fabric.mod.json / quilt.mod.json / mods.toml
const MAX_NESTED_JAR_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB cap per nested Jar-in-Jar
const MAX_TOTAL_NESTED_JAR_BYTES: u64 = 32 * 1024 * 1024; // 32 MiB cumulative cap across all nested JARs
const MAX_NESTED_JARS: usize = 64;

fn read_bounded<R: Read>(r: R, limit: u64) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    r.take(limit + 1).read_to_end(&mut buf).ok()?;
    if buf.len() as u64 > limit {
        return None;
    }
    Some(buf)
}

#[derive(Debug, Clone)]
pub enum ModLoader {
    FabricQuilt,
    ForgeNeoForge,
}

#[derive(Debug, Clone)]
pub struct ModMeta {
    pub loader: ModLoader,
    pub environment: String, // "client", "server", "*", or "unknown"
    /// All mod IDs provided by this JAR (top-level + nested Jar-in-Jar).
    pub ids: HashSet<String>,
    /// Top-level mod IDs declared directly by this JAR (excluding nested Jar-in-Jar sub-modules).
    pub top_level_ids: HashSet<String>,
    pub depends: HashSet<String>,
}

fn parse_fabric_json(bytes: &[u8]) -> Option<(String, HashSet<String>, HashSet<String>, Vec<String>)> {
    let v: Value = serde_json::from_slice(bytes).ok()?;
    let env = v
        .get("environment")
        .and_then(Value::as_str)
        .unwrap_or("*")
        .to_string();
    let mut ids = HashSet::new();
    if let Some(id) = v.get("id").and_then(Value::as_str) {
        ids.insert(id.to_string());
    }
    if let Some(arr) = v.get("provides").and_then(Value::as_array) {
        for p in arr {
            if let Some(s) = p.as_str() {
                ids.insert(s.to_string());
            }
        }
    }
    let mut deps = HashSet::new();
    if let Some(obj) = v.get("depends").and_then(Value::as_object) {
        for k in obj.keys() {
            deps.insert(k.clone());
        }
    }
    let mut jij = Vec::new();
    if let Some(jars) = v.get("jars").and_then(Value::as_array) {
        for item in jars {
            if let Some(file) = item.get("file").and_then(Value::as_str) {
                jij.push(file.to_string());
            }
        }
    }
    Some((env, ids, deps, jij))
}

fn parse_quilt_json(bytes: &[u8]) -> Option<(String, HashSet<String>, HashSet<String>, Vec<String>)> {
    let v: Value = serde_json::from_slice(bytes).ok()?;
    let ql = v.get("quilt_loader")?;
    let env = v
        .get("minecraft")
        .and_then(|m| m.get("environment"))
        .and_then(Value::as_str)
        .or_else(|| {
            ql.get("minecraft")
                .and_then(|m| m.get("environment"))
                .and_then(Value::as_str)
        })
        .unwrap_or("*")
        .to_string();
    let mut ids = HashSet::new();
    if let Some(id) = ql.get("id").and_then(Value::as_str) {
        ids.insert(id.to_string());
    }
    if let Some(arr) = ql.get("provides").and_then(Value::as_array) {
        for p in arr {
            if let Some(s) = p.as_str() {
                ids.insert(s.to_string());
            } else if let Some(s) = p.get("id").and_then(Value::as_str) {
                ids.insert(s.to_string());
            }
        }
    }
    let mut deps = HashSet::new();
    if let Some(arr) = ql.get("depends").and_then(Value::as_array) {
        for d in arr {
            if let Some(s) = d.as_str() {
                deps.insert(s.to_string());
            } else if let Some(obj) = d.as_object() {
                let optional = obj
                    .get("optional")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if !optional
                    && let Some(id) = obj.get("id").and_then(Value::as_str)
                {
                    deps.insert(id.to_string());
                }
            }
        }
    }
    let mut jij = Vec::new();
    if let Some(jars) = ql.get("jars").and_then(Value::as_array) {
        for item in jars {
            if let Some(file) = item.as_str() {
                jij.push(file.to_string());
            }
        }
    }
    Some((env, ids, deps, jij))
}

fn inspect_nested_jar(
    bytes: &[u8],
    depth: u8,
    budget: &mut usize,
    byte_budget: &mut u64,
    ids: &mut HashSet<String>,
) {
    if depth == 0 || *budget == 0 || *byte_budget == 0 {
        return;
    }
    *budget -= 1;
    let Ok(mut z) = ZipArchive::new(Cursor::new(bytes)) else {
        return;
    };
    let mut jij_paths = Vec::new();
    if let Ok(f) = z.by_name("fabric.mod.json") {
        if let Some(buf) = read_bounded(f, MAX_MOD_META_BYTES)
            && let Some((_, sub_ids, _, sub_jij)) = parse_fabric_json(&buf)
        {
            ids.extend(sub_ids);
            jij_paths.extend(sub_jij);
        }
    } else if let Ok(f) = z.by_name("quilt.mod.json") {
        if let Some(buf) = read_bounded(f, MAX_MOD_META_BYTES)
            && let Some((_, sub_ids, _, sub_jij)) = parse_quilt_json(&buf)
        {
            ids.extend(sub_ids);
            jij_paths.extend(sub_jij);
        }
    }
    for jp in jij_paths {
        if *budget == 0 || *byte_budget == 0 {
            break;
        }
        let clean = jp.trim_start_matches('/');
        let cap = MAX_NESTED_JAR_BYTES.min(*byte_budget);
        if let Ok(f) = z.by_name(clean)
            && let Some(nested) = read_bounded(f, cap)
        {
            *byte_budget = byte_budget.saturating_sub(nested.len() as u64);
            inspect_nested_jar(&nested, depth - 1, budget, byte_budget, ids);
        }
    }
}

pub fn read_mod_metadata(jar_path: &Path) -> Option<ModMeta> {
    let f = File::open(jar_path).ok()?;
    let mut z = ZipArchive::new(f).ok()?;
    let mut budget = MAX_NESTED_JARS;
    let mut byte_budget = MAX_TOTAL_NESTED_JAR_BYTES;

    // Check Fabric
    let fabric_buf = z
        .by_name("fabric.mod.json")
        .ok()
        .and_then(|entry| read_bounded(entry, MAX_MOD_META_BYTES));
    if let Some(buf) = fabric_buf
        && let Some((env, mut ids, deps, jij)) = parse_fabric_json(&buf)
    {
        let top_level_ids = ids.clone();
        for jp in jij {
            if budget == 0 || byte_budget == 0 {
                break;
            }
            let clean = jp.trim_start_matches('/');
            let cap = MAX_NESTED_JAR_BYTES.min(byte_budget);
            let nested = z
                .by_name(clean)
                .ok()
                .and_then(|nf| read_bounded(nf, cap));
            if let Some(b) = nested {
                byte_budget = byte_budget.saturating_sub(b.len() as u64);
                inspect_nested_jar(&b, 2, &mut budget, &mut byte_budget, &mut ids);
            }
        }
        return Some(ModMeta {
            loader: ModLoader::FabricQuilt,
            environment: env,
            ids,
            top_level_ids,
            depends: deps,
        });
    }

    // Check Quilt
    let quilt_buf = z
        .by_name("quilt.mod.json")
        .ok()
        .and_then(|entry| read_bounded(entry, MAX_MOD_META_BYTES));
    if let Some(buf) = quilt_buf
        && let Some((env, mut ids, deps, jij)) = parse_quilt_json(&buf)
    {
        let top_level_ids = ids.clone();
        for jp in jij {
            if budget == 0 || byte_budget == 0 {
                break;
            }
            let clean = jp.trim_start_matches('/');
            let cap = MAX_NESTED_JAR_BYTES.min(byte_budget);
            let nested = z
                .by_name(clean)
                .ok()
                .and_then(|nf| read_bounded(nf, cap));
            if let Some(b) = nested {
                byte_budget = byte_budget.saturating_sub(b.len() as u64);
                inspect_nested_jar(&b, 2, &mut budget, &mut byte_budget, &mut ids);
            }
        }
        return Some(ModMeta {
            loader: ModLoader::FabricQuilt,
            environment: env,
            ids,
            top_level_ids,
            depends: deps,
        });
    }

    // Check Forge / NeoForge
    for toml_name in ["META-INF/neoforge.mods.toml", "META-INF/mods.toml"] {
        if let Ok(entry) = z.by_name(toml_name) {
            if let Some(bytes) = read_bounded(entry, MAX_MOD_META_BYTES)
                && let Ok(text) = String::from_utf8(bytes)
            {
                let lower = text.to_ascii_lowercase();
                let is_client_hint = lower.contains("displaytest=\"ignore_all_version\"")
                    || lower.contains("displaytest = \"ignore_all_version\"")
                    || lower.contains("displaytest=\"none\"")
                    || lower.contains("displaytest = \"none\"");
                return Some(ModMeta {
                    loader: ModLoader::ForgeNeoForge,
                    environment: if is_client_hint {
                        "client".into()
                    } else {
                        "unknown".into()
                    },
                    ids: HashSet::new(),
                    top_level_ids: HashSet::new(),
                    depends: HashSet::new(),
                });
            }
        }
    }

    None
}

/// Runs client-side exclusion checks and dependency checks across all variants.
pub fn check_mods(
    variant_files: &BTreeMap<String, BTreeMap<String, crate::validate::BuiltFile>>,
) -> Vec<String> {
    let mut warnings = Vec::new();

    // Baseline universe of all jars across variants (preferring `full`, else the variant with
    // the most enabled files, then total files, then alphabetically earliest name, plus union)
    let primary_variant: Option<&str> = if variant_files.contains_key("full") {
        Some("full")
    } else {
        variant_files
            .iter()
            .max_by(|(a_name, a_files), (b_name, b_files)| {
                let a_en = a_files.values().filter(|bf| !bf.disabled).count();
                let b_en = b_files.values().filter(|bf| !bf.disabled).count();
                a_en.cmp(&b_en)
                    .then_with(|| a_files.len().cmp(&b_files.len()))
                    .then_with(|| b_name.cmp(a_name))
            })
            .map(|(k, _)| k.as_str())
    };
    let mut full_like: BTreeMap<String, (String, PathBuf)> = BTreeMap::new();
    if let Some(pvn) = primary_variant
        && let Some(primary_files) = variant_files.get(pvn)
    {
        for (k, bf) in primary_files {
            full_like
                .entry(k.clone())
                .or_insert_with(|| (bf.path.clone(), bf.disk_path.clone()));
        }
    }
    for (vname, files) in variant_files {
        if primary_variant == Some(vname.as_str()) {
            continue;
        }
        for (k, bf) in files {
            full_like
                .entry(k.clone())
                .or_insert_with(|| (bf.path.clone(), bf.disk_path.clone()));
        }
    }

    let mut path_meta_cache: HashMap<PathBuf, Option<ModMeta>> = HashMap::new();
    let mut meta_map: HashMap<String, ModMeta> = HashMap::new();
    for (k, (p, f)) in &full_like {
        if p.to_ascii_lowercase().ends_with(".jar") {
            let m = path_meta_cache
                .entry(f.clone())
                .or_insert_with(|| read_mod_metadata(f))
                .clone();
            if let Some(meta) = m {
                meta_map.insert(k.clone(), meta);
            }
        }
    }

    // For omitted entries, ensure an alphabetically-earlier client-only overlay cannot mask a
    // non-client-only copy enabled in another variant (especially when no `full` variant exists).
    let mut omitted_meta_map: HashMap<String, ModMeta> = meta_map.clone();
    for (k, (p, _)) in &full_like {
        if !p.to_ascii_lowercase().ends_with(".jar") {
            continue;
        }
        if omitted_meta_map
            .get(k)
            .is_some_and(|m| !m.environment.eq_ignore_ascii_case("client"))
        {
            continue;
        }
        for files in variant_files.values() {
            let Some(bf) = files.get(k) else {
                continue;
            };
            if bf.disabled {
                continue;
            }
            let m = path_meta_cache
                .entry(bf.disk_path.clone())
                .or_insert_with(|| read_mod_metadata(&bf.disk_path));
            if let Some(meta) = m
                && !meta.environment.eq_ignore_ascii_case("client")
            {
                omitted_meta_map.insert(k.clone(), meta.clone());
                break;
            }
        }
    }

    for (vname, files) in variant_files {
        // 1. Check excluded (or default-disabled) jars against client-only metadata
        for (k, (p, full_disk_path)) in &full_like {
            let disabled_bf = match files.get(k) {
                Some(bf) if !bf.disabled => continue,
                Some(bf) => Some(bf),
                None => None,
            };
            if !p.to_ascii_lowercase().ends_with(".jar") {
                continue;
            }
            let meta_ref = match disabled_bf {
                Some(bf) if &bf.disk_path != full_disk_path => path_meta_cache
                    .entry(bf.disk_path.clone())
                    .or_insert_with(|| read_mod_metadata(&bf.disk_path))
                    .as_ref(),
                Some(_) => {
                    let own_meta = meta_map.get(k);
                    if own_meta.is_some_and(|m| !m.environment.eq_ignore_ascii_case("client")) {
                        own_meta
                    } else if omitted_meta_map
                        .get(k)
                        .is_some_and(|m| !m.environment.eq_ignore_ascii_case("client"))
                    {
                        omitted_meta_map.get(k)
                    } else {
                        own_meta
                    }
                }
                None => omitted_meta_map.get(k),
            };
            let display_path = disabled_bf.map_or(p.as_str(), |bf| bf.path.as_str());
            if let Some(m) = meta_ref {
                match m.loader {
                    ModLoader::FabricQuilt => {
                        if !m.environment.eq_ignore_ascii_case("client") {
                            warnings.push(format!(
                                "[{vname}] {display_path} is not client-only (environment=\"{}\"): {vname} players may be unable to join the server",
                                m.environment
                            ));
                        }
                    }
                    ModLoader::ForgeNeoForge => {
                        if !m.environment.eq_ignore_ascii_case("client") {
                            warnings.push(format!(
                                "[{vname}] note: {display_path} is a Forge/NeoForge mod without an explicit client-only flag; verify {vname} players can still join the server"
                            ));
                        }
                    }
                }
            }
        }

        // 2. Check missing dependencies among enabled mods in this variant
        let mut present_ids: HashSet<String> = HashSet::new();
        let mut disabled_ids: HashSet<String> = HashSet::new();
        let mut variant_meta: HashMap<&str, ModMeta> = HashMap::new();
        for (k, bf) in files {
            if bf.path.to_ascii_lowercase().ends_with(".jar") {
                let m = if full_like
                    .get(k)
                    .map(|(_, fp)| fp == &bf.disk_path)
                    .unwrap_or(false)
                {
                    meta_map.get(k).cloned()
                } else {
                    path_meta_cache
                        .entry(bf.disk_path.clone())
                        .or_insert_with(|| read_mod_metadata(&bf.disk_path))
                        .clone()
                };
                if let Some(meta) = m {
                    if bf.disabled {
                        disabled_ids.extend(meta.ids.iter().cloned());
                    } else {
                        present_ids.extend(meta.ids.iter().cloned());
                        variant_meta.insert(k.as_str(), meta);
                    }
                }
            }
        }
        let has_fabric_api = present_ids.contains("fabric-api") || present_ids.contains("fabric");
        let has_disabled_fabric_api =
            disabled_ids.contains("fabric-api") || disabled_ids.contains("fabric");
        for (k, bf) in files {
            if bf.disabled {
                continue;
            }
            let p = &bf.path;
            let Some(m) = variant_meta.get(k.as_str()) else {
                continue;
            };
            let mut missing: Vec<&String> = m
                .depends
                .iter()
                .filter(|d| {
                    !IGNORE_DEPS.contains(&d.as_str())
                        && !present_ids.contains(*d)
                        && !(has_fabric_api && d.starts_with("fabric-"))
                })
                .collect();
            missing.sort();
            for dep in missing {
                let is_disabled_dep = disabled_ids.contains(dep.as_str())
                    || (has_disabled_fabric_api && dep.starts_with("fabric-"));
                if is_disabled_dep {
                    warnings.push(format!(
                        "[{vname}] {p} depends on '{dep}', which is disabled by default in this variant"
                    ));
                } else {
                    warnings.push(format!(
                        "[{vname}] {p} depends on '{dep}', which is not in this variant"
                    ));
                }
            }
        }
    }

    warnings
}

/// Checks mod dependencies for a single variant given readable local JAR paths `(rel_path, disk_path, disabled)`.
/// When `complete_jar_set` is false (e.g. a Pack Builder draft with external/Modrinth CDN JARs not on disk),
/// only warns on dependencies satisfied by a mod that is disabled by default in this variant (avoiding
/// false positives for dependencies provided by remote CDN JARs).
pub fn check_variant_local_dependencies<'a, I>(
    vname: &str,
    entries: I,
    complete_jar_set: bool,
    meta_cache: &mut HashMap<PathBuf, Option<ModMeta>>,
) -> Vec<String>
where
    I: IntoIterator<Item = (&'a str, &'a Path, bool)>,
{
    let mut warnings = Vec::new();
    let mut present_ids: HashSet<String> = HashSet::new();
    let mut disabled_ids: HashSet<String> = HashSet::new();
    let mut enabled_mods: Vec<(&'a str, ModMeta)> = Vec::new();

    for (rel_path, disk_path, disabled) in entries {
        if !rel_path.to_ascii_lowercase().ends_with(".jar") {
            continue;
        }
        let m = meta_cache
            .entry(disk_path.to_path_buf())
            .or_insert_with(|| read_mod_metadata(disk_path))
            .clone();
        if let Some(meta) = m {
            if disabled {
                // When remote CDN JARs are absent from local inspection, exclude nested Jar-in-Jar
                // sub-modules from `disabled_ids` so common JiJ libraries (e.g. fabric-api-base)
                // bundled inside a disabled mod do not false-positive when an enabled CDN mod
                // (such as fabric-api) provides them.
                let dis_src = if complete_jar_set {
                    &meta.ids
                } else {
                    &meta.top_level_ids
                };
                disabled_ids.extend(dis_src.iter().cloned());
            } else {
                present_ids.extend(meta.ids.iter().cloned());
                enabled_mods.push((rel_path, meta));
            }
        }
    }

    let has_fabric_api = present_ids.contains("fabric-api") || present_ids.contains("fabric");
    let has_disabled_fabric_api =
        disabled_ids.contains("fabric-api") || disabled_ids.contains("fabric");

    for (rel_path, meta) in enabled_mods {
        let mut missing: Vec<&String> = meta
            .depends
            .iter()
            .filter(|d| {
                !IGNORE_DEPS.contains(&d.as_str())
                    && !present_ids.contains(*d)
                    && !(has_fabric_api && d.starts_with("fabric-"))
            })
            .collect();
        missing.sort();
        for dep in missing {
            let is_disabled_dep = disabled_ids.contains(dep.as_str())
                || (has_disabled_fabric_api && dep.starts_with("fabric-"));
            if is_disabled_dep {
                warnings.push(format!(
                    "[{vname}] {rel_path} depends on '{dep}', which is disabled by default in this variant"
                ));
            } else if complete_jar_set {
                warnings.push(format!(
                    "[{vname}] {rel_path} depends on '{dep}', which is not in this variant"
                ));
            }
        }
    }

    warnings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::validate::BuiltFile;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    fn write_fabric_jar(path: &Path, id: &str, env: &str, depends: &[&str]) {
        let f = File::create(path).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        zw.start_file("fabric.mod.json", SimpleFileOptions::default())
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
        zw.write_all(meta.to_string().as_bytes()).unwrap();
        zw.finish().unwrap();
    }

    #[test]
    fn check_mods_distinguishes_disabled_and_missing_dependencies() {
        let dir = tempfile::tempdir().unwrap();
        let iris = dir.path().join("iris.jar");
        let sodium = dir.path().join("sodium.jar");
        write_fabric_jar(&iris, "iris", "client", &["sodium", "missinglib"]);
        write_fabric_jar(&sodium, "sodium", "client", &[]);

        let mut lite = BTreeMap::new();
        lite.insert(
            "mods/iris.jar".into(),
            BuiltFile {
                path: "mods/iris.jar".into(),
                disk_path: iris,
                disabled: false,
            },
        );
        lite.insert(
            "mods/sodium.jar".into(),
            BuiltFile {
                path: "mods/sodium.jar".into(),
                disk_path: sodium,
                disabled: true,
            },
        );
        let mut all = BTreeMap::new();
        all.insert("lite".into(), lite);

        let warns = check_mods(&all);
        assert!(
            warns.iter().any(|w| w.contains("depends on 'sodium', which is disabled by default in this variant")),
            "expected disabled-by-default dependency warning, got: {warns:?}"
        );
        assert!(
            warns.iter().any(|w| w.contains("depends on 'missinglib', which is not in this variant")),
            "expected missing dependency warning, got: {warns:?}"
        );
    }

    #[test]
    fn check_mods_uses_full_and_entry_disk_path_for_non_client_only_warnings() {
        let dir = tempfile::tempdir().unwrap();
        let client_stub = dir.path().join("foo-client-stub.jar");
        let shared_mod = dir.path().join("foo-shared.jar");
        write_fabric_jar(&client_stub, "foo", "client", &[]);
        write_fabric_jar(&shared_mod, "foo", "*", &[]);

        // Alphabetically earlier variant `alpha` overlays mods/foo.jar with a client-only stub;
        // `full` has the shared JAR and `lite` disables the shared JAR.
        let mut alpha = BTreeMap::new();
        alpha.insert(
            "mods/foo.jar".into(),
            BuiltFile {
                path: "mods/foo.jar".into(),
                disk_path: client_stub,
                disabled: false,
            },
        );
        let mut full = BTreeMap::new();
        full.insert(
            "mods/foo.jar".into(),
            BuiltFile {
                path: "mods/foo.jar".into(),
                disk_path: shared_mod.clone(),
                disabled: false,
            },
        );
        let mut lite = BTreeMap::new();
        lite.insert(
            "mods/foo.jar".into(),
            BuiltFile {
                path: "mods/foo.jar".into(),
                disk_path: shared_mod,
                disabled: true,
            },
        );
        let mut all = BTreeMap::new();
        all.insert("alpha".into(), alpha);
        all.insert("full".into(), full);
        all.insert("lite".into(), lite);

        let warns = check_mods(&all);
        assert!(
            warns.iter().any(|w| w.contains("[lite] mods/foo.jar is not client-only")),
            "expected non-client-only warning for lite despite alpha overlay, got: {warns:?}"
        );
    }

    #[test]
    fn check_mods_omitted_warns_without_full_variant_despite_earlier_client_overlay() {
        let dir = tempfile::tempdir().unwrap();
        let client_stub = dir.path().join("foo-client-stub.jar");
        let shared_mod = dir.path().join("foo-shared.jar");
        let core_mod = dir.path().join("core.jar");
        write_fabric_jar(&client_stub, "foo", "client", &[]);
        write_fabric_jar(&shared_mod, "foo", "*", &[]);
        write_fabric_jar(&core_mod, "core", "*", &[]);

        // No `full` variant; `alpha` (alphabetically first) overlays a client-only stub,
        // `standard` has the shared JAR, and `lite` omits `mods/foo.jar`.
        let mut alpha = BTreeMap::new();
        alpha.insert(
            "mods/core.jar".into(),
            BuiltFile { path: "mods/core.jar".into(), disk_path: core_mod.clone(), disabled: false },
        );
        alpha.insert(
            "mods/foo.jar".into(),
            BuiltFile { path: "mods/foo.jar".into(), disk_path: client_stub, disabled: false },
        );
        let mut standard = BTreeMap::new();
        standard.insert(
            "mods/core.jar".into(),
            BuiltFile { path: "mods/core.jar".into(), disk_path: core_mod.clone(), disabled: false },
        );
        standard.insert(
            "mods/foo.jar".into(),
            BuiltFile { path: "mods/foo.jar".into(), disk_path: shared_mod, disabled: false },
        );
        let mut lite = BTreeMap::new();
        lite.insert(
            "mods/core.jar".into(),
            BuiltFile { path: "mods/core.jar".into(), disk_path: core_mod, disabled: false },
        );

        let mut all = BTreeMap::new();
        all.insert("alpha".into(), alpha);
        all.insert("standard".into(), standard);
        all.insert("lite".into(), lite);

        let warns = check_mods(&all);
        assert!(
            warns.iter().any(|w| w.contains("[lite] mods/foo.jar is not client-only")),
            "expected non-client-only warning for omitted mod in lite despite alpha stub, got: {warns:?}"
        );
    }

    #[test]
    fn check_mods_uses_disabled_entry_path_casing_and_local_dep_helper() {
        let dir = tempfile::tempdir().unwrap();
        let iris = dir.path().join("iris.jar");
        let sodium = dir.path().join("sodium.jar");
        let shared = dir.path().join("shared.jar");
        write_fabric_jar(&iris, "iris", "client", &["sodium", "cdnlib"]);
        write_fabric_jar(&sodium, "sodium", "client", &[]);
        write_fabric_jar(&shared, "shared", "*", &[]);

        let mut full = BTreeMap::new();
        full.insert(
            "mods/shared.jar".into(),
            BuiltFile { path: "mods/Shared.jar".into(), disk_path: shared.clone(), disabled: false },
        );
        let mut lite = BTreeMap::new();
        lite.insert(
            "mods/shared.jar".into(),
            BuiltFile { path: "mods/shared.jar".into(), disk_path: shared, disabled: true },
        );
        let mut all = BTreeMap::new();
        all.insert("full".into(), full);
        all.insert("lite".into(), lite);

        let warns = check_mods(&all);
        assert!(
            warns.iter().any(|w| w.contains("[lite] mods/shared.jar is not client-only")),
            "expected disabled entry's own path casing in warning, got: {warns:?}"
        );

        let mut cache = HashMap::new();
        let partial = check_variant_local_dependencies(
            "lite",
            [
                ("mods/iris.jar", iris.as_path(), false),
                ("mods/sodium.jar", sodium.as_path(), true),
            ],
            false,
            &mut cache,
        );
        assert!(
            partial.iter().any(|w| w.contains("depends on 'sodium', which is disabled by default")),
            "expected disabled dep warning, got: {partial:?}"
        );
        assert!(
            !partial.iter().any(|w| w.contains("cdnlib")),
            "incomplete jar set must not false-positive on missing CDN dep: {partial:?}"
        );

        let complete = check_variant_local_dependencies(
            "lite",
            [
                ("mods/iris.jar", iris.as_path(), false),
                ("mods/sodium.jar", sodium.as_path(), true),
            ],
            true,
            &mut cache,
        );
        assert!(
            complete.iter().any(|w| w.contains("depends on 'cdnlib', which is not in this variant")),
            "complete jar set should report missing dep: {complete:?}"
        );
    }

    fn write_fabric_jar_with_jij(
        path: &Path,
        id: &str,
        env: &str,
        depends: &[&str],
        nested_id: &str,
    ) {
        let mut nested_buf = std::io::Cursor::new(Vec::new());
        {
            let mut nzw = zip::ZipWriter::new(&mut nested_buf);
            nzw.start_file("fabric.mod.json", SimpleFileOptions::default())
                .unwrap();
            let nmeta = serde_json::json!({
                "schemaVersion": 1,
                "id": nested_id,
                "environment": "*",
            });
            nzw.write_all(nmeta.to_string().as_bytes()).unwrap();
            nzw.finish().unwrap();
        }
        let nested_bytes = nested_buf.into_inner();

        let f = File::create(path).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        zw.start_file("fabric.mod.json", SimpleFileOptions::default())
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
            "jars": [{ "file": "META-INF/jars/nested.jar" }],
        });
        zw.write_all(meta.to_string().as_bytes()).unwrap();
        zw.start_file("META-INF/jars/nested.jar", SimpleFileOptions::default())
            .unwrap();
        zw.write_all(&nested_bytes).unwrap();
        zw.finish().unwrap();
    }

    #[test]
    fn check_variant_local_dependencies_ignores_nested_jij_disabled_ids_when_incomplete() {
        let dir = tempfile::tempdir().unwrap();
        let custom = dir.path().join("custom.jar");
        let opt = dir.path().join("opt.jar");
        write_fabric_jar(&custom, "custom", "client", &["fabric-api-base", "optlib"]);
        write_fabric_jar_with_jij(&opt, "optlib", "client", &[], "fabric-api-base");

        let mut cache = HashMap::new();
        // Incomplete set (e.g. fabric-api is enabled via Modrinth CDN): warn on top-level disabled
        // dep `optlib`, but do not false-positive on nested JiJ `fabric-api-base`.
        let partial = check_variant_local_dependencies(
            "lite",
            [
                ("mods/custom.jar", custom.as_path(), false),
                ("mods/opt.jar", opt.as_path(), true),
            ],
            false,
            &mut cache,
        );
        assert!(
            partial.iter().any(|w| w.contains("'optlib'") && w.contains("disabled by default")),
            "expected top-level disabled dep warning, got: {partial:?}"
        );
        assert!(
            !partial.iter().any(|w| w.contains("'fabric-api-base'")),
            "incomplete set must not false-positive on nested JiJ dep from disabled local jar: {partial:?}"
        );

        // Complete local set: all JARs are inspected locally, so missing/disabled JiJ dep IS reported.
        let complete = check_variant_local_dependencies(
            "lite",
            [
                ("mods/custom.jar", custom.as_path(), false),
                ("mods/opt.jar", opt.as_path(), true),
            ],
            true,
            &mut cache,
        );
        assert!(
            complete.iter().any(|w| w.contains("'fabric-api-base'") && w.contains("disabled by default")),
            "complete set should report disabled JiJ dep: {complete:?}"
        );
    }

    #[test]
    fn check_mods_prefers_enabled_file_count_over_alphabetical_disabled_variant() {
        let dir = tempfile::tempdir().unwrap();
        let core = dir.path().join("core.jar");
        let shared = dir.path().join("shared.jar");
        write_fabric_jar(&core, "core", "*", &[]);
        write_fabric_jar(&shared, "shared", "*", &[]);

        // No `full` variant; `alpha` ties in total files (2) with `standard` (2),
        // but `alpha` has 1 disabled file while `standard` has 2 enabled files.
        let mut alpha = BTreeMap::new();
        alpha.insert(
            "mods/core.jar".into(),
            BuiltFile { path: "mods/core.jar".into(), disk_path: core.clone(), disabled: false },
        );
        alpha.insert(
            "mods/shared.jar".into(),
            BuiltFile { path: "mods/SHARED_ALPHA.jar".into(), disk_path: shared.clone(), disabled: true },
        );
        let mut standard = BTreeMap::new();
        standard.insert(
            "mods/core.jar".into(),
            BuiltFile { path: "mods/core.jar".into(), disk_path: core.clone(), disabled: false },
        );
        standard.insert(
            "mods/shared.jar".into(),
            BuiltFile { path: "mods/Shared.jar".into(), disk_path: shared, disabled: false },
        );
        let mut stripped = BTreeMap::new();
        stripped.insert(
            "mods/core.jar".into(),
            BuiltFile { path: "mods/core.jar".into(), disk_path: core, disabled: false },
        );
        let mut all = BTreeMap::new();
        all.insert("alpha".into(), alpha);
        all.insert("standard".into(), standard);
        all.insert("stripped".into(), stripped);

        let warns = check_mods(&all);
        assert!(
            warns.iter().any(|w| w.contains("[stripped] mods/Shared.jar is not client-only")),
            "expected all-enabled `standard` variant to win tie over disabled-heavy `alpha`, got: {warns:?}"
        );
    }

    #[test]
    fn check_mods_disabled_client_base_warns_when_sibling_enables_non_client_overlay() {
        let dir = tempfile::tempdir().unwrap();
        let client_base = dir.path().join("foo-client.jar");
        let shared_overlay = dir.path().join("foo-shared.jar");
        write_fabric_jar(&client_base, "foo", "client", &[]);
        write_fabric_jar(&shared_overlay, "foo", "*", &[]);

        let mut full = BTreeMap::new();
        full.insert(
            "mods/foo.jar".into(),
            BuiltFile { path: "mods/foo.jar".into(), disk_path: client_base.clone(), disabled: false },
        );
        let mut server_req = BTreeMap::new();
        server_req.insert(
            "mods/foo.jar".into(),
            BuiltFile { path: "mods/foo.jar".into(), disk_path: shared_overlay, disabled: false },
        );
        let mut lite = BTreeMap::new();
        lite.insert(
            "mods/foo.jar".into(),
            BuiltFile { path: "mods/foo.jar".into(), disk_path: client_base, disabled: true },
        );
        let mut all = BTreeMap::new();
        all.insert("full".into(), full);
        all.insert("server_req".into(), server_req);
        all.insert("lite".into(), lite);

        let warns = check_mods(&all);
        assert!(
            warns.iter().any(|w| w.contains("[lite] mods/foo.jar is not client-only")),
            "expected non-client-only warning when lite disables client base copy overlaid with '*' in sibling variant, got: {warns:?}"
        );
    }
}
