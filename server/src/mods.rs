use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use zip::ZipArchive;

const IGNORE_DEPS: &[&str] = &["minecraft", "java", "fabricloader", "quilt_loader"];

#[derive(Debug, Clone)]
pub enum ModLoader {
    FabricQuilt,
    ForgeNeoForge,
}

#[derive(Debug, Clone)]
pub struct ModMeta {
    pub loader: ModLoader,
    pub environment: String, // "client", "server", "*", or "unknown"
    pub ids: HashSet<String>,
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

fn inspect_nested_jar(bytes: &[u8], depth: u8, ids: &mut HashSet<String>) {
    if depth == 0 {
        return;
    }
    let Ok(mut z) = ZipArchive::new(Cursor::new(bytes)) else {
        return;
    };
    let mut jij_paths = Vec::new();
    if let Ok(mut f) = z.by_name("fabric.mod.json") {
        let mut buf = Vec::new();
        if f.read_to_end(&mut buf).is_ok()
            && let Some((_, sub_ids, _, sub_jij)) = parse_fabric_json(&buf)
        {
            ids.extend(sub_ids);
            jij_paths.extend(sub_jij);
        }
    } else if let Ok(mut f) = z.by_name("quilt.mod.json") {
        let mut buf = Vec::new();
        if f.read_to_end(&mut buf).is_ok()
            && let Some((_, sub_ids, _, sub_jij)) = parse_quilt_json(&buf)
        {
            ids.extend(sub_ids);
            jij_paths.extend(sub_jij);
        }
    }
    for jp in jij_paths {
        let clean = jp.trim_start_matches('/');
        if let Ok(mut f) = z.by_name(clean) {
            let mut nested = Vec::new();
            if f.read_to_end(&mut nested).is_ok() {
                inspect_nested_jar(&nested, depth - 1, ids);
            }
        }
    }
}

pub fn read_mod_metadata(jar_path: &Path) -> Option<ModMeta> {
    let f = File::open(jar_path).ok()?;
    let mut z = ZipArchive::new(f).ok()?;

    // Check Fabric
    let fabric_buf = z.by_name("fabric.mod.json").ok().and_then(|mut entry| {
        let mut buf = Vec::new();
        entry.read_to_end(&mut buf).ok().map(|_| buf)
    });
    if let Some(buf) = fabric_buf
        && let Some((env, mut ids, deps, jij)) = parse_fabric_json(&buf)
    {
        for jp in jij {
            let clean = jp.trim_start_matches('/');
            let nested = z.by_name(clean).ok().and_then(|mut nf| {
                let mut b = Vec::new();
                nf.read_to_end(&mut b).ok().map(|_| b)
            });
            if let Some(b) = nested {
                inspect_nested_jar(&b, 2, &mut ids);
            }
        }
        return Some(ModMeta {
            loader: ModLoader::FabricQuilt,
            environment: env,
            ids,
            depends: deps,
        });
    }

    // Check Quilt
    let quilt_buf = z.by_name("quilt.mod.json").ok().and_then(|mut entry| {
        let mut buf = Vec::new();
        entry.read_to_end(&mut buf).ok().map(|_| buf)
    });
    if let Some(buf) = quilt_buf
        && let Some((env, mut ids, deps, jij)) = parse_quilt_json(&buf)
    {
        for jp in jij {
            let clean = jp.trim_start_matches('/');
            let nested = z.by_name(clean).ok().and_then(|mut nf| {
                let mut b = Vec::new();
                nf.read_to_end(&mut b).ok().map(|_| b)
            });
            if let Some(b) = nested {
                inspect_nested_jar(&b, 2, &mut ids);
            }
        }
        return Some(ModMeta {
            loader: ModLoader::FabricQuilt,
            environment: env,
            ids,
            depends: deps,
        });
    }

    // Check Forge / NeoForge
    for toml_name in ["META-INF/neoforge.mods.toml", "META-INF/mods.toml"] {
        if let Ok(mut entry) = z.by_name(toml_name) {
            let mut text = String::new();
            if entry.read_to_string(&mut text).is_ok() {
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
                    depends: HashSet::new(),
                });
            }
        }
    }

    None
}

/// Runs client-side exclusion checks and dependency checks across all variants.
pub fn check_mods(
    variant_files: &BTreeMap<String, BTreeMap<String, (String, PathBuf)>>,
) -> Vec<String> {
    let mut warnings = Vec::new();

    // Baseline universe of all jars across variants (or `full` if present, plus union)
    let mut full_like: BTreeMap<String, (String, PathBuf)> = BTreeMap::new();
    for files in variant_files.values() {
        for (k, v) in files {
            full_like.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }

    let mut meta_map: HashMap<String, ModMeta> = HashMap::new();
    for (k, (p, f)) in &full_like {
        if p.to_ascii_lowercase().ends_with(".jar")
            && let Some(m) = read_mod_metadata(f)
        {
            meta_map.insert(k.clone(), m);
        }
    }

    for (vname, files) in variant_files {
        // 1. Check excluded jars against client-only metadata
        for (k, (p, _)) in &full_like {
            if files.contains_key(k) {
                continue;
            }
            if !p.to_ascii_lowercase().ends_with(".jar") {
                continue;
            }
            if let Some(m) = meta_map.get(k) {
                match m.loader {
                    ModLoader::FabricQuilt => {
                        if !m.environment.eq_ignore_ascii_case("client") {
                            warnings.push(format!(
                                "[{vname}] {p} is not client-only (environment=\"{}\"): {vname} players may be unable to join the server",
                                m.environment
                            ));
                        }
                    }
                    ModLoader::ForgeNeoForge => {
                        if !m.environment.eq_ignore_ascii_case("client") {
                            warnings.push(format!(
                                "[{vname}] note: {p} is a Forge/NeoForge mod without an explicit client-only flag; verify {vname} players can still join the server"
                            ));
                        }
                    }
                }
            }
        }

        // 2. Check missing dependencies in this variant
        let mut present_ids: HashSet<String> = HashSet::new();
        let mut variant_meta: HashMap<&str, ModMeta> = HashMap::new();
        for (k, (p, f)) in files {
            if p.to_ascii_lowercase().ends_with(".jar") {
                let m = if full_like.get(k).map(|(_, fp)| fp == f).unwrap_or(false) {
                    meta_map.get(k).cloned()
                } else {
                    read_mod_metadata(f)
                };
                if let Some(meta) = m {
                    present_ids.extend(meta.ids.iter().cloned());
                    variant_meta.insert(k.as_str(), meta);
                }
            }
        }
        let has_fabric_api = present_ids.contains("fabric-api") || present_ids.contains("fabric");
        for (k, (p, _)) in files {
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
                warnings.push(format!(
                    "[{vname}] {p} depends on '{dep}', which is not in this variant"
                ));
            }
        }
    }

    warnings
}
