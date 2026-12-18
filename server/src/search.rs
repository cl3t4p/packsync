use crate::crypto::{CTX_MANIFEST, HybridPublicKey, verify_envelope};
use crate::publish::{read_existing_index, read_existing_manifest};
use crate::storage::decode_envelope_payload;
use rusqlite::{Connection, params};
use serde::Serialize;
use std::collections::HashSet;
use std::path::Path;

#[derive(Debug, Clone, Serialize)]
pub struct PackSearchHit {
    pub name: String,
    pub score: f64,
    pub matched_files: Vec<String>,
}

pub fn init_fts_tables(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS packs_fts_meta (
             k TEXT PRIMARY KEY,
             v TEXT NOT NULL
         );
         CREATE VIRTUAL TABLE IF NOT EXISTS packs_fts USING fts5(
             pack_name,
             minecraft,
             loader,
             description,
             variants_text,
             files_text,
             signers_text,
             tokenize = 'unicode61 tokenchars ''._-'''
         );",
    )
    .map_err(|e| format!("init FTS5 tables: {e}"))
}

pub struct FtsPackRow {
    pub pack_name: String,
    pub minecraft: String,
    pub loader: String,
    pub description: String,
    pub variants_text: String,
    pub files_text: String,
    pub signers_text: String,
}

/// Reads and cryptographically verifies all manifests on disk WITHOUT holding any SQLite lock.
pub fn collect_fts_snapshot(
    data_dir: &Path,
    trusted_keys: &[HybridPublicKey],
) -> (Option<String>, Vec<FtsPackRow>) {
    let idx_path = data_dir.join("packs").join("index.json");
    let Some(index) = read_existing_index(&idx_path) else {
        return (None, Vec::new());
    };
    let mut rows = Vec::with_capacity(index.packs.len());
    for p in &index.packs {
        let mut variant_names = Vec::new();
        let mut file_paths = HashSet::new();
        let mut signers = HashSet::new();

        for vn in p.variants.keys() {
            variant_names.push(vn.clone());
            let mf_path = data_dir.join("packs").join(&p.name).join(vn).join("manifest.json");
            if let Some(mf) = read_existing_manifest(&mf_path) {
                for f in &mf.files {
                    file_paths.insert(f.path.clone());
                }
            }
            if let Ok((env, _)) = decode_envelope_payload(&mf_path)
                && let Ok((_, kid)) = verify_envelope(&env, CTX_MANIFEST, trusted_keys)
            {
                signers.insert(kid.clone());
                if let Some(lbl) = trusted_keys
                    .iter()
                    .find(|k| k.key_id == kid)
                    .and_then(|k| k.label.as_deref())
                {
                    signers.insert(lbl.to_string());
                }
            }
        }

        let mut files_sorted: Vec<String> = file_paths.into_iter().collect();
        files_sorted.sort();
        let mut signers_sorted: Vec<String> = signers.into_iter().collect();
        signers_sorted.sort();

        // Index both full paths and space-separated path segments so both `mods/sodium` and `sodium` match
        let files_text = files_sorted
            .iter()
            .map(|p| format!("{p} {}", p.replace(['/', '-', '_', '.'], " ")))
            .collect::<Vec<_>>()
            .join("\n");

        rows.push(FtsPackRow {
            pack_name: p.name.clone(),
            minecraft: p.minecraft.clone().unwrap_or_default(),
            loader: p.loader.clone().unwrap_or_default(),
            description: p.description.clone().unwrap_or_default(),
            variants_text: variant_names.join(" "),
            files_text,
            signers_text: signers_sorted.join(" "),
        });
    }
    (Some(index.revision.to_string()), rows)
}

/// Writes a pre-collected FTS snapshot into SQLite in a single fast transaction.
pub fn write_fts_snapshot(
    conn: &Connection,
    index_rev: Option<&str>,
    rows: &[FtsPackRow],
) -> Result<usize, String> {
    init_fts_tables(conn)?;
    let tx = conn
        .unchecked_transaction()
        .map_err(|e| format!("begin FTS tx: {e}"))?;
    tx.execute("DELETE FROM packs_fts", [])
        .map_err(|e| format!("clear packs_fts: {e}"))?;

    for row in rows {
        tx.execute(
            "INSERT INTO packs_fts (pack_name, minecraft, loader, description, variants_text, files_text, signers_text)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                row.pack_name,
                row.minecraft,
                row.loader,
                row.description,
                row.variants_text,
                row.files_text,
                row.signers_text,
            ],
        )
        .map_err(|e| format!("insert FTS row for {}: {e}", row.pack_name))?;
    }
    if let Some(rev_str) = index_rev {
        tx.execute(
            "INSERT INTO packs_fts_meta (k, v) VALUES ('index_revision', ?1)
             ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            params![rev_str],
        )
        .map_err(|e| format!("update FTS meta: {e}"))?;
    } else {
        tx.execute("DELETE FROM packs_fts_meta WHERE k = 'index_revision'", [])
            .map_err(|e| format!("clear FTS meta: {e}"))?;
    }
    tx.commit().map_err(|e| format!("commit FTS tx: {e}"))?;
    Ok(rows.len())
}

/// Rebuilds `packs_fts` from `data/packs/` (idempotent; fast for hundreds of packs).
pub fn rebuild_packs_fts(
    conn: &Connection,
    data_dir: &Path,
    trusted_keys: &[HybridPublicKey],
) -> Result<usize, String> {
    let (rev, rows) = collect_fts_snapshot(data_dir, trusted_keys);
    write_fts_snapshot(conn, rev.as_deref(), &rows)
}

pub fn stored_fts_revision(conn: &Connection) -> Result<String, String> {
    init_fts_tables(conn)?;
    let stored_rev: String = conn
        .query_row(
            "SELECT v FROM packs_fts_meta WHERE k = 'index_revision'",
            [],
            |r| r.get(0),
        )
        .unwrap_or_default();
    Ok(stored_rev)
}

/// Ensures `packs_fts` matches the current on-disk `packs/index.json` revision.
pub fn ensure_fts_fresh(
    conn: &Connection,
    data_dir: &Path,
    trusted_keys: &[HybridPublicKey],
) -> Result<(), String> {
    let disk_rev = read_existing_index(&data_dir.join("packs/index.json"))
        .map(|i| i.revision.to_string())
        .unwrap_or_default();
    if disk_rev != stored_fts_revision(conn)? {
        rebuild_packs_fts(conn, data_dir, trusted_keys)?;
    }
    Ok(())
}

/// Runs only the SQLite FTS5 MATCH query (returning `(pack_name, bm25_score)`), without disk I/O.
pub fn query_fts_matches(conn: &Connection, fts_expr: &str) -> Result<Vec<(String, f64)>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT pack_name, bm25(packs_fts, 10.0, 4.0, 3.0, 2.0, 2.0, 1.5, 1.0) AS score
             FROM packs_fts
             WHERE packs_fts MATCH ?1
             ORDER BY score ASC, pack_name ASC
             LIMIT 100",
        )
        .map_err(|e| format!("prepare FTS query: {e}"))?;
    let rows = stmt
        .query_map(params![fts_expr], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, f64>(1)?))
        })
        .map_err(|e| format!("run FTS query: {e}"))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|e| e.to_string())?);
    }
    Ok(out)
}

/// Attaches up to 8 matching file paths from on-disk manifests for each FTS hit (no SQLite lock needed).
pub fn hydrate_search_hits(
    data_dir: &Path,
    matches: Vec<(String, f64)>,
    terms: &[String],
) -> Vec<PackSearchHit> {
    let lower_terms: Vec<String> = terms.iter().map(|t| t.to_ascii_lowercase()).collect();
    let idx = read_existing_index(&data_dir.join("packs/index.json"));
    let mut out = Vec::with_capacity(matches.len());
    for (name, score) in matches {
        let mut matched_files = Vec::new();
        let mut seen = HashSet::new();
        if let Some(ref index) = idx
            && let Some(p) = index.packs.iter().find(|p| p.name == name)
        {
            for vn in p.variants.keys() {
                let mf_path = data_dir.join("packs").join(&name).join(vn).join("manifest.json");
                if let Some(mf) = read_existing_manifest(&mf_path) {
                    for f in &mf.files {
                        let pl = f.path.to_ascii_lowercase();
                        if lower_terms.iter().any(|t| pl.contains(t)) && seen.insert(pl) {
                            matched_files.push(f.path.clone());
                            if matched_files.len() >= 8 {
                                break;
                            }
                        }
                    }
                }
                if matched_files.len() >= 8 {
                    break;
                }
            }
        }
        matched_files.sort();
        out.push(PackSearchHit {
            name,
            score,
            matched_files,
        });
    }
    out
}

const MAX_FTS_TERMS: usize = 24;

/// Builds a safe, injection-proof FTS5 prefix query from arbitrary user text.
pub fn build_fts5_query(raw: &str) -> Option<(String, Vec<String>)> {
    let mut terms = Vec::new();
    for tok in raw.split_whitespace() {
        if terms.len() >= MAX_FTS_TERMS {
            break;
        }
        let cleaned: String = tok
            .chars()
            .filter(|c| c.is_alphanumeric() || matches!(c, '.' | '_' | '-'))
            .take(64)
            .collect();
        if !cleaned.is_empty() {
            terms.push(cleaned);
        }
    }
    if terms.is_empty() {
        return None;
    }
    let expr = terms
        .iter()
        .map(|t| format!("\"{}\"*", t.replace('"', "")))
        .collect::<Vec<_>>()
        .join(" AND ");
    Some((expr, terms))
}

/// Executes an FTS5 BM25-ranked search over all published packs, variants, and mod/file paths.
pub fn search_packs_fts(
    conn: &Connection,
    data_dir: &Path,
    trusted_keys: &[HybridPublicKey],
    query: &str,
) -> Result<Vec<PackSearchHit>, String> {
    ensure_fts_fresh(conn, data_dir, trusted_keys)?;
    let Some((fts_expr, terms)) = build_fts5_query(query) else {
        return Ok(Vec::new());
    };
    let matches = query_fts_matches(conn, &fts_expr)?;
    Ok(hydrate_search_hits(data_dir, matches, &terms))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fts5_query_escaping_and_search() {
        let conn = Connection::open_in_memory().unwrap();
        init_fts_tables(&conn).unwrap();
        conn.execute(
            "INSERT INTO packs_fts (pack_name, minecraft, loader, description, variants_text, files_text, signers_text)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                "survival-1.21.1",
                "1.21.1",
                "fabric 0.16.10",
                "Friends SMP",
                "full lite potato",
                "mods/sodium-0.6.5.jar mods sodium 0 6 5 jar\nmods/ferritecore-7.0.0.jar mods ferritecore 7 0 0 jar",
                "nocturn9x"
            ],
        )
        .unwrap();

        let (q, _) = build_fts5_query("ferrite").unwrap();
        let hit: String = conn
            .query_row(
                "SELECT pack_name FROM packs_fts WHERE packs_fts MATCH ?1",
                params![q],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(hit, "survival-1.21.1");

        // Special characters shouldn't break FTS5 syntax
        let (q2, _) = build_fts5_query("1.21.1 \"sodium\" (ferrite)* !?").unwrap();
        let hit2: String = conn
            .query_row(
                "SELECT pack_name FROM packs_fts WHERE packs_fts MATCH ?1",
                params![q2],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(hit2, "survival-1.21.1");

        // Excessively many whitespace terms are capped at MAX_FTS_TERMS
        let many = (0..100).map(|i| format!("t{i}")).collect::<Vec<_>>().join(" ");
        let (_, terms) = build_fts5_query(&many).unwrap();
        assert_eq!(terms.len(), MAX_FTS_TERMS);
    }
}
