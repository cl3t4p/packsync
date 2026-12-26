use crate::storage::atomic_write_bytes;
use crate::validate::PackConfig;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

fn loader_mrpack_key(loader: &str) -> Option<&'static str> {
    match loader.to_ascii_lowercase().as_str() {
        "fabric" => Some("fabric-loader"),
        "quilt" => Some("quilt-loader"),
        "forge" => Some("forge"),
        "neoforge" => Some("neoforge"),
        _ => None,
    }
}

pub fn mrpack_dependencies(pack: &PackConfig) -> (Option<BTreeMap<String, String>>, Option<String>) {
    let Some(ref mc) = pack.minecraft else {
        return (
            None,
            Some("no \"minecraft\" in pack.json: skipping .mrpack / Prism zip".into()),
        );
    };
    let mut deps = BTreeMap::new();
    deps.insert("minecraft".to_string(), mc.clone());
    if let Some(ref loader_str) = pack.loader {
        let parts: Vec<&str> = loader_str.split_whitespace().collect();
        if !parts.is_empty() && !matches!(parts[0].to_ascii_lowercase().as_str(), "vanilla" | "none") {
            if parts.len() != 2 {
                return (
                    None,
                    Some(format!(
                        "loader '{loader_str}' must look like 'fabric 0.16.10': skipping .mrpack / Prism zip"
                    )),
                );
            }
            let Some(key) = loader_mrpack_key(parts[0]) else {
                return (
                    None,
                    Some(format!(
                        "unknown loader '{}': skipping .mrpack / Prism zip",
                        parts[0]
                    )),
                );
            };
            deps.insert(key.to_string(), parts[1].to_string());
        }
    }
    (Some(deps), None)
}

fn write_zip_entry<W: Write + std::io::Seek>(
    zw: &mut ZipWriter<W>,
    name: &str,
    opts: SimpleFileOptions,
    data: &[u8],
) -> Result<(), String> {
    zw.start_file(name, opts)
        .map_err(|e| format!("start zip entry {name}: {e}"))?;
    zw.write_all(data)
        .map_err(|e| format!("write zip entry {name}: {e}"))
}

fn write_zip_atomic<F>(dest: &Path, build: F) -> Result<(), String>
where
    F: FnOnce(&mut ZipWriter<std::io::Cursor<Vec<u8>>>) -> Result<(), String>,
{
    let mut zw = ZipWriter::new(std::io::Cursor::new(Vec::new()));
    build(&mut zw)?;
    let cursor = zw
        .finish()
        .map_err(|e| format!("finish zip {}: {e}", dest.display()))?;
    atomic_write_bytes(dest, cursor.get_ref())
}

pub fn write_mrpack(
    dest: &Path,
    pack_name: &str,
    variant: &str,
    deps: &BTreeMap<String, String>,
    client_jar: &Path,
    manifest_url: &str,
    version_id: &str,
) -> Result<(), String> {
    let jvm_arg = format!("-javaagent:packsync.jar={manifest_url}");
    let index = json!({
        "formatVersion": 1,
        "game": "minecraft",
        "versionId": version_id,
        "name": format!("{pack_name}-{variant}"),
        "summary": format!("Synced by packsync. Add to Java arguments: {jvm_arg}"),
        "files": [],
        "dependencies": deps,
    });
    let howto = format!(
        "packsync: {pack_name} ({variant})\n\n\
         This instance downloads and cryptographically verifies its mods on every launch.\n\
         One-time setup in Modrinth App:\n  \
         Instance > Settings (gear) > Java and memory > Custom Java arguments, add:\n\n  \
         {jvm_arg}\n"
    );
    let jar_bytes = fs::read(client_jar)
        .map_err(|e| format!("read client jar {}: {e}", client_jar.display()))?;
    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

    write_zip_atomic(dest, |zw| {
        write_zip_entry(zw, "modrinth.index.json", opts, serde_json::to_string_pretty(&index).unwrap().as_bytes())?;
        write_zip_entry(zw, "overrides/packsync.jar", opts, &jar_bytes)?;
        write_zip_entry(zw, "overrides/PACKSYNC-README.txt", opts, howto.as_bytes())?;
        Ok(())
    })
}

pub fn write_prism_zip(
    dest: &Path,
    pack_name: &str,
    variant: &str,
    deps: &BTreeMap<String, String>,
    client_jar: &Path,
    manifest_url: &str,
) -> Result<(), String> {
    let mut components = vec![json!({
        "important": true,
        "uid": "net.minecraft",
        "version": deps["minecraft"]
    })];
    let loader_uids = [
        ("fabric-loader", "net.fabricmc.fabric-loader"),
        ("quilt-loader", "org.quiltmc.quilt-loader"),
        ("forge", "net.minecraftforge"),
        ("neoforge", "net.neoforged"),
    ];
    for (key, uid) in loader_uids {
        if let Some(ver) = deps.get(key) {
            if key == "fabric-loader" || key == "quilt-loader" {
                components.push(json!({
                    "dependencyOnly": true,
                    "uid": "net.fabricmc.intermediary",
                    "version": deps["minecraft"]
                }));
            }
            components.push(json!({ "uid": uid, "version": ver }));
        }
    }
    let name = format!("{pack_name}-{variant}");
    let cfg = format!(
        "[General]\n\
         ConfigVersion=1.3\n\
         InstanceType=OneSix\n\
         name={name}\n\
         OverrideJavaArgs=true\n\
         JvmArgs=-javaagent:packsync.jar={manifest_url}\n\
         notes=Synced by packsync from {manifest_url}\n"
    );
    let mmc = json!({ "components": components, "formatVersion": 1 });
    let howto = format!(
        "packsync: {pack_name} ({variant})\n\n\
         Nothing to set up: the -javaagent argument is already configured.\n  \
         -javaagent:packsync.jar={manifest_url}\n"
    );
    let jar_bytes = fs::read(client_jar)
        .map_err(|e| format!("read client jar {}: {e}", client_jar.display()))?;
    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

    write_zip_atomic(dest, |zw| {
        write_zip_entry(zw, "instance.cfg", opts, cfg.as_bytes())?;
        write_zip_entry(zw, "mmc-pack.json", opts, serde_json::to_string_pretty(&mmc).unwrap().as_bytes())?;
        write_zip_entry(zw, "minecraft/packsync.jar", opts, &jar_bytes)?;
        write_zip_entry(zw, "minecraft/PACKSYNC-README.txt", opts, howto.as_bytes())?;
        Ok(())
    })
}

/// Embeds `packsync-server.txt` into a copy of `client_jar` (preserving all existing entries
/// including META-INF/MANIFEST.MF and packsync-keys.json).
pub fn write_installer_jar(dest: &Path, client_jar: &Path, public_url: &str) -> Result<(), String> {
    let f = File::open(client_jar)
        .map_err(|e| format!("open client jar {}: {e}", client_jar.display()))?;
    let mut src = ZipArchive::new(f)
        .map_err(|e| format!("read client jar {}: {e}", client_jar.display()))?;

    write_zip_atomic(dest, |zw| {
        for i in 0..src.len() {
            let mut entry = src
                .by_index(i)
                .map_err(|e| format!("read zip entry {i}: {e}"))?;
            let name = entry.name().to_string();
            if name == "packsync-server.txt" {
                continue;
            }
            if entry.is_dir() {
                zw.add_directory(&name, SimpleFileOptions::default())
                    .map_err(|e| format!("add dir {name}: {e}"))?;
            } else {
                let mut data = Vec::new();
                entry
                    .read_to_end(&mut data)
                    .map_err(|e| format!("read {name}: {e}"))?;
                let opts = SimpleFileOptions::default().compression_method(entry.compression());
                write_zip_entry(zw, &name, opts, &data)?;
            }
        }
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        write_zip_entry(zw, "packsync-server.txt", opts, format!("{public_url}\n").as_bytes())?;
        Ok(())
    })
}

pub const INDEX_HTML_SCRIPT: &str = "(function(){try{var t=localStorage.getItem('packsync_theme');if(t==='light'||t==='dark')document.documentElement.setAttribute('data-theme',t);}catch(e){}function syncThemeBtn(){var b=document.getElementById('themeBtn');if(b)b.textContent=document.documentElement.getAttribute('data-theme')==='light'?'Dark mode':'Light mode';}function toggleTheme(){var next=document.documentElement.getAttribute('data-theme')==='light'?'dark':'light';document.documentElement.setAttribute('data-theme',next);try{localStorage.setItem('packsync_theme',next);}catch(e){}syncThemeBtn();}syncThemeBtn();var tb=document.getElementById('themeBtn');if(tb)tb.addEventListener('click',toggleTheme);function toast(msg,kind){var t=document.getElementById('toast');t.textContent=msg;t.className='toast '+(kind||'ok');t.style.display='block';clearTimeout(window._tt);window._tt=setTimeout(function(){t.style.display='none';},kind==='err'?4200:2400);}async function copyText(txt,label,btn){var ok=false,err='';try{if(navigator.clipboard&&window.isSecureContext){await navigator.clipboard.writeText(txt);ok=true;}}catch(e){err=e&&e.message?e.message:String(e);}if(!ok){try{var ta=document.createElement('textarea');ta.value=txt;ta.setAttribute('readonly','');ta.style.position='fixed';ta.style.top='-9999px';document.body.appendChild(ta);ta.focus();ta.select();ok=document.execCommand('copy');document.body.removeChild(ta);if(!ok)err=err||'clipboard write blocked';}catch(e){err=e&&e.message?e.message:String(e);}}if(ok){toast(label||'Copied to clipboard','ok');if(btn){var o=btn.dataset.orig||btn.textContent;btn.dataset.orig=o;btn.textContent='✓ Copied';clearTimeout(btn._ct);btn._ct=setTimeout(function(){btn.textContent=o;},1600);}}else{toast('Failed to copy: '+(err||'unknown error'),'err');}}document.addEventListener('click',function(e){var b=e.target.closest('[data-copy]');if(!b)return;copyText(b.dataset.copy,b.dataset.copyLabel,b);});})();";
pub const INDEX_HTML_SCRIPT_CSP_HASH: &str = "'sha256-A0oqgUT8OHzEQt2kCEe4TdQeWSeVZK8F/bxuFMB+c8s='";

pub fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Only allows http(s):// or same-origin relative paths (blocks javascript:, data:, etc.).
fn safe_href(u: &str) -> Option<&str> {
    let t = u.trim();
    if t.starts_with("https://") || t.starts_with("http://") || (t.starts_with('/') && !t.starts_with("//")) {
        Some(t)
    } else {
        None
    }
}

/// Renders the read-only HTML catalog from the inner index JSON and signing key IDs.
pub fn render_index_html(index_inner: &Value, key_ids: &[String]) -> String {
    let mut cards = String::new();
    if let Some(packs) = index_inner.get("packs").and_then(Value::as_array) {
        for p in packs {
            let name = p.get("name").and_then(Value::as_str).unwrap_or("");
            let mut meta_parts = Vec::new();
            if let Some(mc) = p.get("minecraft").and_then(Value::as_str) {
                meta_parts.push(format!("Minecraft {}", escape_html(mc)));
            }
            if let Some(ld) = p.get("loader").and_then(Value::as_str) {
                meta_parts.push(escape_html(ld));
            }
            cards.push_str("<div class='card'>");
            cards.push_str(&format!("<div class='card-head'><div><h2>{}</h2>", escape_html(name)));
            if !meta_parts.is_empty() {
                cards.push_str(&format!("<div class='meta'>{}</div>", meta_parts.join(" &middot; ")));
            }
            cards.push_str("</div></div>");
            if let Some(desc) = p.get("description").and_then(Value::as_str) {
                cards.push_str(&format!("<p class='desc'>{}</p>", escape_html(desc)));
            }
            cards.push_str("<div class='table-wrap'><table><thead><tr><th>Variant</th><th>Size</th><th>JVM Argument</th><th>Downloads</th></tr></thead><tbody>");
            if let Some(variants) = p.get("variants").and_then(Value::as_object) {
                for (vn, v) in variants {
                    let url = v.get("url").and_then(Value::as_str).unwrap_or("");
                    let files = v.get("files").and_then(Value::as_u64).unwrap_or(0);
                    let bytes = v.get("bytes").and_then(Value::as_u64).unwrap_or(0);
                    let mb = (bytes as f64) / 1_000_000.0;
                    let arg = format!("-javaagent:packsync.jar={url}");
                    let mut links = Vec::new();
                    if let Some(mr) = v.get("mrpack").and_then(Value::as_str).and_then(safe_href) {
                        links.push(format!("<a class='btn sm' href='{}'>Modrinth (.mrpack)</a>", escape_html(mr)));
                    }
                    if let Some(pr) = v.get("prism").and_then(Value::as_str).and_then(safe_href) {
                        links.push(format!("<a class='btn sm' href='{}'>Prism (.zip)</a>", escape_html(pr)));
                    }
                    if let Some(safe_url) = safe_href(url) {
                        links.push(format!("<a class='btn sm' href='{}'>Manifest</a>", escape_html(safe_url)));
                    }
                    cards.push_str(&format!(
                        "<tr><td class='nowrap'><b>{}</b></td><td class='nowrap muted'>{} files &middot; {:.1} MB</td>\
                         <td><div class='arg-row'><code>{}</code><button type='button' class='btn sm' data-copy='{}' data-copy-label='Copied JVM argument for {}/{}'>Copy</button></div></td>\
                         <td><div class='links'>{}</div></td></tr>",
                        escape_html(vn),
                        files,
                        mb,
                        escape_html(&arg),
                        escape_html(&arg),
                        escape_html(name),
                        escape_html(vn),
                        links.join("")
                    ));
                }
            }
            cards.push_str("</tbody></table></div></div>");
        }
    }
    if cards.is_empty() {
        cards.push_str("<div class='card'><p class='muted'>No packs published yet.</p></div>");
    }

    let installer_banner = index_inner
        .get("installer")
        .and_then(Value::as_str)
        .and_then(safe_href)
        .map(|u| {
            format!(
                "<div class='banner'><div><b>Automatic Installer (Windows / Linux / macOS)</b>\
                 <div class='muted'>Installs the mod loader, sets up your launcher profile, and verifies mods automatically. Requires Java 17+.</div></div>\
                 <a class='btn primary' href='{}'>Download packsync-installer.jar</a></div>",
                escape_html(u)
            )
        })
        .unwrap_or_default();

    let key_footer = if key_ids.is_empty() {
        String::new()
    } else {
        let chips: String = key_ids
            .iter()
            .map(|k| {
                let short = if k.len() > 12 { &k[..12] } else { k.as_str() };
                format!(
                    "<button type='button' class='key-chip' title='{full} (click to copy)' data-copy='{full}' data-copy-label='Copied signing Key ID'>{short}&hellip;</button>",
                    full = escape_html(k),
                    short = escape_html(short),
                )
            })
            .collect::<Vec<_>>()
            .join(" ");
        format!(
            "<footer><span>Signed with hybrid <b>Ed25519 + ML-DSA-87</b></span><span>Key ID(s): {chips}</span></footer>"
        )
    };

    let html = format!(
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>\
         <meta name='viewport' content='width=device-width,initial-scale=1'>\
         <title>packsync</title><style>\
         :root{{--bg:#0b0f17;--surface:#121826;--surface-2:#182133;--border:#243047;--text:#e6edf7;--muted:#8b9bb4;--accent:#38bdf8;--green:#10b981;--red:#f43f5e;--code-bg:#0a0e16;--mono:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;--sans:system-ui,-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif}}\
         :root[data-theme='light']{{--bg:#f6f8fa;--surface:#ffffff;--surface-2:#f0f3f7;--border:#d8dee6;--text:#1b1f24;--muted:#57606a;--accent:#0284c7;--green:#059669;--red:#e11d48;--code-bg:#f3f4f6}}\
         *{{box-sizing:border-box}}\
         body{{margin:0;font-family:var(--sans);background:var(--bg);color:var(--text);line-height:1.5;-webkit-font-smoothing:antialiased}}\
         header{{position:sticky;top:0;z-index:10;background:color-mix(in srgb,var(--bg) 88%,transparent);backdrop-filter:blur(10px);border-bottom:1px solid var(--border)}}\
         .bar{{max-width:1100px;margin:0 auto;padding:.8rem 1.25rem;display:flex;align-items:center;justify-content:space-between;gap:1rem}}\
         .brand{{font-weight:700;font-size:1.12rem;letter-spacing:-.01em}}\
         .top-actions{{display:flex;align-items:center;gap:.6rem}}\
         main{{max-width:1100px;margin:1.5rem auto 3rem;padding:0 1.25rem}}\
         .banner{{background:var(--surface);border:1px solid color-mix(in srgb,var(--green) 40%,var(--border));border-radius:12px;padding:1rem 1.25rem;margin-bottom:1.25rem;display:flex;align-items:center;justify-content:space-between;gap:1rem;flex-wrap:wrap}}\
         .card{{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:1.2rem 1.3rem;margin-bottom:1.1rem}}\
         .card-head{{display:flex;align-items:center;justify-content:space-between;margin-bottom:.65rem}}\
         h2{{margin:0;font-size:1.1rem}}.meta,.muted{{color:var(--muted);font-size:.86rem}}.desc{{margin:.3rem 0 .85rem;font-size:.92rem}}\
         .table-wrap{{overflow-x:auto}}table{{width:100%;border-collapse:collapse;font-size:.88rem}}\
         th,td{{text-align:left;padding:.55rem .65rem;border-bottom:1px solid var(--border);vertical-align:middle}}\
         th{{color:var(--muted);font-weight:600;font-size:.75rem;text-transform:uppercase;letter-spacing:.04em}}\
         tr:last-child td{{border-bottom:none}}.nowrap{{white-space:nowrap}}\
         code{{font-family:var(--mono);font-size:.8rem;background:var(--code-bg);border:1px solid var(--border);border-radius:6px;padding:.22rem .48rem;user-select:all;word-break:break-all}}\
         .arg-row{{display:flex;align-items:center;gap:.5rem}}.links{{display:flex;flex-wrap:wrap;gap:.4rem}}\
         .btn{{display:inline-flex;align-items:center;gap:.35rem;background:var(--surface-2);color:var(--text);border:1px solid var(--border);border-radius:8px;padding:.45rem .85rem;font:inherit;font-size:.84rem;font-weight:600;cursor:pointer;text-decoration:none;white-space:nowrap;transition:.15s}}\
         .btn:hover{{border-color:var(--accent)}}.btn.sm{{padding:.26rem .6rem;font-size:.78rem}}\
         .btn.primary{{background:var(--accent);color:#05131f;border-color:var(--accent)}}\
         .key-chip{{display:inline-flex;align-items:center;white-space:nowrap;cursor:pointer;font-family:var(--mono);font-size:.78rem;background:var(--code-bg);border:1px solid var(--border);border-radius:6px;padding:.15rem .45rem;color:var(--text)}}\
         .key-chip:hover{{border-color:var(--accent);color:var(--accent)}}\
         footer{{margin-top:2rem;padding-top:1rem;border-top:1px solid var(--border);display:flex;flex-wrap:wrap;gap:.75rem 1.5rem;align-items:center;color:var(--muted);font-size:.84rem}}\
         .toast{{position:fixed;bottom:1.2rem;right:1.2rem;background:var(--surface-2);border:1px solid var(--accent);color:var(--text);padding:.7rem 1.05rem;border-radius:9px;font-size:.86rem;font-weight:600;box-shadow:0 10px 28px rgba(0,0,0,.45);display:none;z-index:60}}\
         .toast.ok{{border-color:var(--green);color:var(--green)}}.toast.err{{border-color:var(--red);color:var(--red)}}\
         </style>\
         </head><body>\
         <header><div class='bar'><span class='brand'>packsync</span>\
         <div class='top-actions'><a class='btn sm' href='/packs/index.json'>index.json</a>\
         <button type='button' id='themeBtn' class='btn sm'>Light mode</button></div></div></header>\
         <main>{installer_banner}\
         <p class='muted' style='margin:0 0 1rem'>Or install manually: add the JVM argument for your pack &amp; variant to your Minecraft launcher, or import a launcher bundle.</p>\
         {cards}{key_footer}</main>\
         <div id='toast' class='toast'></div>\
         <script>{INDEX_HTML_SCRIPT}</script></body></html>\n"
    );
    html
}

/// Renders and atomically writes `data/index.html` from the inner index JSON and signing key IDs.
pub fn write_index_html(dest: &Path, index_inner: &Value, key_ids: &[String]) -> Result<(), String> {
    let html = render_index_html(index_inner, key_ids);
    atomic_write_bytes(dest, html.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_href_blocks_javascript_and_data_urls() {
        assert_eq!(safe_href("https://packs.example.com/a"), Some("https://packs.example.com/a"));
        assert_eq!(safe_href("http://127.0.0.1:8080/a"), Some("http://127.0.0.1:8080/a"));
        assert_eq!(safe_href("/packs/index.json"), Some("/packs/index.json"));
        assert_eq!(safe_href("javascript:alert(1)"), None);
        assert_eq!(safe_href("JAVASCRIPT:alert(1)"), None);
        assert_eq!(safe_href("data:text/html,<script>alert(1)</script>"), None);
        assert_eq!(safe_href("//evil.example.com/x"), None);
    }
}
