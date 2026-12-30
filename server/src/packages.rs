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
/// including META-INF/MANIFEST.MF and packsync-root.json).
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

pub const INDEX_HTML_SCRIPT: &str = "(function(){try{var t=localStorage.getItem('packsync_theme');if(t==='light'||t==='dark')document.documentElement.setAttribute('data-theme',t);}catch(e){}function syncThemeBtn(){var l=document.documentElement.getAttribute('data-theme')==='light';var s=document.getElementById('themeIconSun'),m=document.getElementById('themeIconMoon'),b=document.getElementById('themeBtn'),lbl=document.getElementById('themeLbl');if(s)s.style.display=l?'none':'';if(m)m.style.display=l?'':'none';if(lbl)lbl.textContent=l?'Dark':'Light';if(b)b.title=l?'Switch to dark theme':'Switch to light theme';}function toggleTheme(){var next=document.documentElement.getAttribute('data-theme')==='light'?'dark':'light';document.documentElement.setAttribute('data-theme',next);try{localStorage.setItem('packsync_theme',next);}catch(e){}syncThemeBtn();}syncThemeBtn();var tb=document.getElementById('themeBtn');if(tb)tb.addEventListener('click',toggleTheme);function toast(msg,kind){var t=document.getElementById('toast');if(!t)return;t.textContent=msg;t.className='toast '+(kind||'ok');void t.offsetWidth;t.classList.add('show');clearTimeout(window._tt);window._tt=setTimeout(function(){t.classList.remove('show');},kind==='err'?4200:2500);}async function copyText(txt,label,btn){var ok=false,err='';try{if(navigator.clipboard&&window.isSecureContext){await navigator.clipboard.writeText(txt);ok=true;}}catch(e){err=e&&e.message?e.message:String(e);}if(!ok){try{var ta=document.createElement('textarea');ta.value=txt;ta.setAttribute('readonly','');ta.style.position='fixed';ta.style.top='-9999px';document.body.appendChild(ta);ta.focus();ta.select();ok=document.execCommand('copy');document.body.removeChild(ta);if(!ok)err=err||'clipboard write blocked';}catch(e){err=e&&e.message?e.message:String(e);}}if(ok){toast(label||'Copied to clipboard','ok');if(btn){var o=btn.dataset.orig||btn.textContent;btn.dataset.orig=o;btn.textContent='✓ Copied';clearTimeout(btn._ct);btn._ct=setTimeout(function(){btn.textContent=o;},1600);}}else{toast('Failed to copy: '+(err||'unknown error'),'err');}}document.addEventListener('click',function(e){var b=e.target.closest('[data-copy]');if(!b)return;copyText(b.dataset.copy,b.dataset.copyLabel,b);});})();";
pub const INDEX_HTML_SCRIPT_CSP_HASH: &str = "'sha256-sCSVjk/E+ulWPJ2Hi/64Uz68h1++80W4mP89+gCjWqw='";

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
            let mut badges = String::new();
            if let Some(mc) = p.get("minecraft").and_then(Value::as_str) {
                badges.push_str(&format!("<span class='pill brand'>Minecraft {}</span>", escape_html(mc)));
            }
            if let Some(ld) = p.get("loader").and_then(Value::as_str) {
                badges.push_str(&format!("<span class='pill'>{}</span>", escape_html(ld)));
            }
            cards.push_str("<article class='card'>");
            cards.push_str(&format!(
                "<div class='card-head'><h2>{}</h2>{}</div>",
                escape_html(name),
                if badges.is_empty() {
                    String::new()
                } else {
                    format!("<div class='badges'>{badges}</div>")
                }
            ));
            if let Some(desc) = p.get("description").and_then(Value::as_str) {
                if !desc.trim().is_empty() {
                    cards.push_str(&format!("<p class='desc'>{}</p>", escape_html(desc)));
                }
            }
            cards.push_str("<div class='variants'>");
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
                        links.push(format!("<a class='btn sm ghost' href='{}'>Manifest</a>", escape_html(safe_url)));
                    }
                    cards.push_str(&format!(
                        "<div class='variant-item'>                         <div class='variant-top'>                         <div class='variant-info'><span class='variant-name'>{}</span><span class='variant-size'>{} files &middot; {:.1} MB</span></div>                         <div class='links'>{}</div>                         </div>                         <div class='arg-box'>                         <span class='arg-label'>JVM Arg</span>                         <code class='arg-code'>{}</code>                         <button type='button' class='btn sm copy-btn' data-copy='{}' data-copy-label='Copied JVM argument for {}/{}'>Copy</button>                         </div>                         </div>",
                        escape_html(vn),
                        files,
                        mb,
                        links.join(""),
                        escape_html(&arg),
                        escape_html(&arg),
                        escape_html(name),
                        escape_html(vn),
                    ));
                }
            }
            cards.push_str("</div></article>");
        }
    }
    if cards.is_empty() {
        cards.push_str("<div class='card empty'><p class='muted'>No packs published yet.</p></div>");
    }

    let installer_banner = index_inner
        .get("installer")
        .and_then(Value::as_str)
        .and_then(safe_href)
        .map(|u| {
            format!(
                "<section class='hero'>                 <div class='hero-copy'>                 <div class='hero-eyebrow'>Recommended &middot; Windows / Linux / macOS</div>                 <h1>Automatic Installer</h1>                 <p class='muted'>Installs the mod loader, configures your launcher profile, and cryptographically verifies mods on launch. Requires Java 17+.</p>                 </div>                 <a class='btn primary hero-cta' href='{}'>                 <svg width='16' height='16' viewBox='0 0 24 24' fill='none' stroke='currentColor' stroke-width='2.2' stroke-linecap='round' stroke-linejoin='round' aria-hidden='true'><path d='M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4'/><polyline points='7 10 12 15 17 10'/><line x1='12' x2='12' y1='15' y2='3'/></svg>                 <span>Download packsync-installer.jar</span>                 </a></section>",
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
            "<footer>             <span class='trust-note'>             <svg width='15' height='15' viewBox='0 0 24 24' fill='none' stroke='currentColor' stroke-width='2' stroke-linecap='round' stroke-linejoin='round' aria-hidden='true'><path d='M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10'/><path d='m9 12 2 2 4-4'/></svg>             <span>Signed with hybrid <b>Ed25519 + ML-DSA-87</b></span>             </span>             <span class='trust-keys'>Key ID(s): {chips}</span>             </footer>"
        )
    };

    let html = format!(
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>         <meta name='viewport' content='width=device-width,initial-scale=1,viewport-fit=cover'>         <title>packsync</title><style>         :root{{--bg:#090b0f;--bg-header:rgba(9,11,15,.84);--surface:#11141c;--surface-2:#171b26;--surface-3:#1e2433;--code-bg:#0b0e14;--border:rgba(255,255,255,.08);--border-strong:rgba(255,255,255,.15);--text:#f1f5f9;--text-2:#cbd5e1;--muted:#8492a6;--accent:#10b981;--accent-hover:#34d399;--accent-ink:#032217;--accent-dim:rgba(16,185,129,.13);--accent-border:rgba(16,185,129,.32);--green:#34d399;--red:#fb7185;--shadow-sm:0 1px 2px rgba(0,0,0,.38);--shadow-md:0 14px 36px rgba(0,0,0,.55);--glow:radial-gradient(ellipse 80% 380px at 50% -130px,rgba(16,185,129,.09),transparent 72%);--mono:'JetBrains Mono',ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;--sans:'Inter',ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color-scheme:dark}}         :root[data-theme='light']{{--bg:#f6f7f9;--bg-header:rgba(255,255,255,.86);--surface:#ffffff;--surface-2:#f1f4f8;--surface-3:#e6ebf2;--code-bg:#f3f5f8;--border:rgba(15,23,42,.09);--border-strong:rgba(15,23,42,.18);--text:#0f172a;--text-2:#334155;--muted:#64748b;--accent:#059669;--accent-hover:#047857;--accent-ink:#ffffff;--accent-dim:rgba(5,150,105,.09);--accent-border:rgba(5,150,105,.28);--green:#059669;--red:#e11d48;--shadow-sm:0 1px 2px rgba(15,23,42,.04),0 1px 3px rgba(15,23,42,.03);--shadow-md:0 16px 38px rgba(15,23,42,.14);--glow:radial-gradient(ellipse 80% 340px at 50% -130px,rgba(5,150,105,.07),transparent 72%);color-scheme:light}}         *{{box-sizing:border-box}}html{{-webkit-text-size-adjust:100%}}         body{{margin:0;font-family:var(--sans);font-size:14px;background-color:var(--bg);background-image:var(--glow);background-repeat:no-repeat;color:var(--text);line-height:1.55;-webkit-font-smoothing:antialiased;min-height:100dvh;overflow-x:hidden}}         :focus-visible{{outline:2px solid var(--accent);outline-offset:2px}}         header{{position:sticky;top:0;z-index:20;background:var(--bg-header);backdrop-filter:blur(14px) saturate(140%);-webkit-backdrop-filter:blur(14px) saturate(140%);border-bottom:1px solid var(--border)}}         .bar{{max-width:1040px;margin:0 auto;padding:.72rem 1.25rem;display:flex;align-items:center;justify-content:space-between;gap:1rem}}         .brand{{display:inline-flex;align-items:center;gap:.55rem;font-weight:700;font-size:1.05rem;letter-spacing:-.025em;color:var(--text)}}         .brand-mark{{width:26px;height:26px;display:inline-flex;align-items:center;justify-content:center;border-radius:7px;background:linear-gradient(135deg,rgba(16,185,129,.2),rgba(56,189,248,.14));border:1px solid var(--accent-border);color:var(--accent)}}         .top-actions{{display:flex;align-items:center;gap:.5rem}}         main{{max-width:1040px;margin:1.75rem auto 3.5rem;padding:0 1.25rem}}         .hero{{background:linear-gradient(135deg,var(--surface),color-mix(in srgb,var(--accent-dim) 65%,var(--surface)));border:1px solid var(--accent-border);border-radius:16px;padding:1.35rem 1.5rem;margin-bottom:1.4rem;display:flex;align-items:center;justify-content:space-between;gap:1.25rem;flex-wrap:wrap;box-shadow:var(--shadow-sm)}}         .hero-copy{{flex:1;min-width:240px}}         .hero-eyebrow{{font-size:.72rem;font-weight:700;text-transform:uppercase;letter-spacing:.06em;color:var(--accent);margin-bottom:.3rem}}         .hero h1{{margin:0 0 .35rem;font-size:1.3rem;font-weight:700;letter-spacing:-.02em}}         .hero p{{margin:0;max-width:560px}}         .intro{{margin:0 0 1.15rem;color:var(--muted);font-size:.86rem}}         .card{{background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:1.25rem 1.35rem;margin-bottom:1rem;box-shadow:var(--shadow-sm)}}         .card.empty{{text-align:center;padding:2.2rem 1.25rem}}         .card-head{{display:flex;align-items:center;justify-content:space-between;gap:.75rem;flex-wrap:wrap;margin-bottom:.45rem}}         h2{{margin:0;font-size:1.14rem;font-weight:650;letter-spacing:-.02em}}         .badges{{display:flex;align-items:center;gap:.4rem;flex-wrap:wrap}}         .pill{{display:inline-flex;align-items:center;font-size:.73rem;font-weight:600;padding:.18rem .55rem;border-radius:6px;border:1px solid var(--border);background:var(--surface-2);color:var(--text-2)}}         .pill.brand{{color:var(--accent);border-color:var(--accent-border);background:var(--accent-dim)}}         .muted{{color:var(--muted);font-size:.85rem}}         .desc{{margin:.2rem 0 .95rem;color:var(--text-2);font-size:.9rem}}         .variants{{display:flex;flex-direction:column;gap:.7rem;margin-top:.75rem}}         .variant-item{{background:var(--surface-2);border:1px solid var(--border);border-radius:11px;padding:.85rem 1rem}}         .variant-top{{display:flex;align-items:center;justify-content:space-between;gap:.75rem;flex-wrap:wrap;margin-bottom:.65rem}}         .variant-info{{display:flex;align-items:baseline;gap:.65rem;flex-wrap:wrap}}         .variant-name{{font-weight:700;font-size:.96rem;letter-spacing:-.01em}}         .variant-size{{color:var(--muted);font-size:.8rem;font-variant-numeric:tabular-nums}}         .links{{display:flex;flex-wrap:wrap;gap:.4rem}}         .arg-box{{display:flex;align-items:center;gap:.55rem;background:var(--code-bg);border:1px solid var(--border);border-radius:8px;padding:.4rem .45rem .4rem .7rem}}         .arg-label{{font-size:.68rem;font-weight:700;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);white-space:nowrap;flex-shrink:0}}         .arg-code{{flex:1;min-width:0;font-family:var(--mono);font-size:.78rem;color:var(--text-2);user-select:all;overflow-x:auto;white-space:nowrap;scrollbar-width:none}}         .arg-code::-webkit-scrollbar{{display:none}}         .copy-btn{{flex-shrink:0}}         .btn{{display:inline-flex;align-items:center;justify-content:center;gap:.4rem;background:var(--surface);color:var(--text);border:1px solid var(--border-strong);border-radius:7px;padding:.46rem .88rem;font:inherit;font-size:.83rem;font-weight:600;line-height:1.25;cursor:pointer;text-decoration:none;white-space:nowrap;transition:background .14s,border-color .14s,color .14s}}         .btn:hover{{background:var(--surface-3);border-color:var(--border-strong)}}         .btn.sm{{padding:.32rem .65rem;font-size:.78rem}}         .btn.ghost{{background:transparent;border-color:var(--border);color:var(--muted)}}         .btn.ghost:hover{{background:var(--surface-3);color:var(--text)}}         .btn.primary{{background:var(--accent);color:var(--accent-ink);border-color:transparent;padding:.58rem 1.05rem}}         .btn.primary:hover{{background:var(--accent-hover);color:var(--accent-ink)}}         .key-chip{{display:inline-flex;align-items:center;white-space:nowrap;cursor:pointer;font-family:var(--mono);font-size:.76rem;background:var(--code-bg);border:1px solid var(--border-strong);border-radius:6px;padding:.18rem .5rem;color:var(--text-2);transition:border-color .14s,color .14s,background .14s}}         .key-chip:hover{{border-color:var(--accent);color:var(--accent);background:var(--accent-dim)}}         footer{{margin-top:2.2rem;padding-top:1.1rem;border-top:1px solid var(--border);display:flex;flex-wrap:wrap;justify-content:space-between;gap:.75rem 1.5rem;align-items:center;color:var(--muted);font-size:.82rem}}         .trust-note{{display:inline-flex;align-items:center;gap:.45rem;color:var(--text-2)}}         .trust-note svg{{color:var(--accent)}}         .trust-keys{{display:inline-flex;align-items:center;flex-wrap:wrap;gap:.4rem}}         .toast{{position:fixed;bottom:1.25rem;right:1.25rem;background:var(--surface);border:1px solid var(--border-strong);border-left:3px solid var(--accent);color:var(--text);padding:.7rem 1.05rem;border-radius:10px;font-size:.85rem;font-weight:600;box-shadow:var(--shadow-md);z-index:60;max-width:420px;opacity:0;visibility:hidden;pointer-events:none;transform:translateY(10px);transition:opacity .16s ease,transform .16s ease,visibility .16s ease}}         .toast.show{{opacity:1;visibility:visible;pointer-events:auto;transform:translateY(0)}}         .toast.ok{{border-left-color:var(--green)}}.toast.err{{border-left-color:var(--red)}}         @media(max-width:640px){{           .bar{{padding:.6rem .9rem}}main{{margin:1.15rem auto 2.5rem;padding:0 .9rem}}           .hero{{padding:1.1rem 1rem;border-radius:13px}}.hero-cta{{width:100%}}           .card{{padding:1rem;border-radius:12px}}.variant-item{{padding:.75rem .8rem}}           .arg-box{{flex-wrap:wrap;padding:.55rem .6rem}}.arg-code{{flex-basis:100%;order:2;white-space:normal;word-break:break-all;margin-top:.2rem}}           .copy-btn{{margin-left:auto}}           .btn{{min-height:38px}}.btn.sm{{min-height:34px}}           .toast{{left:.9rem;right:.9rem;bottom:calc(.9rem + env(safe-area-inset-bottom));max-width:none}}         }}         @media(prefers-reduced-motion:reduce){{.toast{{transition:none!important;transform:none!important}}}}         </style>         </head><body>         <header><div class='bar'>         <span class='brand'><span class='brand-mark' aria-hidden='true'><svg width='16' height='16' viewBox='0 0 24 24' fill='none' stroke='currentColor' stroke-width='2.2' stroke-linecap='round' stroke-linejoin='round'><path d='M12 2 3 7v10l9 5 9-5V7l-9-5Z'/><path d='M12 22V12'/><path d='m3 7 9 5 9-5'/></svg></span><span>packsync</span></span>         <div class='top-actions'>         <a class='btn sm ghost' href='/packs/index.json'>index.json</a>         <button type='button' id='themeBtn' class='btn sm' aria-label='Toggle light/dark theme'>         <svg id='themeIconSun' width='14' height='14' viewBox='0 0 24 24' fill='none' stroke='currentColor' stroke-width='2' stroke-linecap='round' stroke-linejoin='round' style='display:none' aria-hidden='true'><circle cx='12' cy='12' r='4'/><path d='M12 2v2'/><path d='M12 20v2'/><path d='m4.93 4.93 1.41 1.41'/><path d='m17.66 17.66 1.41 1.41'/><path d='M2 12h2'/><path d='M20 12h2'/><path d='m6.34 17.66-1.41 1.41'/><path d='m19.07 4.93-1.41 1.41'/></svg>         <svg id='themeIconMoon' width='14' height='14' viewBox='0 0 24 24' fill='none' stroke='currentColor' stroke-width='2' stroke-linecap='round' stroke-linejoin='round' aria-hidden='true'><path d='M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z'/></svg>         <span id='themeLbl'>Light</span>         </button>         </div></div></header>         <main>{installer_banner}         <p class='intro'>Or install manually: import a launcher bundle or add the JVM argument for your pack &amp; variant to your Minecraft launcher.</p>         {cards}{key_footer}</main>         <div id='toast' class='toast' role='status' aria-live='polite'></div>         <script>{INDEX_HTML_SCRIPT}</script></body></html>
"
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
    fn index_html_script_csp_hash_matches_script() {
        use base64::Engine as _;
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(INDEX_HTML_SCRIPT.as_bytes());
        let expected = format!("'sha256-{}'", base64::engine::general_purpose::STANDARD.encode(digest));
        assert_eq!(INDEX_HTML_SCRIPT_CSP_HASH, expected);
    }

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
