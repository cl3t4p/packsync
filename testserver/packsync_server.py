#!/usr/bin/env python3
"""Simple packsync test server (Python 3.9+, standard library only). Implements SERVER.md.

  python packsync_server.py example  ./packs-src                 # create a sample pack with fake mods
  python packsync_server.py publish  ./packs-src/* --data ./data --public-url http://127.0.0.1:8080
  python packsync_server.py serve    --data ./data --port 8080

Meant for testing on a LAN or localhost. For the internet, put it behind HTTPS (Caddy/nginx) or serve data/ statically.
"""
import argparse
import hashlib
import html
import json
import os
import re
import shutil
import sys
import tempfile
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SHA_RE = re.compile(r"^[0-9a-f]{64}$")
PACK_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
VARIANT_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
WIN_RESERVED = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))}
MODRINTH_API = "https://api.modrinth.com/v2/version_files"
USER_AGENT = "packsync-testserver"
IGNORE_DEPS = {"minecraft", "java", "fabricloader", "quilt_loader"}


class PublishError(Exception):
    pass


def warn(msg):
    print(f"  WARNING: {msg}")


# ----------------------------------------------------------------------------- helpers

def hash_file(path, algorithm="sha256"):
    h = hashlib.new(algorithm)
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def glob_to_regex(glob):
    out, i = "", 0
    while i < len(glob):
        if glob.startswith("**", i):
            out += ".*"
            i += 2
        elif glob[i] == "*":
            out += "[^/]*"
            i += 1
        elif glob[i] == "?":
            out += "[^/]"
            i += 1
        else:
            out += re.escape(glob[i])
            i += 1
    return re.compile(out, re.IGNORECASE)


def check_path(p):
    """SERVER.md section 2 path rules. Returns an error string or None."""
    if not p or p.startswith("/") or "\\" in p or ":" in p:
        return "must be relative with / separators and no ':'"
    segs = p.split("/")
    for s in segs:
        if s in ("", ".", ".."):
            return "empty, '.' or '..' segment"
        if any(c in s for c in '<>"|?*') or any(ord(c) < 32 for c in s):
            return "character not allowed on Windows"
        if s.endswith((".", " ")):
            return "segment ends with '.' or space"
        if s.split(".")[0].lower() in WIN_RESERVED:
            return "reserved Windows name"
    if segs[0].lower() == ".packsync":
        return ".packsync is reserved"
    return None


def atomic_write_json(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def store_blob(src, blobs_dir, tmp_dir):
    """Copy src into the blob store, hashing while writing. Returns the sha256."""
    tmp_dir.mkdir(parents=True, exist_ok=True)
    h = hashlib.sha256()
    fd, tmp = tempfile.mkstemp(dir=tmp_dir)
    try:
        with os.fdopen(fd, "wb") as out, open(src, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 16), b""):
                h.update(chunk)
                out.write(chunk)
            out.flush()
            os.fsync(out.fileno())
        sha = h.hexdigest()
        dest = blobs_dir / sha
        if dest.exists():
            os.remove(tmp)
        else:
            os.replace(tmp, dest)
        return sha
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise


def mod_metadata(jar):
    """(environment, ids, depends) from fabric.mod.json / quilt.mod.json, or None if not a Fabric/Quilt jar."""
    try:
        with zipfile.ZipFile(jar) as z:
            names = z.namelist()
            if "fabric.mod.json" in names:
                m = json.loads(z.read("fabric.mod.json").decode("utf-8"))
                ids = {m.get("id")} | set(m.get("provides", []))
                return m.get("environment", "*"), ids, set((m.get("depends") or {}).keys())
            if "quilt.mod.json" in names:
                q = json.loads(z.read("quilt.mod.json").decode("utf-8")).get("quilt_loader", {})
                env = (q.get("minecraft") or {}).get("environment", "*")
                ids = {q.get("id")} | {p if isinstance(p, str) else p.get("id") for p in q.get("provides", [])}
                deps = {d if isinstance(d, str) else d.get("id") for d in q.get("depends", [])}
                return env, ids, deps
    except (zipfile.BadZipFile, OSError, ValueError, AttributeError):
        pass
    return None


# ----------------------------------------------------------------------------- publish

def resolve_variants(pack):
    raw = pack.get("variants") or {"full": {}}
    for name in raw:
        if not VARIANT_RE.match(name):
            raise PublishError(f"bad variant name '{name}'")
    resolved = {}

    def resolve(name, stack):
        if name in resolved:
            return resolved[name]
        if name in stack:
            raise PublishError("extends cycle: " + " -> ".join(stack + [name]))
        if name not in raw:
            raise PublishError(f"variant '{stack[-1]}' extends unknown variant '{name}'")
        v = raw[name]
        if v.get("extends"):
            parent = resolve(v["extends"], stack + [name])
        else:
            parent = {"exclude": [], "overlays": [],
                      "include": pack.get("include", ["mods"]), "clean": pack.get("clean")}
        r = {
            "exclude": parent["exclude"] + list(v.get("exclude", [])),
            "overlays": parent["overlays"] + ([v["overlay"]] if v.get("overlay") else []),
            "include": v.get("include", parent["include"]),
            "clean": v.get("clean", parent["clean"]),
        }
        resolved[name] = r
        return r

    for name in raw:
        resolve(name, [])
    return resolved


def walk_files(base, rel_dirs):
    """{lowercase path: (path, absolute file)} for every non-hidden file under base/<rel_dir>."""
    out = {}
    for d in rel_dirs:
        top = base / d
        if not top.is_dir():
            warn(f"folder '{d}' does not exist in {base}")
            continue
        for f in sorted(top.rglob("*")):
            if f.is_file() and not any(part.startswith(".") for part in f.relative_to(base).parts):
                rel = f.relative_to(base).as_posix()
                out[rel.lower()] = (rel, f)
    return out


def build_variant(src, name, v):
    files = walk_files(src, v["include"])
    for g in v["exclude"]:
        rx = glob_to_regex(g)
        hits = [k for k, (p, _) in files.items() if rx.fullmatch(p)]
        if not hits:
            warn(f"[{name}] exclude '{g}' matches nothing")
        for k in hits:
            del files[k]
    for ov in v["overlays"]:
        ov_dir = src / ov
        if not ov_dir.is_dir():
            raise PublishError(f"[{name}] overlay folder '{ov}' does not exist")
        for f in sorted(ov_dir.rglob("*")):
            if f.is_file() and not f.name.startswith("."):
                rel = f.relative_to(ov_dir).as_posix()
                files[rel.lower()] = (rel, f)
    for k, (p, _) in files.items():
        err = check_path(p)
        if err:
            raise PublishError(f"[{name}] bad path '{p}': {err}")
    return files


def modrinth_urls(files):
    """{file: CDN url} for the files Modrinth hosts with exactly the same bytes (looked up by SHA-512)."""
    by_hash = {}
    for f in files:
        by_hash.setdefault(hash_file(f, "sha512"), []).append(f)
    hashes, out = list(by_hash), {}
    for i in range(0, len(hashes), 200):
        req = urllib.request.Request(
            MODRINTH_API, headers={"User-Agent": USER_AGENT, "Content-Type": "application/json"},
            data=json.dumps({"hashes": hashes[i:i + 200], "algorithm": "sha512"}).encode())
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                versions = json.load(r)
        except (OSError, ValueError) as ex:
            warn(f"Modrinth lookup failed ({ex}): these files are served from this server instead")
            break
        for version in versions.values():
            for vf in version.get("files", []):
                if vf.get("url", "").startswith("https://"):
                    for f in by_hash.get(vf.get("hashes", {}).get("sha512"), []):
                        out[f] = vf["url"]
    return out


def clean_url(path, url):
    """Validate a hand-written download link and percent-encode what Java's URI class refuses (spaces, [ ]...)."""
    u = urllib.parse.urlsplit(url)
    local = u.scheme == "http" and u.hostname in ("localhost", "127.0.0.1")
    if not u.hostname or not (u.scheme == "https" or local):
        raise PublishError(f"urls: link for '{path}' must be https://: {url}")
    return urllib.parse.urlunsplit((u.scheme, u.netloc, urllib.parse.quote(u.path, safe="/%:@!$&'()*+,;=~"),
                                    urllib.parse.quote(u.query, safe="/%:@!$&'()*+,;=~?"), ""))


def sha256_url(url):
    h = hashlib.sha256()
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            if url.startswith("https://") and not r.geturl().startswith("https://"):
                raise PublishError(f"urls: {url} redirects to plain http")
            for chunk in iter(lambda: r.read(1 << 16), b""):
                h.update(chunk)
    except OSError as ex:
        raise PublishError(f"urls: cannot download {url}: {ex}")
    return h.hexdigest()


def external_urls(pack, variant_files):
    """{file: url} for the files players download from another host instead of /files/<sha256>."""
    out = {}
    if pack.get("modrinth"):
        files = {f for vf in variant_files.values() for p, f in vf.values() if p.lower().endswith((".jar", ".zip"))}
        out = modrinth_urls(sorted(files))
        print(f"  {len(out)} of {len(files)} jar/zip files are downloaded from Modrinth")
    for path, url in (pack.get("urls") or {}).items():
        # the same path can be a different file in another variant (overlay)
        files = {vf[path.lower()][1] for vf in variant_files.values() if path.lower() in vf}
        if not files:
            warn(f"urls: '{path}' is not in any variant")
            continue
        url = clean_url(path, url)
        sha = sha256_url(url)
        same = [f for f in files if hash_file(f) == sha]
        if not same:
            raise PublishError(f"urls: {url} is not the same file as '{path}' in the pack folder")
        for f in same:
            out[f] = url
    return out


def check_mods(pack_name, variant_files):
    full_like = {}
    for files in variant_files.values():
        full_like.update(files)
    meta = {k: mod_metadata(f) for k, (p, f) in full_like.items() if p.lower().endswith(".jar")}
    for vname, files in variant_files.items():
        for k, m in meta.items():
            if k in files:
                continue
            path = full_like[k][0]
            if m is None:
                print(f"  note: [{vname}] excludes {path} (not a Fabric/Quilt jar, can't check if it is client-only)")
            elif m[0] != "client":
                warn(f"[{vname}] {path} is not client-only: {vname} players may be unable to join the server")
        ids = set()
        for k in files:
            if meta.get(k):
                ids |= meta[k][1]
        for k in files:
            if not meta.get(k):
                continue
            for dep in meta[k][2] - IGNORE_DEPS:
                if dep in ids or (dep.startswith("fabric-") and "fabric-api" in ids):
                    continue
                warn(f"[{vname}] {files[k][0]} depends on '{dep}', which is not in this variant")


LOADER_IDS = {"fabric": "fabric-loader", "quilt": "quilt-loader", "forge": "forge", "neoforge": "neoforge"}


def mrpack_dependencies(pack):
    """{"minecraft": ..., "<loader>": ...} from pack.json, or None (with a warning) if it can't be built."""
    mc = pack.get("minecraft")
    if not mc:
        warn("no \"minecraft\" in pack.json: skipping .mrpack")
        return None
    deps = {"minecraft": mc}
    loader = (pack.get("loader") or "").split()
    if loader and loader[0].lower() not in ("vanilla", "none"):
        if len(loader) != 2 or loader[0].lower() not in LOADER_IDS:
            warn(f"loader '{pack.get('loader')}' must look like 'fabric 0.16.10' "
                 f"({', '.join(LOADER_IDS)}): skipping .mrpack")
            return None
        deps[LOADER_IDS[loader[0].lower()]] = loader[1]
    return deps


def write_mrpack(dest, pack, variant, deps, client_jar, manifest_url, version_id):
    """Modrinth App instance: right Minecraft + loader, packsync.jar in the instance folder. Mods come from packsync."""
    jvm_arg = f"-javaagent:packsync.jar={manifest_url}"
    index = {
        "formatVersion": 1,
        "game": "minecraft",
        "versionId": version_id,
        "name": f"{pack['name']}-{variant}",
        "summary": f"Synced by packsync. Add to the instance's Java arguments: {jvm_arg}",
        "files": [],
        "dependencies": deps,
    }
    howto = (f"packsync: {pack['name']} ({variant})\n\n"
             "This instance downloads its mods itself every time you press Play.\n"
             "One-time setup in the Modrinth App:\n"
             "  Instance > Settings (gear) > Java and memory > Custom Java arguments, add:\n\n"
             f"  {jvm_arg}\n\n"
             "If the game does not start after adding it, replace 'packsync.jar' with the full path to\n"
             "packsync.jar in this folder (Instance > Open folder), e.g.\n"
             "  -javaagent:C:/Users/you/AppData/Roaming/ModrinthApp/profiles/<instance>/packsync.jar=...\n")
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=dest.parent, prefix=".tmp-")
    os.close(fd)
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("modrinth.index.json", json.dumps(index, indent=2))
        z.write(client_jar, "overrides/packsync.jar")
        z.writestr("overrides/PACKSYNC-README.txt", howto)
    os.replace(tmp, dest)


PRISM_LOADER_UIDS = {"fabric-loader": "net.fabricmc.fabric-loader", "quilt-loader": "org.quiltmc.quilt-loader",
                     "forge": "net.minecraftforge", "neoforge": "net.neoforged"}


def write_prism_zip(dest, pack, variant, deps, client_jar, manifest_url):
    """Prism Launcher instance: right Minecraft + loader, packsync.jar in the game folder and the -javaagent
    JVM argument already set, so the player only imports it and presses Play."""
    components = [{"important": True, "uid": "net.minecraft", "version": deps["minecraft"]}]
    for key, uid in PRISM_LOADER_UIDS.items():
        if key in deps:
            if key in ("fabric-loader", "quilt-loader"):
                components.append({"dependencyOnly": True, "uid": "net.fabricmc.intermediary",
                                   "version": deps["minecraft"]})
            components.append({"uid": uid, "version": deps[key]})
    name = f"{pack['name']}-{variant}"
    # The working directory is the instance's minecraft/ folder, so a relative jar path works on every OS.
    cfg = ("[General]\n"
           "ConfigVersion=1.3\n"
           "InstanceType=OneSix\n"
           f"name={name}\n"
           "OverrideJavaArgs=true\n"
           f"JvmArgs=-javaagent:packsync.jar={manifest_url}\n"
           f"notes=Synced by packsync from {manifest_url}\n")
    howto = (f"packsync: {pack['name']} ({variant})\n\n"
             "This instance downloads its mods itself every time you press Play.\n"
             "Nothing to set up: the Java argument is already in Edit > Settings > Java arguments:\n\n"
             f"  -javaagent:packsync.jar={manifest_url}\n\n"
             "To switch variant (e.g. full -> lite), change the URL there.\n")
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=dest.parent, prefix=".tmp-")
    os.close(fd)
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("instance.cfg", cfg)
        z.writestr("mmc-pack.json", json.dumps({"components": components, "formatVersion": 1}, indent=2))
        z.write(client_jar, "minecraft/packsync.jar")
        z.writestr("minecraft/PACKSYNC-README.txt", howto)
    os.replace(tmp, dest)


def write_installer(dest, client_jar, public_url):
    """packsync.jar with this server's URL inside: players double-click it, it lists the packs and sets up the
    vanilla launcher (loader, installation with the -javaagent argument, mods)."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=dest.parent, prefix=".tmp-")
    os.close(fd)
    with zipfile.ZipFile(client_jar) as src, zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as z:
        for item in src.infolist():  # keep META-INF/MANIFEST.MF first
            if item.filename != "packsync-server.txt":
                z.writestr(item, src.read(item.filename))
        z.writestr("packsync-server.txt", public_url + "\n")
    os.replace(tmp, dest)


def diff(old_manifest, new_files):
    old = {e["path"]: e["sha256"] for e in old_manifest.get("files", [])} if old_manifest else {}
    new = {e["path"]: e["sha256"] for e in new_files}
    added = sorted(set(new) - set(old))
    removed = sorted(set(old) - set(new))
    updated = sorted(p for p in set(new) & set(old) if new[p] != old[p])
    return added, updated, removed


def publish(sources, data, public_url, client_jar=None):
    public_url = public_url.rstrip("/")
    blobs, tmp, packs_dir = data / "blobs", data / "tmp", data / "packs"
    blobs.mkdir(parents=True, exist_ok=True)
    plans = []  # (pack, {variant: manifest})
    seen_names = set()
    for src in sources:
        src = Path(src)
        pj = src / "pack.json"
        if not pj.is_file():
            raise PublishError(f"{src} has no pack.json")
        pack = json.loads(pj.read_text(encoding="utf-8"))
        name = pack.get("name", "")
        if not PACK_RE.match(name):
            raise PublishError(f"{pj}: bad pack name '{name}'")
        if name in seen_names:
            raise PublishError(f"duplicate pack name '{name}'")
        seen_names.add(name)
        print(f"pack {name} ({src})")
        variants = resolve_variants(pack)
        variant_files = {vn: build_variant(src, vn, v) for vn, v in variants.items()}
        check_mods(name, variant_files)

        external = external_urls(pack, variant_files)

        # store every blob of every variant before writing any manifest
        hashes = {}
        for files in variant_files.values():
            for _, f in files.values():
                if f not in hashes:
                    hashes[f] = hash_file(f) if f in external else store_blob(f, blobs, tmp)
        manifests = {}
        now = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        for vn, files in variant_files.items():
            entries = []
            for _, (p, f) in sorted(files.items()):
                sha = hashes[f]
                entries.append({"path": p, "sha256": sha, "size": f.stat().st_size,
                                "url": external.get(f) or f"{public_url}/files/{sha}"})
            m = {"generated": now, "files": entries}
            if variants[vn]["clean"]:
                m["clean"] = variants[vn]["clean"]
            manifests[vn] = m
        plans.append((pack, manifests))

    # write manifests, print changes, drop removed variants
    index = {"packs": []}
    for pack, manifests in plans:
        name = pack["name"]
        pdir = packs_dir / name
        info = {"name": name}
        for k in ("minecraft", "loader", "description"):
            if pack.get(k):
                info[k] = pack[k]
        info["variants"] = {}
        deps = None
        if client_jar is None:
            warn(f"packsync.jar not found (use --client-jar): skipping .mrpack and Prism zip for {name}")
        else:
            deps = mrpack_dependencies(pack)
        for vn, m in manifests.items():
            mf = pdir / vn / "manifest.json"
            old = json.loads(mf.read_text(encoding="utf-8")) if mf.is_file() else None
            added, updated, removed = diff(old, m["files"])
            atomic_write_json(mf, m)
            print(f"  {name}/{vn}: {len(m['files'])} files, +{len(added)} ~{len(updated)} -{len(removed)}")
            for tag, lst in (("+", added), ("~", updated), ("-", removed)):
                for p in lst:
                    print(f"      {tag} {p}")
            murl = f"{public_url}/packs/{name}/{vn}/manifest.json"
            info["variants"][vn] = {"url": murl, "files": len(m["files"]),
                                    "bytes": sum(e["size"] for e in m["files"])}
            if deps is not None:
                write_mrpack(pdir / vn / "pack.mrpack", pack, vn, deps, client_jar, murl,
                             f"{vn}-{m['generated']}")
                info["variants"][vn]["mrpack"] = f"{public_url}/packs/{name}/{vn}/pack.mrpack"
                write_prism_zip(pdir / vn / "prism.zip", pack, vn, deps, client_jar, murl)
                info["variants"][vn]["prism"] = f"{public_url}/packs/{name}/{vn}/prism.zip"
        if pdir.is_dir():
            for d in pdir.iterdir():
                if d.is_dir() and d.name not in manifests:
                    shutil.rmtree(d)
                    print(f"  {name}/{d.name}: variant removed")
        index["packs"].append(info)

    # keep packs published earlier that were not part of this run in the index
    old_index = packs_dir / "index.json"
    if old_index.is_file():
        for p in json.loads(old_index.read_text(encoding="utf-8")).get("packs", []):
            if p["name"] not in seen_names and (packs_dir / p["name"]).is_dir():
                index["packs"].append(p)
    index["packs"].sort(key=lambda p: p["name"])
    if client_jar is not None:
        write_installer(data / "packsync-installer.jar", client_jar, public_url)
        index["installer"] = f"{public_url}/packsync-installer.jar"
        print(f"installer: {index['installer']}")
    atomic_write_json(old_index, index)
    print(f"index: {public_url}/packs/index.json")


# ----------------------------------------------------------------------------- serve

class Handler(BaseHTTPRequestHandler):
    data = Path("data")
    server_version = "packsync-testserver"

    def do_HEAD(self):
        self.handle_get(head=True)

    def do_GET(self):
        self.handle_get(head=False)

    def handle_get(self, head):
        path = self.path.split("?", 1)[0]
        parts = path.strip("/").split("/") if path.strip("/") else []
        if path == "/":
            return self.send_index_page(head)
        if len(parts) == 2 and parts[0] == "files" and SHA_RE.match(parts[1]):
            return self.send_file(self.data / "blobs" / parts[1], "application/octet-stream",
                                  "public, max-age=31536000, immutable", head)
        if parts == ["packsync-installer.jar"]:
            return self.send_file(self.data / "packsync-installer.jar", "application/java-archive", "no-cache", head,
                                  filename="packsync-installer.jar")
        if parts == ["packs", "index.json"]:
            return self.send_file(self.data / "packs" / "index.json", "application/json; charset=utf-8",
                                  "no-cache", head)
        if (len(parts) == 4 and parts[0] == "packs" and PACK_RE.match(parts[1])
                and VARIANT_RE.match(parts[2]) and parts[3] == "manifest.json"):
            return self.send_file(self.data / "packs" / parts[1] / parts[2] / "manifest.json",
                                  "application/json; charset=utf-8", "no-cache", head)
        if (len(parts) == 4 and parts[0] == "packs" and PACK_RE.match(parts[1])
                and VARIANT_RE.match(parts[2]) and parts[3] == "pack.mrpack"):
            return self.send_file(self.data / "packs" / parts[1] / parts[2] / "pack.mrpack",
                                  "application/x-modrinth-modpack+zip", "no-cache", head,
                                  filename=f"{parts[1]}-{parts[2]}.mrpack")
        if (len(parts) == 4 and parts[0] == "packs" and PACK_RE.match(parts[1])
                and VARIANT_RE.match(parts[2]) and parts[3] == "prism.zip"):
            return self.send_file(self.data / "packs" / parts[1] / parts[2] / "prism.zip",
                                  "application/zip", "no-cache", head,
                                  filename=f"{parts[1]}-{parts[2]}-prism.zip")
        if len(parts) == 2 and parts[0] == "modpacks" and PACK_RE.match(parts[1]):
            return self.send_file(self.data / "modpacks" / parts[1] / "manifest.sealed",
                                  "application/json; charset=utf-8", "no-cache", head)
        if len(parts) > 3 and parts[0] == "modpacks" and PACK_RE.match(parts[1]) and parts[2] == "files":
            rel = urllib.parse.unquote("/".join(parts[3:]))
            if check_path(rel) is None:
                return self.send_file(self.data / "modpacks" / parts[1] / "files" / rel,
                                      "application/octet-stream", "no-cache", head)
        self.send_error(404)

    def send_file(self, f, ctype, cache, head, filename=None):
        if not f.is_file():
            return self.send_error(404)
        size = f.stat().st_size
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(size))
        self.send_header("Cache-Control", cache)
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.end_headers()
        if not head:
            with open(f, "rb") as fh:
                shutil.copyfileobj(fh, self.wfile, 1 << 16)

    def send_index_page(self, head):
        idx = self.data / "packs" / "index.json"
        index = json.loads(idx.read_text(encoding="utf-8")) if idx.is_file() else {}
        packs = index.get("packs", [])
        rows = []
        for p in packs:
            meta = " · ".join(html.escape(p[k]) for k in ("minecraft", "loader") if p.get(k))
            rows.append(f"<h2>{html.escape(p['name'])}</h2><p>{meta}</p><table>")
            for vn, v in p["variants"].items():
                arg = html.escape(f"-javaagent:packsync.jar={v['url']}")
                rows.append(f"<tr><td><b>{html.escape(vn)}</b></td><td>{v['files']} files, "
                            f"{v['bytes'] / 1e6:.1f} MB</td><td><code>{arg}</code></td><td>"
                            + (f"<a href='{html.escape(v['mrpack'])}'>Modrinth App (.mrpack)</a>"
                               if v.get("mrpack") else "")
                            + (f" · <a href='{html.escape(v['prism'])}'>Prism Launcher (.zip)</a>"
                               if v.get("prism") else "") + "</td></tr>")
            rows.append("</table>")
        body = ("<!DOCTYPE html><html><head><meta charset='utf-8'><title>packsync</title><style>"
                "body{font-family:system-ui,sans-serif;max-width:980px;margin:2rem auto;padding:0 1rem}"
                "td{padding:.3rem .8rem .3rem 0;vertical-align:top}code{background:#eee;padding:.2rem .4rem;"
                "user-select:all;word-break:break-all}.inst{background:#eef6ee;padding:.8rem;border-radius:6px}</style></head><body><h1>packsync</h1>"
                + (f"<p class='inst'><b>Vanilla Minecraft Launcher (Windows / Linux):</b> download "
                   f"<a href='{html.escape(index['installer'])}'>packsync-installer.jar</a>, double-click it and press "
                   "<b>Install</b>. It installs the mod loader, adds the installation to the launcher and downloads "
                   "the mods. Needs Java 17+.</p>" if index.get("installer") else "")
                + "<p>Or by hand: add the line for your pack to the launcher's JVM arguments.</p>"
                + ("".join(rows) or "<p>No packs published yet.</p>") + "</body></html>").encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        if not head:
            self.wfile.write(body)


def serve(data, host, port):
    Handler.data = Path(data)
    httpd = ThreadingHTTPServer((host, port), Handler)
    print(f"serving {Path(data).resolve()} on http://{host}:{port}/  (Ctrl+C to stop)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


# ----------------------------------------------------------------------------- example

def fake_mod(path, mod_id, env="*", depends=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    meta = {"schemaVersion": 1, "id": mod_id, "version": "1.0.0", "environment": env,
            "depends": {"fabricloader": "*", **{d: "*" for d in (depends or [])}}}
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("fabric.mod.json", json.dumps(meta))
        z.writestr(f"{mod_id}.txt", f"fake mod {mod_id}\n")


def example(dest):
    src = Path(dest) / "survival-1.21.1"
    if src.exists():
        raise PublishError(f"{src} already exists")
    m = src / "mods"
    fake_mod(m / "fabric-api-0.110.0.jar", "fabric-api")
    fake_mod(m / "lithium-0.14.3.jar", "lithium")
    fake_mod(m / "sodium-0.6.5.jar", "sodium", "client")
    fake_mod(m / "iris-1.8.1.jar", "iris", "client", ["sodium"])
    fake_mod(m / "distanthorizons-2.3.0.jar", "distanthorizons", "client")
    fake_mod(m / "entity_model_features-2.4.jar", "entity_model_features", "client")
    fake_mod(m / "farmersdelight-1.2.6.jar", "farmersdelight", "*", ["fabric-api"])
    (src / "config").mkdir()
    (src / "config" / "sodium-options.json").write_text('{"quality": "fancy"}\n')
    (src / "variants" / "lite" / "config").mkdir(parents=True)
    (src / "variants" / "lite" / "config" / "sodium-options.json").write_text('{"quality": "fast"}\n')
    (src / "pack.json").write_text(json.dumps({
        "name": "survival-1.21.1", "minecraft": "1.21.1", "loader": "fabric 0.16.10",
        "include": ["mods", "config"], "clean": ["mods"],
        "variants": {
            "full": {},
            "lite": {"exclude": ["mods/iris-*.jar", "mods/distanthorizons-*.jar"], "overlay": "variants/lite"},
            "potato": {"extends": "lite", "exclude": ["mods/entity_model_features-*.jar"]},
        },
    }, indent=2) + "\n")
    print(f"created example pack in {src}")


# ----------------------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description="packsync test server")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("publish", help="publish pack source folders")
    p.add_argument("sources", nargs="+")
    p.add_argument("--data", default="data")
    p.add_argument("--public-url", default="http://127.0.0.1:8080")
    p.add_argument("--client-jar", default=str(Path(__file__).resolve().parent.parent / "build" / "libs" / "packsync.jar"),
                   help="packsync.jar to put inside the .mrpack / Prism files (default: ../build/libs/packsync.jar)")
    s = sub.add_parser("serve", help="serve the data folder over HTTP")
    s.add_argument("--data", default="data")
    s.add_argument("--host", default="0.0.0.0")
    s.add_argument("--port", type=int, default=8080)
    e = sub.add_parser("example", help="create a sample pack source")
    e.add_argument("dest", nargs="?", default="packs-src")
    a = ap.parse_args()
    try:
        if a.cmd == "publish":
            jar = Path(a.client_jar)
            publish(a.sources, Path(a.data), a.public_url, jar if jar.is_file() else None)
        elif a.cmd == "serve":
            serve(a.data, a.host, a.port)
        else:
            example(a.dest)
    except PublishError as ex:
        print(f"ERROR: {ex}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
