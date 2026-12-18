#!/usr/bin/env python3
"""
Writes Prism Launcher mod metadata (mods/.index/<slug>.pw.toml) for every jar in a mods folder that Modrinth knows,
so Prism shows "Modrinth" as the provider (and can check for updates) instead of "Unknown".

Jars are matched by SHA-1 through Modrinth's /v2/version_files, so only the exact files published there match.
Jars not on Modrinth are listed at the end and keep no metadata.

Usage: python3 modrinth_index.py <mods folder>        e.g. python3 tools/modrinth-index/modrinth_index.py Foggia/mods
"""
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

API = "https://api.modrinth.com/v2"
UA = "packsync-tools/1.0"


def api(path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(API + path, data=data, headers={
        "User-Agent": UA, "Content-Type": "application/json", "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def hashes(path):
    sha1, sha512 = hashlib.sha1(), hashlib.sha512()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            sha1.update(chunk)
            sha512.update(chunk)
    return sha1.hexdigest(), sha512.hexdigest()


def q(s):
    return '"' + str(s).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t") + '"'


def side(project):
    client = project.get("client_side") != "unsupported"
    server = project.get("server_side") != "unsupported"
    return "client" if client and not server else "server" if server and not client else "both"


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    mods = Path(sys.argv[1])
    jars = sorted(p for p in mods.iterdir() if p.is_file() and p.suffix.lower() == ".jar")
    print(f"Hashing {len(jars)} jars...")
    local = {}  # sha512 -> (jar, sha512)
    for jar in jars:
        _, s512 = hashes(jar)
        local[s512] = (jar, s512)

    versions = {}
    keys = list(local)
    for i in range(0, len(keys), 100):
        versions.update(api("/version_files", {"hashes": keys[i:i + 100], "algorithm": "sha512"}))

    ids = sorted({v["project_id"] for v in versions.values()})
    projects = {}
    for i in range(0, len(ids), 100):
        batch = ids[i:i + 100]
        for p in api("/projects?ids=" + urllib.request.quote(json.dumps(batch))):
            projects[p["id"]] = p

    index = mods / ".index"
    index.mkdir(exist_ok=True)
    # Keep existing metadata (e.g. written by Prism itself), but drop entries whose jar is gone.
    covered = set()
    for old in index.glob("*.pw.toml"):
        fn = next((l.split("=", 1)[1].strip().strip('"\'') for l in old.read_text(encoding="utf-8").splitlines()
                   if l.startswith("filename")), None)
        if fn and not (mods / fn).exists() and not (mods / (fn + ".disabled")).exists():
            old.unlink()
            print(f"Removed stale {old.name}")
        elif fn:
            covered.add(fn)
    used = {p.name[:-len(".pw.toml")] for p in index.glob("*.pw.toml")}
    written, kept, missing = 0, 0, []
    for s1, (jar, s512) in sorted(local.items(), key=lambda kv: kv[1][0].name.lower()):
        if jar.name in covered:
            kept += 1
            continue
        v = versions.get(s1)
        if v is None:
            missing.append(jar.name)
            continue
        p = projects[v["project_id"]]
        f = next((f for f in v["files"] if f["hashes"].get("sha512") == s512), v["files"][0])
        slug = "".join(c if (c.isalnum() or c in "-_.") else "_" for c in str(p["slug"])).strip(".") or "mod"
        name, n = slug, 2
        while name in used:
            name, n = f"{slug}-{n}", n + 1
        used.add(name)
        lines = [
            f"filename = {q(jar.name)}",
            f"name = {q(p['title'])}",
            f"side = {q(side(p))}",
            f"x-prismlauncher-loaders = [{', '.join(q(l) for l in v.get('loaders', []))}]",
            f"x-prismlauncher-mc-versions = [{', '.join(q(g) for g in v.get('game_versions', []))}]",
            f"x-prismlauncher-release-type = {q(v.get('version_type', 'release'))}",
            "",
            "[download]",
            f"hash = {q(s512)}",
            'hash-format = "sha512"',
            'mode = "url"',
            f"url = {q(f['url'])}",
            "",
            "[update]",
            "[update.modrinth]",
            f"mod-id = {q(p['id'])}",
            f"version = {q(v['id'])}",
            "",
        ]
        (index / f"{name}.pw.toml").write_text("\n".join(lines), encoding="utf-8")
        written += 1

    print(f"Modrinth: {written} written, {kept} already had metadata, {len(jars)} jars -> {index}")
    if missing:
        print(f"Not on Modrinth ({len(missing)}), provider stays unknown:")
        for m in missing:
            print("  " + m)


if __name__ == "__main__":
    main()
