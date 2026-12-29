# Helper Tools & Local Test Server

## 1. Prism Modrinth Metadata Generator (`tools/modrinth-index/`)

Generates Prism Launcher `mods/.index/<slug>.pw.toml` metadata files for every JAR in a `mods/` folder that matches an exact SHA-1 on Modrinth, so Prism displays Modrinth as the provider and can check for updates.

```sh
python3 tools/modrinth-index/modrinth_index.py <mods-folder>
# Example:
python3 tools/modrinth-index/modrinth_index.py ./my-pack/mods
```

- Requires Python 3.9+ (standard library only, no third-party dependencies).
- JARs not found on Modrinth are listed at the end and left untouched.

---

## 2. Standalone Forge Recipe Editor (`tools/recipe-editor/`)

Scans a Forge modpack's `mods/` JARs and a vanilla Minecraft client extra JAR to extract item/block models, textures, names, tags, and recipes into a single self-contained HTML datapack recipe editor.

```sh
./tools/recipe-editor/build.sh [mods_dir] [vanilla_client_extra_jar]
```

- Requires Python 3 and Pillow (`PIL`).
- Outputs a standalone HTML file embedding the extracted JSON data and Base64 texture atlas.

---

## 3. Local Development Test Server (`testserver/`)

`testserver/packsync_server.py` is a zero-dependency single-file Python server useful for quick local experiments with pack layout and unsigned HTTP testing.

> **Development only:** `testserver/` does **not** produce hybrid Ed25519 + ML-DSA-87 signed envelopes or TUF-lite `/client/*` metadata, and speaks plain HTTP. Modern `packsync.jar` requires signed manifests and pinned Root trust — use `packsync-srv` for all production and real-client testing. See [`testserver/README.md`](../testserver/README.md) for usage details.
