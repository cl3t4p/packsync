# packsync

Keeps Minecraft modpacks automatically up to date and cryptographically verified for everyone who plays them. On every
launch, before the game loads, the `packsync.jar` Java agent verifies the pack's hybrid post-quantum signature,
downloads missing or updated files, and cleans up removed mods—backed by `packsync-srv`, a content-addressed Rust
publisher, OIDC-protected Admin Web UI, and Pack Builder with zero private keys on the server.

- **Loaders & versions:** Vanilla, Fabric, Quilt, Forge, and NeoForge (Minecraft 1.18+)
- **Platforms:** Linux, Windows, and macOS (Java 17+ for players; Rust binary/Docker for server)
- **Self-contained client:** Single `packsync.jar` with shaded & relocated Bouncy Castle ML-DSA-87 verifier (no external runtime dependencies)

---

## Key Features

### Player Client & Installer (`packsync.jar`)
- **Automatic pre-launch Java agent:** One JVM argument (`-javaagent:packsync.jar=<manifest-url>`) keeps mods and configs synced on every launch before Minecraft loads.
- **GUI & CLI installer:** Double-click `packsync.jar` (or run `java -jar packsync.jar install ...`) to automatically install Fabric, Quilt, Forge, or NeoForge, copy `packsync.jar`, configure **Minecraft Launcher** or **Prism Launcher** profiles, suggest memory/variant settings based on system RAM, and sync mods immediately. Supports in-place updates preserving existing folders, variants, and memory settings.
- **Offline installer builds:** Optionally bake `installer.properties`, a custom icon, and a local mods `.zip` (`offline=`) for air-gapped or pre-packaged distribution.
- **Safe atomic updates:** Downloads into `.packsync/downloads/`, enforces exact declared byte sizes while streaming, verifies SHA-256 digests, fsyncs, and atomically replaces files only after every download succeeds. Rejects path traversal, Windows-reserved filenames, control/BiDi characters, and symlinks inside the game directory.
- **Strict folder cleanup (`clean`):** Optionally removes unlisted `.jar` files in designated folders (e.g. `mods/`) while leaving player-editable files (`options.txt`, worlds, screenshots) untouched.

### Post-Quantum Cryptographic Security (`packsync-signed-v1`)
- **Hybrid Ed25519 + ML-DSA-87 (FIPS 204, NIST Category 5):** Every manifest and `/packs/index.json` is wrapped in an atomic signed envelope over the exact decoded UTF-8 payload bytes. Both Ed25519 and ML-DSA-87 must verify (logical AND) against public keys pinned inside `packsync.jar`.
- **Zero private keys on the web server (Two-Tier TUF-lite Trust):** Cold Root keys and operational signing keys (`*.key`, mode `0600`, encrypted with **Argon2id + AES-256-GCM**) stay strictly offline on maintainers' workstations. The server only mounts the public pinned Root trust anchor (`packsync-root.json`, read-only) and serves signed `/client/root/*`, `/client/keys.json`, and `/client/release.json`.
- **Anti-rollback, scope binding, and opt-in expiry:** Domain-separated signing contexts (`packsync-manifest-v1`, `packsync-index-v1`), URL-to-`(pack, variant)` scope enforcement, persistent monotonic `revision` tracking for both manifests and `index.json`, strict duplicate-key JSON rejection, and optional `expires` timestamps to prevent freeze attacks.
- **Fail-closed client & HTTPS-only production:** Any cryptographic, scope, rollback, expiry, symlink, or transport-security violation aborts launch immediately. Non-loopback `http://` URLs are rejected unless `--insecure-dev` / `-Dpacksync.insecureDev=true` is explicitly enabled.
- **Dynamic key rotation & multi-maintainer support:** Operational keys, roles (`client`, `pack`, `index`), per-pack scopes (`packs[]`), and OIDC principal bindings (`principals[]`) are managed natively via 2-of-3 Root-signed `/client/keys.json` proposals (`packsync-srv keyset propose` + `cosign` + `/admin` → **Client & Keys**) with zero server restarts or client rebuilds (legacy static `packsync-keys.json` and `PACKSYNC_KEY_BINDINGS` are deprecated).

### Server, Publisher & Multi-Maintainer Workflows (`packsync-srv`)
- **Content-addressed immutable storage:** Deduplicates blobs across all packs and variants under `data/blobs/<sha256>` with atomic temp-file writes, `fsync`, POSIX `flock` publish locking, and non-clobbering finalization.
- **Pack variants & validation:** Define multiple variants per pack (`full`, `lite`, `potato`, etc.) with `extends` inheritance, case-insensitive glob `exclude` rules, and per-variant `overlay` directories. Automatically inspects Fabric, Quilt, Forge, and NeoForge JAR metadata (including nested Jar-in-Jar) to warn on missing dependencies or excluded non-client-only mods.
- **Modrinth CDN offloading & external URLs:** Automatically resolves matching JARs/ZIPs to verified `https://cdn.modrinth.com/` URLs (saving server bandwidth and disk) or verified custom HTTPS `urls`.
- **Launcher bundles & public catalog:** Automatically generates a dark/light-mode static catalog (`/`), pre-configured `packsync-installer.jar`, Modrinth `.mrpack`, and Prism Launcher `.zip` archives—each cryptographically bound by SHA-256 inside the signed `packs/index.json`.
- **Two offline-signed remote publishing flows:**
  1. **Signed `.psbundle` drag-and-drop:** Build an offline-signed release archive (`packsync-srv bundle` or `packsync-srv sign`) and upload it in `/admin` for live cryptographic + file-diff preview and one-click atomic publish.
  2. **Direct CLI push:** Mint a short-lived, strictly scoped `pst_...` bearer token (5–60 min, SHA-256 hashed in SQLite) in `/admin` and run `packsync-srv push`—skips blobs already on the server, uploads missing blobs in parallel, and commits signed manifests atomically.
- **Integrity, GC, search & auditing:**
  - `verify` / `POST /api/admin/verify`: re-hashes every blob on disk and cryptographically verifies every manifest and `packs/index.json`.
  - `gc` / `POST /api/admin/gc`: grace-period garbage collection of unreferenced blobs (enforced minimum 1-hour floor) plus stale temp-file cleanup.
  - **SQLite FTS5 search:** Fast BM25-ranked full-text search across pack names, Minecraft versions, loaders, descriptions, variants, signers, and mod filenames (available in both `/admin` and CLI `packsync-srv search`).
  - **Audit log (`publish.log`):** Append-only JSONL audit trail recording every publish, resign, unpublish, and key change with actor, auth method, signing key IDs, and per-variant diffs.

### OIDC Admin Web UI & Visual Pack Builder (`/admin`)
- **Authentik OIDC authentication:** Authorization Code flow with **PKCE (S256)**, cached JWKS JWT verification, `nonce`/`state` CSRF protection, mandatory fail-closed group enforcement (`OIDC_REQUIRED_GROUP`), AES-256-GCM encrypted `__Host-` session cookies backed by SQLite revocation, CSRF tokens on all mutating routes, strict CSP (`script-src 'self'`, no inline scripts), and `Cache-Control: no-store` on all `/auth/*` and `/api/admin/*` routes.
- **Visual Pack Builder:**
  - Create new drafts or import any live published pack for editing (persisted in SQLite).
  - Live Minecraft and loader version pickers (Mojang, Fabric, Quilt, NeoForge, Forge).
  - Integrated **Modrinth browser** with search, sanitized Markdown/HTML project descriptions, version/changelog selector, automatic required-dependency resolution, and verified SHA-512 → SHA-256 resolution.
  - Multi-file drag-and-drop custom blob uploads (mods, configs, overlays) with automatic `fabric.mod.json` / `quilt.mod.json` / `mods.toml` metadata inspection.
  - Variant editor with inheritance, click-to-exclude mod toggles, glob exclusions, and per-variant overlay uploads.
  - Exports an unsigned `.psunsigned` proposal for offline human-readable review (sanitized against terminal escape and BiDi spoofing) and local signing via `packsync-srv sign`.
- **Operations & token/session management:** View pack/variant file lists and signers, mint/revoke CLI push tokens, inspect the audit log, trigger integrity checks or GC, export unsigned unpublish proposals, and manage active sessions (`packsync-srv sessions list/revoke`) or trusted keys (`--allow-key-management` opt-in, disabled by default).

### Production Deployment & Helper Tools
- **Hardened deployment templates (`server/deploy/`):** Multi-stage non-root `Dockerfile`, read-only `docker-compose.yml` (`cap_drop: ALL`, `no-new-privileges`, memory/PID limits, `:ro` public key mount), rate-limited `nginx.conf`, `Caddyfile`, and step-by-step `AUTHENTIK.md`.
- **Auxiliary tools (`tools/`):**
  - `tools/modrinth-index/modrinth_index.py` — generates Prism Launcher `mods/.index/*.pw.toml` metadata from Modrinth.
  - `tools/recipe-editor/` — extracts Forge modpack items/textures/recipes into a standalone HTML recipe editor.

---

## How the Client Works

Add `packsync.jar` as a Java agent in your launcher's JVM arguments:

```
-javaagent:packsync.jar=https://packs.example.com/packs/<pack>/<variant>/manifest.json
```

On every launch it:

1. **Downloads and verifies the signed manifest** against the public keys baked into `packsync.jar`, checking both Ed25519 and ML-DSA-87 signatures, URL `(pack, variant)` scope, monotonic `revision`, and optional `expires` timestamp.
2. **Checks local files** against the manifest and `.packsync/state.json`.
3. **Downloads missing or changed files** (up to 8 in parallel) to `.packsync/downloads/` with strict declared-size limits, stall/timeout detection, and SHA-256 verification.
4. **Applies updates transactionally** once every download verifies: replaces changed files, removes previously synced files dropped from the pack, and optionally cleans unlisted `.jar` files in `clean` folders. It is all or nothing—if a download or replacement fails, existing files stay intact, and an interrupted update is rolled back automatically on the next launch.
5. **Starts the game.** Any security violation aborts launch immediately; transient network errors prompt whether to launch anyway (unless `-Dpacksync.required=true`).

### Client Install & JVM Arguments

- **With the installer:** double-click `packsync.jar`, or run `java -jar packsync.jar`. Enter the server URL (pre-filled when downloaded from `packsync-srv`), choose **Minecraft Launcher** or **Prism Launcher**, and press **Install** (or **Update**).
- **By hand:** place `packsync.jar` in the game directory and add the `-javaagent:` argument above.

| Optional JVM argument | Effect |
|---|---|
| `-Dpacksync.required=true` | Abort launch if sync fails or no manifest URL is set |
| `-Dpacksync.ui=false` | Disable the progress window |
| `-Dpacksync.gameDir=<dir>` | Override the detected game directory |
| `-Dpacksync.root=<file>` | Override baked-in pinned Root trust anchor (`packsync-root.json`) |
| `-Dpacksync.noSelfUpdate=true` | Skip online `/client/*` self-update checks (debugging only) |
| `-Dpacksync.keys=<file>` | Legacy override for static public key bundle (`packsync-keys.json`, offline/dev only) |
| `-Dpacksync.insecureDev=true` | Allow non-loopback `http://` URLs (development only) |

Logs are written to `.packsync/packsync.log` inside the game directory.

---

## Signed Manifest Format (`schema: 2`)

Published manifests are wrapped in a `packsync-signed-v1` envelope (`payload_b64` + `signatures[]`). The decoded inner JSON has the form:

```json
{
  "schema": 2,
  "pack": "survival-1.21.1",
  "variant": "full",
  "revision": 1,
  "generated": "2026-12-16T17:00:00Z",
  "files": [
    {
      "path": "mods/sodium-fabric-0.6.5+mc1.21.1.jar",
      "sha256": "<64 lowercase hex characters>",
      "size": 1048576,
      "url": "https://packs.example.com/files/<sha256>"
    }
  ],
  "clean": ["mods"]
}
```

Files listed in `files` are restored on every launch, so leave out player-modified files like `options.txt`. See [`SERVER.md`](SERVER.md) for the full HTTP contract, envelope specification, and `pack.json` schema.

---

## Commands

### Client (`packsync.jar`)

```sh
java -jar packsync.jar                                                  # open GUI installer
java -jar packsync.jar install https://packs.example.com [--prism]      # CLI installer
java -jar packsync.jar sync <manifest-url> [game-dir]                   # sync a folder without launching the game
java -jar packsync.jar verify <manifest-or-index.json> [--index]        # verify a signed envelope against pinned keys
java -jar packsync.jar generate <folder> --include mods --clean mods    # generate an unsigned file list
java -jar packsync.jar hash <file>...                                   # print SHA-256 digests
```

### Server & Maintainer CLI (`packsync-srv`)

```sh
# Keys, TUF-lite trust cache & offline 2-of-3 co-signing
packsync-srv keygen --out ~/keys/op.key --pub-out ./op.pub.json --label "primary-op"
packsync-srv root init --origin https://packs.example.com --threshold 2 --pub-key m2-root.pub.json --pub-key m3-root.pub.json --key m1-root.key -o root-v1.psproposal
packsync-srv cosign root-v1.psproposal --key m2-root.key --raw-out packsync-root.json [--push --server https://packs.example.com --token-env PACKSYNC_PUSH_TOKEN]
packsync-srv keyset propose --origin https://packs.example.com --add op.pub.json --principal sub:<authentik_sub> --key m1-root.key -o keys-rev1.psproposal
packsync-srv client propose ./packsync-core.jar --version 2.2.0 --server https://packs.example.com --key op.key -o client-rev1.psproposal
packsync-srv trust init --server https://packs.example.com --root-keys ./packsync-root.json   # seed local verified trust cache once
packsync-srv trust status                                                                     # inspect cached Root & operational keys

# Local publishing
packsync-srv publish ./packs-src/* --data ./data --base-url https://packs.example.com --key ~/keys/op.key --client-jar ./packsync.jar
packsync-srv resign --data ./data --key ~/keys/op.key [--extra-key ~/keys/new.key] [--expires-days 90]
packsync-srv unpublish <pack> --data ./data --key ~/keys/op.key

# Zero-key remote publishing & Pack Builder signing (uses local verified trust cache automatically; no --pub needed)
packsync-srv bundle ./packs-src/my-pack --base-url https://packs.example.com --server https://packs.example.com --key ~/keys/op.key -o release.psbundle
packsync-srv push ./packs-src/my-pack --server https://packs.example.com --key ~/keys/op.key --token-env PACKSYNC_PUSH_TOKEN
packsync-srv sign release.psunsigned --server https://packs.example.com --key ~/keys/op.key [--push --token-env PACKSYNC_PUSH_TOKEN | -o release.psbundle]
packsync-srv bundle-unpublish <pack> --server https://packs.example.com --key ~/keys/op.key -o unpublish.psbundle
packsync-srv push-unpublish <pack> --server https://packs.example.com --key ~/keys/op.key --token-env PACKSYNC_PUSH_TOKEN

# Server, maintenance, search, Modrinth & session/token administration
packsync-srv serve --data ./data --listen 127.0.0.1:8080 --root-keys ./packsync-root.json  # public endpoints + optional OIDC Admin UI
packsync-srv verify --data ./data --root-keys ./packsync-root.json                         # verify Root chain, keys.json, release.json, manifests & blobs
packsync-srv apply release.psbundle --data ./data --root-keys ./packsync-root.json         # apply signed bundle locally under dynamic keyset
packsync-srv gc --data ./data --grace-secs 86400 [--dry-run]                               # garbage-collect unreferenced blobs
packsync-srv search <query> [--data ./data | --server https://...]                         # FTS5 search across packs and mods
packsync-srv modrinth search|info|versions|add ...                                         # query Modrinth & add mods to drafts
packsync-srv draft list|show|import|add-file|delete|export-unsigned ...                    # manage Pack Builder drafts from CLI
packsync-srv versions minecraft|loader ...                                                 # list Minecraft & mod loader versions
packsync-srv tokens list|revoke --data ./data                           # inspect or revoke CLI push tokens
packsync-srv sessions list|revoke --data ./data                         # inspect or revoke active Admin UI sessions
packsync-srv audit --data ./data                                        # inspect publish.log audit history
```

---

## Build & Test

### Build `packsync.jar` (JDK 17+ via Gradle wrapper)

Place your 2-of-3 co-signed `packsync-root.json` (exported via `packsync-srv cosign ... --raw-out packsync-root.json`)
in the repo root (or pass `--root <file>`) so the cold Root trust anchor is baked into the immutable bootstrapper
`packsync.jar`, then run:

```sh
./gradlew build -Proot=packsync-root.json                    # build/libs/packsync.jar + packsync-core.jar + packsync-migrator.jar
./gradlew build -Proot=packsync-root.json -Ppack=../MyPack   # build/libs/<pack>-installer.jar
```

Convenience wrappers (which invoke `./gradlew` / `gradlew.bat` and copy `packsync-core.jar` and `packsync.jar` to the repo root) are also provided:

```sh
./build.sh --root packsync-root.json              # Linux / macOS (or ./build.sh --root ... <config-dir>)
build.bat --root packsync-root.json               # Windows
```

To preset the installer's server, pack, name, memory, or icon, copy `installer.properties.example` to
`installer.properties` (or `<pack-dir>/installer.properties`) before building. Pass `-PallowNoKeys=true` (or
`--allow-no-keys` to `build.sh`) only for development builds where keys are supplied at runtime via `-Dpacksync.keys=<path>`.

### Build `packsync-srv` (Rust) & Run Tests

```sh
cd server
cargo build --release
cargo test
cd ..
python3 server/tests/run_acceptance.py
python3 server/tests/run_oidc_admin_tests.py
```

---

## Documentation

- [`SERVER.md`](SERVER.md) — HTTP contract, `packsync-signed-v1` envelope specification, storage layout, and server workflows.
- [`server/deploy/AUTHENTIK.md`](server/deploy/AUTHENTIK.md) — Authentik OIDC provider, group enforcement, key bindings, and Docker/Nginx deployment guide.

## Licenses

`src/main/java/com/cl3t4p/packsync/json/` is the JSON reader of [Gson](https://github.com/google/gson), under the Apache License 2.0.
