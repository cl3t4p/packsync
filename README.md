# packsync

**packsync** keeps Minecraft modpacks automatically up to date and cryptographically verified for every player on every launch.

### What it does, how, and why
Distributing modpack updates by hand means players forget mods, mismatch configs, or launch with stale JARs—while naive auto-updaters create an RCE risk if the web server or CDN is compromised.

packsync solves both problems with two components:
1. **`packsync.jar` (Java 17+):** A single self-contained launcher installer and pre-launch `-javaagent` bootstrapper. Before Minecraft loads, it verifies an updatable core runner (`packsync-core.jar`) and the pack manifest using a pinned Two-Tier TUF-lite Root trust anchor (`packsync-root.json`) and hybrid post-quantum **Ed25519 + ML-DSA-87 (FIPS 204)** signatures, downloads missing/changed files in parallel, and applies updates transactionally with automatic rollback.
2. **`packsync-srv` (Rust):** A content-addressed publisher, HTTP server, and Authentik OIDC Admin Web UI (`/admin`) with a visual Pack Builder. Private signing keys never touch the server—maintainers sign pack releases, key rotations, and client updates offline on their workstations, and the server verifies every signature, role/pack scope, blob hash, and monotonic revision before publishing.

Supports **Vanilla, Fabric, Quilt, Forge, and NeoForge** on **Linux, Windows, and macOS**.

---

## Features

- **Pre-launch Java agent & GUI/CLI installer:** One `-javaagent` argument keeps mods and configs synced automatically; double-click `packsync.jar` to install loaders and configure Minecraft Launcher or Prism Launcher.
- **Post-quantum cryptographic security:** Logical-AND Ed25519 + ML-DSA-87 signatures, URL scope binding, monotonic anti-rollback revisions, freeze-defense pins/expiry, symlink/path-traversal protection, and fail-closed HTTPS enforcement.
- **Zero-key server & TUF-lite self-update:** Cold 2-of-3 Root keys stay offline; operational keys, roles, per-pack scopes, OIDC principal bindings, and `packsync-core.jar` updates roll out dynamically without server restarts or client rebuilds.
- **Content-addressed storage & CDN offloading:** Deduplicated immutable blobs, Modrinth CDN offloading, external verified URLs, variant inheritance/exclusions/overlays, mod dependency checks, and generated `.mrpack` / Prism `.zip` archives.
- **OIDC Admin Web UI & Pack Builder (`/admin`):** Authentik OIDC (PKCE S256 + group enforcement), live SSE updates, one-click `packsync-srv` binary download, `.mrpack` import, Modrinth search & dependency picker, upload progress bars, live diff view when editing packs or drafts, `.psbundle`/`.psproposal` verification, scoped CLI push tokens, FTS5 search, integrity checks, GC, and audit logs.
- **Hardened deployment & helper tools:** Rootless distroless Docker image, Nginx & Caddy configs, Forge 1.20.1 zero-click migration mod (`migrator/`), Prism Modrinth metadata indexer, and Forge recipe editor.

---

## Building & Testing

### Build Java Client (`packsync.jar` & `packsync-core.jar`, JDK 17+)
Place your 2-of-3 co-signed `packsync-root.json` in the repo root (or pass `--root <file>`):

```sh
./build.sh --root ./packsync-root.json     # Linux / macOS
build.bat --root packsync-root.json        # Windows
```

For local dev/test builds without an embedded Root anchor, pass `--allow-no-keys` and supply `-Dpacksync.root=<file>` at runtime.

### Build Server (`packsync-srv`, Rust) & Run Test Suites

```sh
# 1. Build server binary & run Rust unit tests
cd server
cargo build --release
cargo test
cd ..

# 2. Build dev client JARs (if not already built) and run end-to-end acceptance suites
./build.sh --allow-no-keys
python3 server/tests/run_acceptance.py
python3 server/tests/run_oidc_admin_tests.py
python3 server/tests/run_self_update_acceptance.py
python3 server/tests/run_versioning_tests.py
```

---

## Documentation

Full user-facing documentation lives in [`docs/`](docs/):

- [**Player Client & Installer**](docs/client.md) — Installing packs, pre-launch sync, client CLI, JVM options, custom/offline builds, and the Forge 1.20.1 migration mod.
- [**Server, Protocol & CLI Reference**](docs/server.md) — HTTP contract, `packsync-signed-v1` & TUF-lite trust model, `pack.json` schema, storage layout, and full `packsync-srv` CLI reference.
- [**Admin Web UI & Pack Builder**](docs/admin-ui.md) — Visual Pack Builder, live diff view, upload progress, Modrinth browser, `.mrpack`/`.psbundle`/`.psproposal` workflows, CLI tokens, and downloading `packsync-srv`.
- [**Complete Setup & Migration Guide**](docs/setup-guide.md) — Step-by-step walkthrough (with example values) from offline 2-of-3 Root/keyset ceremony through hardened Docker/Nginx deployment, maintainer onboarding, and 0-click player migration.
- [**Production Deployment & Operations**](docs/deployment.md) — Authentik OIDC reference, Docker Compose hardening, Nginx & Caddy configs, multi-maintainer operations, and offboarding.
- [**Self-Update & Dynamic Keys Spec**](docs/self-update.md) — Two-tier TUF-lite self-update architecture, crash-loop protection, and operational runbook.
- [**Helper Tools & Test Server**](docs/tools.md) — Prism Modrinth index generator, Forge recipe editor, and local dev test server.

## Licenses

`client/core/src/main/java/com/cl3t4p/packsync/json/` is derived from [Gson](https://github.com/google/gson) under the Apache License 2.0.
