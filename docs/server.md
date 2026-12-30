# Server, Protocol & CLI Reference (`packsync-srv`)

`packsync-srv` is the Rust publisher, content-addressed HTTP server, and Authentik OIDC Admin Web UI for **packsync 2.x**. It holds **zero private signing keys** on the server and enforces hybrid post-quantum **Ed25519 + ML-DSA-87 (FIPS 204)** verification with Two-Tier TUF-lite dynamic trust.

---

## 1. Public HTTP Contract

| Endpoint | Content | `Cache-Control` |
|---|---|---|
| `/` | Static dark/light HTML pack catalog | `no-cache` |
| `/packs/index.json` | Signed pack catalog used by the installer (`packsync-index-v1`) | `no-cache` |
| `/packs/<pack>/<variant>/manifest.json` | Signed variant manifest (`packsync-manifest-v1`) | `no-cache` |
| `/files/<sha256>` | Raw immutable blob (`^[0-9a-f]{64}$` only) | `public, max-age=31536000, immutable` |
| `/packsync-installer.jar` | Pre-configured `packsync.jar` installer (SHA-256 pinned in `index.json`) | `no-cache` |
| `/packs/<pack>/<variant>/pack.mrpack` | Modrinth App launcher archive (SHA-256 pinned in `index.json`) | `no-cache` |
| `/packs/<pack>/<variant>/prism.zip` | Prism Launcher archive (SHA-256 pinned in `index.json`) | `no-cache` |
| `/client/root/<version>.json` | Immutable signed Root metadata (`packsync-root-v1`) | `public, max-age=31536000, immutable` |
| `/client/keys.json` | Signed operational keyset (`packsync-keys-v1`) | `no-cache` |
| `/client/release.json` | Signed latest `packsync-core.jar` release (`packsync-client-v1`) | `no-cache` |
| `/healthz` | Internal container health check (do not expose publicly) | `no-store` |

- **HTTPS-only in production:** Non-`https://` URLs are rejected on both server and client unless loopback (`127.0.0.1` / `localhost`) or `--insecure-dev` / `-Dpacksync.insecureDev=true` is explicitly enabled.
- Public endpoints accept only `GET` and `HEAD` (`405` otherwise), require no auth, return `200` (never `206`), and reject invalid `/files/*` hashes with `404` before touching disk.
- Compression is disabled on `/files/<sha256>`, `.jar`, `.mrpack`, and `.zip` streams and enabled on JSON/HTML.

---

## 2. Cryptographic Signing & TUF-lite Trust

### Signed Envelope (`packsync-signed-v1`)
Every published manifest, `packs/index.json`, and `/client/*` document is wrapped in an atomic signed envelope over the exact UTF-8 payload bytes:

```json
{
  "format": "packsync-signed-v1",
  "payload_b64": "<standard base64 of exact UTF-8 inner JSON>",
  "signatures": [
    {
      "key_id": "<32 lowercase hex chars>",
      "alg": "ed25519+ml-dsa-87",
      "ed25519": "<base64, 64 bytes>",
      "ml_dsa_87": "<base64, 4627 bytes>"
    }
  ]
}
```

- **Logical AND hybrid verification:** Both Ed25519 (over `uint8(len(ctx)) || ctx || payload`) and ML-DSA-87 (FIPS 204 with context `ctx`) must verify. Duplicate `key_id` entries in `signatures[]` are rejected.
- **Domain contexts:**
  - `packsync-root-v1` — Cold Root trust anchor (`/client/root/<version>.json`, threshold e.g. 2-of-3)
  - `packsync-keys-v1` — Operational keyset (`/client/keys.json`, signed by Root; defines `roles`, per-pack `packs[]` scopes, role `thresholds`, mandatory `expires`, and OIDC `principals[]`)
  - `packsync-client-v1` — Updatable `packsync-core.jar` release (`/client/release.json`, signed by `client` operational keys)
  - `packsync-manifest-v1` — Pack variant manifest (signed by `pack` operational keys authorized for that pack)
  - `packsync-index-v1` — Global `/packs/index.json` (signed by `index` operational keys)
- **Key ID:** First 16 bytes of `SHA-256("packsync-key-v1\0" || ed25519_pk || mldsa87_pk)` as lowercase hex.
- **Private key storage:** Encrypted on maintainers' workstations with **Argon2id + AES-256-GCM** (`0600` permissions). Never uploaded to or mounted on the web server.

### Inner Manifest (`schema: 2`)
```json
{
  "schema": 2,
  "pack": "survival-1.21.1",
  "variant": "full",
  "revision": 1,
  "generated": "2026-12-29T12:00:00Z",
  "min_keys_revision": 1,
  "min_client_revision": 1,
  "files": [
    {
      "path": "mods/sodium-fabric-0.6.5+mc1.21.1.jar",
      "sha256": "<64 lowercase hex>",
      "size": 1048576,
      "url": "https://packs.example.com/files/<sha256>"
    }
  ],
  "clean": ["mods"]
}
```

Security invariants enforced by server and client:
- **Scope binding:** `pack` and `variant` must match `/packs/<pack>/<variant>/manifest.json`.
- **Anti-rollback:** `revision` increments monotonically per `(pack, variant)` and for `index.json`. Clients record the highest verified revisions in `.packsync/state.json` and refuse downgrades.
- **Freeze defense:** Optional `expires` timestamps (via `expires_days` in `pack.json`) and optional `min_keys_revision` / `min_client_revision` pins.
- **Path safety:** Relative POSIX paths only (rejects `\`, `:`, `.`, `..`, `.packsync`, top-level `packsync.jar`, Windows reserved/invalid names, control/BiDi characters, symlinks, case-insensitive duplicates, and file/folder collisions).

---

## 3. Pack Source Layout & `pack.json`

```text
packs-src/
└── survival-1.21.1/
    ├── pack.json
    ├── mods/*.jar
    ├── config/...
    └── variants/lite/config/...    # per-variant overlay files
```

```json
{
  "name": "survival-1.21.1",
  "minecraft": "1.21.1",
  "loader": "fabric 0.16.10",
  "description": "Survival pack for friends",
  "include": ["mods", "config"],
  "clean": ["mods"],
  "modrinth": true,
  "expires_days": 90,
  "min_keys_revision": 1,
  "min_client_revision": 1,
  "urls": {
    "mods/custom-1.0.jar": "https://cdn.example.com/custom-1.0.jar"
  },
  "variants": {
    "full": {},
    "lite": {
      "exclude": ["mods/iris-*.jar", "mods/distanthorizons-*.jar"],
      "overlay": "variants/lite"
    },
    "potato": {
      "extends": "lite",
      "exclude": ["mods/entity_model_features-*.jar"]
    }
  }
}
```

- `modrinth: true` resolves matching `.jar`/`.zip` files via Modrinth SHA-512 lookup to direct `https://cdn.modrinth.com/` URLs (saving server disk & bandwidth).
- `urls` maps pack-relative paths to verified external `https://` URLs (downloaded & byte-verified during publish).
- Publisher automatically inspects Fabric, Quilt, Forge, and NeoForge mod metadata (including nested Jar-in-Jar) to warn on missing dependencies, excluded non-client-only mods, or unused `exclude` globs.

---

## 4. Storage Layout (`data/`)

```text
data/
├── blobs/<sha256>                           public immutable content-addressed blobs
├── client/
│   ├── root/<version>.json                  immutable signed Root metadata chain
│   ├── keys.json                            current signed operational keyset
│   └── release.json                         current signed packsync-core.jar release
├── packs/index.json                         signed pack catalog
├── packs/<pack>/<variant>/manifest.json     signed variant manifests (+ optional pack.mrpack, prism.zip)
├── packsync-installer.jar                   pre-configured client installer (optional)
├── index.html                               static public landing page
├── draft-blobs/                             private (0700) staged Pack Builder uploads
├── .packsync.db                             SQLite database (sessions, CLI tokens, drafts, FTS5 index)
├── publish.log                              append-only (0600) JSONL audit log
├── .publish.lock                            POSIX flock publish lock
├── .gc-state.json                           blob first-unreferenced timestamps (0600)
└── tmp/                                     bounded in-progress temp writes (cleaned on startup & SIGTERM)
```

> **Security:** Never expose `data/` directly via a generic static file server (`.packsync.db`, `draft-blobs/`, and `publish.log` are private). Always serve through `packsync-srv serve` behind Nginx or Caddy.

---

## 5. Complete CLI Reference (`packsync-srv`)

### Key Generation, TUF-lite Trust & Co-Signing
```sh
packsync-srv keygen --out ~/keys/op.key --pub-out ./op.pub.json --label "my-op"
packsync-srv root init --origin https://packs.example.com --threshold 2 \
  --pub-key m2-root.pub.json --pub-key m3-root.pub.json --key m1-root.key -o root-v1.psproposal
packsync-srv root propose --server https://packs.example.com \
  --replace-key <old_kid> --with new-root.pub.json --key m1-root.key -o root-v2.psproposal
packsync-srv keyset propose --server https://packs.example.com \
  --add op.pub.json --roles pack,index --principal sub:<authentik_sub> --key m1-root.key -o keys-next.psproposal
packsync-srv client propose ./packsync-core.jar --version 2.2.0 \
  --server https://packs.example.com --key op1.key -o client-next.psproposal
packsync-srv cosign <file.psproposal> --key <key> [--raw-out packsync-root.json] \
  [--push --server https://packs.example.com --token-env PACKSYNC_PUSH_TOKEN]
packsync-srv trust init --server https://packs.example.com --root-keys ./packsync-root.json
packsync-srv trust sync --server https://packs.example.com
packsync-srv trust status
```

### Offline-Signed Remote Publishing (Zero Private Keys on Server)
Seed your local trust cache once with `packsync-srv trust init`, then use either flow:
```sh
# 1. Build a signed .psbundle locally and upload in /admin -> Publish Release
packsync-srv bundle ./packs-src/my-pack --base-url https://packs.example.com \
  --server https://packs.example.com --key ~/keys/op.key -o release.psbundle

# 2. Direct CLI push with a short-lived scoped token minted in /admin -> CLI Push Tokens
packsync-srv push ./packs-src/my-pack --server https://packs.example.com \
  --key ~/keys/op.key --token-env PACKSYNC_PUSH_TOKEN

# 3. Review & sign a .psunsigned proposal exported from Pack Builder or `draft`
packsync-srv sign release.psunsigned --server https://packs.example.com \
  --key ~/keys/op.key [--push --token-env PACKSYNC_PUSH_TOKEN | -o release.psbundle]

# Unpublish a pack remotely
packsync-srv bundle-unpublish <pack> --server https://packs.example.com --key ~/keys/op.key -o unpublish.psbundle
packsync-srv push-unpublish <pack> --server https://packs.example.com --key ~/keys/op.key --token-env PACKSYNC_PUSH_TOKEN
```

### Local Publishing & Maintenance
```sh
packsync-srv publish ./packs-src/* --data ./data --base-url https://packs.example.com \
  --key ~/keys/op.key [--root-keys ./packsync-root.json] [--client-jar ./packsync.jar] [--dry-run]
packsync-srv apply release.psbundle --data ./data --root-keys ./packsync-root.json [--dry-run]
packsync-srv resign --data ./data --key ~/keys/op.key [--extra-key ~/keys/new.key] [--expires-days 90]
packsync-srv unpublish <pack> --data ./data --key ~/keys/op.key [--root-keys ./packsync-root.json]
packsync-srv verify --data ./data --root-keys ./packsync-root.json
packsync-srv gc --data ./data --grace-secs 86400 [--history-keep-last 20] [--history-keep-days 30] [--dry-run]
packsync-srv example ./packs-src
```

### Server, Search, Modrinth, Drafts & Administration
```sh
packsync-srv serve --data ./data --listen 127.0.0.1:8080 --root-keys ./packsync-root.json
packsync-srv healthcheck [--url http://127.0.0.1:8080/healthz]
packsync-srv search <query> [--data ./data --root-keys ./packsync-root.json | --server https://... --token-env ...]
packsync-srv modrinth search|info|versions|add ...
packsync-srv draft list|show|import|add-file|delete|export-unsigned ...
packsync-srv versions minecraft|loader ...
packsync-srv tokens list|revoke --data ./data
packsync-srv sessions list|revoke [--user <name> | --sub <sub_id>] [--with-tokens] --data ./data
packsync-srv audit --data ./data [--limit 30] [--json]
packsync-srv history seed|packs|refs|log|show|diff|branch-create|branch-delete|tag-create|tag-delete|pin|commit-draft|restore-branch|merge|export-restore|export-variant|export-merge|export-remove-variant ...
```

---

## 6. Pack Versioning, Branches & GC Retention (Server-Only)

`packsync-srv` maintains a native Git-like commit DAG per pack inside `data/.packsync.db` (`pack_commits`, `pack_refs`, `pack_commit_blobs`), reusing the existing content-addressed `data/blobs/<sha256>` store and requiring **zero client changes**:

- **Automatic `main` tracking & seeding:** On startup, any currently live pack with no history yet is automatically seeded into `main` from its live manifests. Every subsequent verified publish or unpublish advances `main` automatically.
- **Restore & Undo-Restore:** Because clients enforce strictly monotonic `revision` numbers and offline signatures, restoring an earlier commit onto live `main` exports an offline-signable `.psunsigned` proposal at `revision = current + 1` (with `restored_from` metadata). Undoing a restore simply restores the pre-restore parent commit at `revision = current + 2`. On non-`main` branches, restores and undo-restores happen instantaneously server-side.
- **Branches, 3-Way Merges & Publish-as-Variant:** Maintainers can branch from any commit, commit snapshots from Pack Builder (keeping unpublished local blobs private in `data/draft-blobs/`), run mod-aware diffs and 3-way merges (with conflict detection and `ours`/`theirs` resolution), merge back onto `main` (`.psunsigned`), or **publish a branch as a live variant** (e.g. `/packs/<pack>/beta/manifest.json`) so existing unmodified `packsync.jar` clients can sync it directly.
- **GC Retention Policy:** Commit metadata is retained indefinitely. Local blobs in `data/blobs/` and `data/draft-blobs/` are protected from GC whenever referenced by any live manifest, `/client/release.json`, saved draft, branch `HEAD`, tag, pinned commit, or any commit within the retention window (`PACKSYNC_HISTORY_KEEP_LAST`, default `20`; `PACKSYNC_HISTORY_KEEP_DAYS`, default `30`). Older unpinned commits whose exclusive local blobs are reaped become archived (metadata and Modrinth CDN mods remain browsable and recoverable via Pack Builder), and `verify` distinguishes intentional GC pruning from unexpected missing/corrupt blobs.

