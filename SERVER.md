# packsync server

Production Linux publisher and static hosting setup for **packsync 2.0** (content-addressed blobs + hybrid post-quantum **Ed25519 + ML-DSA-87** signed manifests and pack index).
`src/main/java/com/cl3t4p/packsync/Sync.java` is the reference for what the client accepts.

Source lives in [`server/`](server/) (`packsync-srv`, Rust) with production web-server and container configs in [`server/deploy/`](server/deploy/).

---

## 1. HTTP contract

| URL | Content | `Cache-Control` |
|---|---|---|
| `/packs/<pack>/<variant>/manifest.json` | Signed manifest envelope (§2) | `no-cache` |
| `/packs/index.json` | Signed pack catalog used by the installer (§5) | `no-cache` |
| `/files/<sha256>` | Raw file bytes (`^[0-9a-f]{64}$` only) | `public, max-age=31536000, immutable` |
| `/` | Static read-only HTML pack catalog | `no-cache` |

- **Production MUST be HTTPS-only.** `packsync-srv publish` refuses non-`https://` `PUBLIC_BASE_URL` unless the host is `localhost`/`127.0.0.1` or `--insecure-dev` is explicitly passed. The client enforces the same rule (literal loopback or `-Dpacksync.insecureDev=true` only).
- Public endpoints accept only `GET` and `HEAD` (`405` otherwise), require no authentication, answer `200` (never `206`), and return `404` for any `/files/*` segment not matching `^[0-9a-f]{64}$` before touching disk.
- Redirects are followed up to 5 hops, never downgrading from `https://` to `http://` or redirecting to disallowed hosts.
- Compression is disabled on `/files/<sha256>` (mod jars are already compressed) and enabled on JSON/HTML.

The client downloads up to 8 files at once, tries each one 3 times, and gives up on:

- a manifest or index over 32 MiB, or that takes more than 2 minutes
- a file larger than its declared `size`, or that takes more than 30 minutes
- any download that sends less than 16 KiB in 30 seconds
- JSON that isn't strictly valid UTF-8, repeats a key, or is nested more than 64 levels deep

---

## 2. Cryptographic signing (`packsync-signed-v1`)

Every published manifest and `packs/index.json` is wrapped in a single atomic signed envelope:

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

- **Hybrid logical AND:** Clients verify **both** Ed25519 (RFC 8032 over `uint8(len(ctx)) || ctx || raw_payload`) and **ML-DSA-87** (FIPS 204, NIST Category 5, context string `ctx`).
- **Domain contexts:** `packsync-manifest-v1` for manifests, `packsync-index-v1` for `packs/index.json`.
- **Key ID:** first 16 bytes of `SHA-256("packsync-key-v1\0" || ed25519_pk || mldsa87_pk)` in lowercase hex.
- **Exact-byte signing:** signatures cover the decoded `payload_b64` bytes directly (no JSON canonicalization issues, no 2-file atomicity race).
- **Key rotation:** `signatures` is an array; use `--extra-key` with `publish` or `resign` to dual-sign while players transition to a newly built `packsync.jar`.

### Inner manifest (`schema: 2`)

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
      "sha256": "<64 lowercase hex>",
      "size": 1048576,
      "url": "https://packs.example.com/files/<sha256>"
    }
  ],
  "clean": ["mods"]
}
```

Client security invariants:
- **Scope binding:** `pack` and `variant` must match `/packs/<pack>/<variant>/manifest.json`.
- **Anti-rollback:** `revision` auto-increments on every publish per `(pack, variant)`; the client stores the highest verified revision in `.packsync/state.json` and rejects downgrades.
- **Opt-in anti-freeze (`expires`):** set `"expires_days": 90` in `pack.json` (omitted by default) to emit an ISO-8601 `expires` timestamp; refresh anytime with `packsync-srv resign --expires-days 90`.
- **Hard size limit:** `files[].size` is required and enforced while streaming downloads before SHA-256 verification.
- **Path safety:** relative POSIX paths only (no `\`, `:`, `.`, `..`, `.packsync`, top-level `packsync.jar`, Windows reserved/invalid characters, case-insensitive duplicates, or file/folder collisions). Updates are applied transactionally via `.packsync/update/journal.json`.

---

## 3. Storage layout

```
data/
├── blobs/<sha256>                           immutable content-addressed blobs
├── packs/index.json                         signed pack index
├── packs/<pack>/<variant>/manifest.json     signed variant manifest
├── index.html                               static catalog landing page
├── publish.log                              JSONL audit log of publish/resign/unpublish
├── .publish.lock                            POSIX flock concurrency lock
├── .gc-state.json                           first-unreferenced timestamps for GC grace
└── tmp/                                     in-progress blob writes (same filesystem)
```

All blobs across all packs and variants are streamed, hashed, `fsync`ed, and atomically moved into `blobs/` **before** any manifest is written. Manifests and `index.json` are written to temp files, `fsync`ed, atomically renamed, and parent-dir `fsync`ed.

---

## 4. Admin workflow (`packsync-srv`)

### Build the server CLI

```sh
cd server && cargo build --release
# binary: server/target/release/packsync-srv
```

### 1) Generate offline signing keys (keep private key OFF the web server!)

```sh
packsync-srv keygen --out ~/keys/packsync-signing.key --pub-out ./packsync-keys.json --label "2026-primary"
```

- `packsync-signing.key` is created with mode `0600` and encrypted with **Argon2id + AES-256-GCM**.
- Bake `packsync-keys.json` into `packsync.jar` using `./build.sh` (or `./build.sh <cfg-dir>`).

### 2) Publish packs

```sh
packsync-srv publish ./packs-src/* \
  --data ./data \
  --base-url https://packs.example.com \
  --key ~/keys/packsync-signing.key \
  --client-jar ./packsync.jar
```

Useful flags & subcommands:
- `publish --dry-run` — run all validations, Fabric/Quilt client-only & Jar-in-Jar dependency checks, and print per-variant diffs without writing.
- `verify --data ./data --pub ./packsync-keys.json` — re-hash every blob on disk and cryptographically verify every manifest and `index.json`.
- `resign --data ./data --key <key> [--extra-key <new-key>] [--expires-days N]` — bump revisions, rotate keys, or extend expiry.
- `unpublish <pack> --data ./data --key <key>` — remove an entire pack and re-sign `index.json`.
- `gc --data ./data --grace-secs 86400 [--dry-run]` — safely delete blobs unreferenced for at least `--grace-secs` (minimum enforced floor: `3600` seconds).
- `serve --data ./data --listen 127.0.0.1:8080` — built-in HTTP server for local dev/testing.

### 3) Serve `data/` in production

Use the included static configs in `server/deploy/`:
- **Caddy (recommended, automatic HTTPS):** `server/deploy/Caddyfile` + `server/deploy/docker-compose.yml`
- **nginx:** `server/deploy/nginx.conf`
- **Docker:** `server/deploy/Dockerfile`

Never copy `packsync-signing.key` onto the web server—publish and sign locally (or on a signing box), then `rsync` `data/` to the static host.

---

## 5. Testing

```sh
cd server && cargo test
python3 server/tests/run_acceptance.py
```

---

## 6. OIDC Admin Web UI & Multi-Maintainer Remote Publishing

`packsync-srv serve` includes an embedded dark-mode Admin Web UI (`/admin`) protected by **Authentik OIDC (Authorization Code + PKCE S256 + JWKS JWT verification + required group enforcement)**.

- **Zero private keys on the server:** the server only loads the public `packsync-keys.json` (`--pub` / `PACKSYNC_PUB_KEYS`) and rejects any upload whose `Ed25519 + ML-DSA-87` signature, blob SHA-256, scope, or monotonic revision check fails.
- **Multiple maintainers with separate keys:** add each friend's public key entry to `packsync-keys.json` (`keygen --append-pub`) and add them to your Authentik group (`OIDC_REQUIRED_GROUP`). Optionally set `PACKSYNC_KEY_BINDINGS="user1=key_id1,user2=key_id2"` to enforce that each user can only push releases signed with their own key.
- **Two offline-signed publishing flows:**
  1. **Web UI drag-and-drop:** run `packsync-srv bundle ./packs-src/my-pack --base-url https://... --server https://... --key ~/my.key --pub ./packsync-keys.json -o release.psbundle` locally, then drop `release.psbundle` in `/admin` for live cryptographic + diff preview and one-click publish.
  2. **Direct CLI push:** mint a short-lived scoped `pst_...` token in `/admin` and run `packsync-srv push ./packs-src/my-pack --server https://... --key ~/my.key --pub ./packsync-keys.json --token-env PACKSYNC_PUSH_TOKEN` (skips blobs already on the server, streams missing blobs, commits signed manifests & `index.json` atomically).

See [`server/deploy/AUTHENTIK.md`](server/deploy/AUTHENTIK.md) for complete Authentik + Nginx + Docker setup.
