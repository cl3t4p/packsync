# Admin Web UI & Pack Builder (`/admin`)

When `packsync-srv serve` is configured with Authentik OIDC, `/admin` serves an embedded dark-mode Admin Web UI with live Server-Sent Events (`/api/admin/events`) updates, strict CSP (`script-src 'self'`), encrypted `__Host-` session cookies, and CSRF protection on all mutations.

The server never holds private signing keys: all packs, unpublish actions, keyset changes, and client releases are signed offline by maintainers and cryptographically verified before touching disk.

---

## Header & Downloading `packsync-srv`

- **Download `packsync-srv` (Linux-only binary):** Click **Download packsync-srv (Linux x86_64)** in the top bar (or inside **Publish Release** / **Client & Keys**) to stream the exact running Linux `packsync-srv` binary directly from the server container (`GET /api/admin/download/packsync-srv`). Make it executable (`chmod +x packsync-srv`) on your Linux workstation; macOS/Windows maintainers should build from source.
  - Access is restricted to authenticated OIDC Admin UI sessions (unauthenticated requests return `401`; CLI push tokens return `403`).
- **Live indicator:** Shows SSE connection health (`Live`, `Reconnecting…`, or `Paused` when backgrounded).
- **Bound key badge:** Displays your bound signing `key_id` (click to copy) when principal bindings are active in `/client/keys.json`.

---

## Tabs Overview

### 1. Packs
- Displays aggregate stats (packs, variants, blob count, storage size, current index revision).
- **FTS5 full-text search** across pack names, Minecraft versions, loaders, descriptions, variants, signers, and mod filenames.
- Inspect any variant's file list, sizes, SHA-256 digests, signer, and expiry.
- **Edit in Pack Builder:** Imports the live pack into a draft and switches to **Pack Builder**.
- **Unpublish:** Exports a `.psunsigned` unpublish proposal for offline signing via `packsync-srv sign`.

### 2. Pack Builder
Visual editor for creating new packs or modifying existing ones (drafts are persisted in SQLite and synced across collaborators via SSE notices):

- **Load / Import:**
  - Start a new pack (`+ New Pack`), open a saved draft, or import any live published pack.
  - **Import `.mrpack`:** Upload a Modrinth `.mrpack` archive with a 5-step real-time progress bar (upload speed & percentage, archive parsing, Modrinth CDN SHA-512 verification, override staging, and draft save).
- **Live Changes Diff View:**
  - Whenever you modify an existing live pack or saved draft, the **Changes Diff** card updates in real time as you edit metadata, add/remove/upload files, or adjust variants.
  - Clearly distinguishes **Metadata changes** (`old → new`), **Added** (`+`), **Replaced** (`⇄ old.jar → new.jar`, matched by Modrinth project ID or normalized filename stem), **Updated** (`~` same path with new content & size delta), and **Removed** (`-`) files — both for base pack files and per-variant effective file sets (accounting for `extends`, `exclude` globs, and `overlays`).
  - When editing a draft that matches a live published pack, toggle between **vs. Live Pack** and **vs. Saved Draft** at any time. Modified rows in the **Pack Files** table also display inline `ADDED`, `REPLACED`, and `UPDATED` pills.
- **Modrinth Browser:** Search Modrinth filtered by the draft's Minecraft version and loader, preview rendered Markdown descriptions & version changelogs, automatically resolve required dependencies, and add mods using direct verified `cdn.modrinth.com` URLs (zero server disk usage).
- **Custom File & Overlay Uploads (with Progress Bars):** Drag-and-drop custom `.jar`, config, or zip files (or per-variant overlay files) with real-time upload progress bars showing percentage, bytes transferred, transfer speed, and server hashing/metadata inspection status. Files are staged privately in `data/draft-blobs/` until published.
- **Variants & Overlays:** Configure `extends` inheritance, search/filter base files to click-exclude (with `Excluded only` and `Client-only` filters), add glob exclusions (e.g. `shaderpacks/**`), and upload per-variant overlay files.
- **Export Unsigned (`.psunsigned`):** Downloads an unsigned proposal plus copy-ready `packsync-srv sign` commands for offline review and signing.

### 3. History & Branches
Server-side Git-like version control for every modpack (zero client changes, zero private keys on server):
- **Branches & Tags:** `main` automatically tracks live verified releases (seeding from existing live packs on first startup). Create named branches from any commit, commit snapshots from Pack Builder (**Commit to Branch…**), tag milestones, or pin commits to permanently protect their local blobs from GC.
- **Publish Branch as Live Variant:** Export an offline-signable `.psunsigned` proposal publishing any branch as a live variant (e.g. `foggia/beta`) while keeping all other live variants untouched, and retire the live variant when done.
- **Diffs & 3-Way Merges:** Compare any two branches, tags, `rev:N`, `main~1`, or commit hashes with mod-aware diffing (`+`, `⇄`, `~`, `-`), and perform 3-way merges between branches or onto `main` with structured conflict detection.
- **Restore & Undo Restore:** Restore any commit non-destructively (instant on non-`main` branches, or offline-signed monotonic `rev + 1` `.psunsigned` onto live `main`), undo any restore in one click, or load any commit (including archived commits) into **Pack Builder**.

### 4. Publish Release
- Drag-and-drop an offline-signed `.psbundle` archive (from `packsync-srv bundle` or `packsync-srv sign`).
- Shows a real-time upload progress bar during preview upload and verification, displays the verified Ed25519 + ML-DSA-87 signer, blob deduplication stats, and per-variant file diffs (`+`, `⇄`, `~`, `-`), then publishes atomically on **Confirm & Publish** (also with live upload & commit progress).

### 5. CLI Push Tokens
- Mint short-lived (5–60 min), strictly scoped `pst_...` bearer tokens tied to your Authentik identity:
  - `pack-publish` — upload blobs and commit signed pack updates (`packsync-srv push` / `sign --push`)
  - `client-release` — upload co-signed `packsync-core.jar` proposals
  - `trust-admin` — upload co-signed Root, operational keyset, or client proposals (`packsync-srv cosign --push`)
- Tokens are shown once; only their SHA-256 hash is stored in SQLite. Active tokens can be revoked individually, and historical expired/revoked tokens are retained and paginated for auditing.

### 6. Client & Keys
- Displays live TUF-lite trust status: cold **Root** version & threshold, active **Operational Keyset** (`/client/keys.json`) revision, roles, `packs[]` scopes, signed `principals[]`, and expiry countdown badges (warning at <30 days remaining), plus the current `packsync-core.jar` release metadata.
- Drag-and-drop offline co-signed `.psproposal` files (Root rotation, operational keyset update, or client release) with upload progress bar, cryptographic threshold verification, diff preview, and one-click commit.
- Includes copy-ready commands for onboarding or rotating maintainers without server restarts or client rebuilds.

### 7. Storage & Audit
- **Verify All Blobs & Signatures:** Runs full on-disk verification of every blob SHA-256, Root chain, `/client/keys.json`, `/client/release.json`, every manifest, and `packs/index.json`.
- **Garbage Collection:** Run dry-run or live GC of unreferenced blobs past the configured grace period (minimum 3600 seconds) plus stale temp cleanup.
- **Audit Log (`publish.log`):** Paginated viewer of every publish, unpublish, token/session, and trust/security event with structured modal inspection and raw JSON toggle.
