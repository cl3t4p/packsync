# packsync Self-Update & Dynamic Key Distribution Specification

**Status:** Implemented (v1) — pending production Root keygen & Pomni rollout  
**Scope:** Java client (`packsync.jar` + `packsync-core.jar`), temporary 0-click Forge migration mod (`packsync-migrator.jar`), Rust server (`packsync-srv`), and offline 3-maintainer (2-of-3) signing workflows.

---

## 1. Goals & Design Principles

1. **Same-launch self-updates across Windows, Linux, and macOS:** Updating the client must take effect on the *current* launch (before modpack syncing begins) without ever attempting to overwrite a locked `-javaagent` JAR on Windows.
2. **Updatable cryptography:** Bouncy Castle (and all manifest/index verification, HTTP, JSON, and sync logic) must be updatable via self-update so security vulnerabilities in the crypto library or verifier can be patched promptly without redistributing `packsync.jar`.
3. **Unchanged player UX:** Existing launcher configuration (`-javaagent:packsync.jar=<manifest-url>`) remains identical across Vanilla, Fabric, Quilt, Forge, and NeoForge (Java 17+).
4. **Zero-brick safety:** A broken or incompatible `packsync-core.jar` release must never permanently break JVM startup; the immutable bootstrapper automatically falls back to the last known-good core (or baked-in baseline).
5. **Fail-closed security:** Security failures (bad signatures, rollback, expiry, tampered JARs, non-HTTPS, symlinks) *always* abort launch and *never* fall back to older code.
6. **Zero private keys on the server:** Every Root, keyset, and client release artifact is signed offline by maintainers and served as static/immutable files by `packsync-srv`.
7. **2-of-3 maintainer resilience:** Built around 3 maintainers holding 2-of-3 cold Root keys so compromising or losing any single key (operational *or* Root) can be recovered remotely without reinstalling `packsync.jar`.
8. **0-click migration for existing Forge/Prism players:** Existing players on legacy `packsync.jar` must transition to the new immutable bootstrapper automatically without modifying launcher JVM arguments, re-running the installer, or manually copying files (see Section 6.1).

### Non-Goals
- Overwriting the `-javaagent` bootstrap JAR itself in place during ongoing self-updates (handled exclusively once during legacy migration via Section 6.1).
- Signing or modifying trusted keys on the web server at runtime.
- Requiring mod-loader-specific mods or launcher-specific pre-launch hooks for ongoing self-updates (the temporary Forge migration mod in Section 6.1 is strictly a one-time transition bridge and is removed after rollout).
- Modifying Prism Launcher's `instance.cfg` / `JvmArgs` from inside the game.

---

## 2. Two-Tier Cryptographic Trust Model (TUF-lite)

Trust is split between a **cold Root tier** (rarely used, threshold 2-of-3) and a **dynamic operational tier** (rotated or revoked anytime without rebuilding `packsync.jar`).

### 2.1 Key Roles & Thresholds

| Tier | Role | Domain Context | Default Threshold (3 Maintainers) | Purpose |
|---|---|---|---|---|
| **Root** | `root` | `packsync-root-v1` | **2-of-3** | Rotates Root keys (`root/v(N+1).json`) |
| **Root → Keys** | `root` | `packsync-keys-v1` | **2-of-3** | Authorizes & revokes operational keys (`/client/keys.json`) |
| **Operational** | `client` | `packsync-client-v1` | **2-of-3** | Signs `packsync-core.jar` releases (`/client/release.json`) |
| **Operational** | `pack` | `packsync-manifest-v1`, `packsync-index-v1` | **1** (per-pack scoped via optional `packs[]`) | Day-to-day modpack publishing (integrates with `PACKSYNC_KEY_BINDINGS`) |

Each maintainer holds:
- **1 cold Root keypair** (`packsync-root-<name>.key`, encrypted with Argon2id + AES-256-GCM, kept offline/password manager/USB).
- **1 daily operational keypair** (`packsync-op-<name>.key`, used for normal `packsync-srv publish/push/sign`, and optionally included in `client` role for co-signing core releases).

### 2.2 Threshold Signature Verification Rule

All envelopes continue using `packsync-signed-v1` (`payload_b64` + `signatures[]`) with hybrid **Ed25519 + ML-DSA-87** (logical AND per signature):

```
verify_envelope_threshold(envelope, expected_ctx, allowed_keys, threshold):
  1. Decode payload_b64 -> raw UTF-8 bytes.
  2. Parse signatures[]; reject empty array or duplicate key_ids in the same envelope.
  3. verified_key_ids = empty set.
  4. For each sig in signatures:
       - Look up key_id in allowed_keys (must be present & active for this role/scope).
       - Verify Ed25519 over (uint8(len(expected_ctx)) || expected_ctx || payload_bytes).
       - Verify ML-DSA-87 (FIPS 204, context = expected_ctx) over payload_bytes.
       - Both MUST succeed (logical AND); on success, add key_id to verified_key_ids.
  5. Require len(verified_key_ids) >= threshold.
```

Deduplicating by `key_id` is mandatory so repeating a single valid signature cannot satisfy `threshold >= 2`.

---

## 3. Signed Wire Formats & Server Endpoints

All new public files are served by `packsync-srv` with **zero private keys on the server**:

| Endpoint | Domain Context | `Cache-Control` | Mutability |
|---|---|---|---|
| `/client/root/<version>.json` | `packsync-root-v1` | `public, max-age=31536000, immutable` | **Immutable forever** (one file per version: `1.json`, `2.json`, …) |
| `/client/keys.json` | `packsync-keys-v1` | `no-cache` | Atomically replaced on keyset revision bump |
| `/client/release.json` | `packsync-client-v1` | `no-cache` | Atomically replaced on client release revision bump |
| `/files/<sha256>` | *(content-addressed)* | `public, max-age=31536000, immutable` | Immutable blob (stores `packsync-core.jar` just like mods) |

All URLs MUST be `https://` unless loopback or `-Dpacksync.insecureDev=true` (same transport rule as manifests).

### 3.1 Root Metadata (`/client/root/<version>.json`, context `packsync-root-v1`)

Pinned initial root (`version: 1`) is baked into `packsync.jar` as `/packsync-root.json`.

```json
{
  "schema": 1,
  "version": 2,
  "generated": "2026-12-27T18:00:00Z",
  "origin": "https://packs.nocturn9x.space",
  "threshold": 2,
  "keys": [
    {
      "key_id": "46b5589e5beb17cc792302b9e965994b",
      "alg": "ed25519+ml-dsa-87",
      "label": "cl3t4p-root",
      "ed25519": "<base64 32 bytes>",
      "ml_dsa_87": "<base64 2592 bytes>"
    }
  ]
}
```

**Sequential Root Chaining Rule (TUF-style):**
- Starting from locally persisted `current_root` (initialized from `/packsync-root.json`, version `V`), the bootstrapper probes `/client/root/<V+1>.json`.
- HTTP `404` means no newer root exists; stop chaining.
- Any `200` response MUST satisfy **all** of:
  1. Valid `packsync-signed-v1` envelope with context `packsync-root-v1`.
  2. Inner JSON has `version == V + 1`, `origin` matching the server origin, `threshold >= 1`, and `len(keys) >= threshold`.
  3. Verified by `>= current_root.threshold` distinct keys from **`current_root.keys`** (proves authorized handoff).
  4. Verified by `>= next_root.threshold` distinct keys from **`next_root.keys`** (proves maintainers hold the new private keys and prevents accidental self-lockout).
- Persist verified `next_root` atomically to `.packsync/core/root.json`, set `V = V + 1`, and loop (capped at e.g. 64 hops per launch to prevent infinite redirect/DoS loops).
- Because `/client/root/<version>.json` files are kept permanently on the server, a player returning after months offline safely walks `1 -> 2 -> 3`.

### 3.2 Operational Keyset (`/client/keys.json`, context `packsync-keys-v1`)

Signed by `>= current_root.threshold` distinct keys in `current_root.keys`:

```json
{
  "schema": 1,
  "revision": 7,
  "origin": "https://packs.nocturn9x.space",
  "generated": "2026-12-27T18:05:00Z",
  "expires": "2027-06-27T18:05:00Z",
  "thresholds": {
    "client": 2,
    "pack": 1,
    "index": 1
  },
  "keys": [
    {
      "key_id": "...",
      "alg": "ed25519+ml-dsa-87",
      "label": "nocturn9x-op",
      "roles": ["client", "pack", "index"],
      "packs": ["*"],
      "ed25519": "...",
      "ml_dsa_87": "..."
    }
  ]
}
```

Validation rules:
- `origin` MUST match the manifest URL's origin.
- `revision` MUST be `>= local_state.keys_revision` (monotonic anti-rollback).
- `expires` is **required** on `packsync-keys-v1` (recommended 180 days, with Admin UI warning at <30 days remaining) to bound freeze attacks after a key revocation.
- Each role (`client`, `pack`, `index`) MUST have at least `thresholds[role]` keys assigned.

### 3.3 Client Release Metadata (`/client/release.json`, context `packsync-client-v1`)

Signed by `>= keys.thresholds.client` distinct keys having role `"client"` in the verified `/client/keys.json`:

```json
{
  "schema": 1,
  "revision": 12,
  "version": "2.2.0",
  "origin": "https://packs.nocturn9x.space",
  "generated": "2026-12-27T18:10:00Z",
  "expires": "2027-06-27T18:10:00Z",
  "min_java": 17,
  "sha256": "<64 lowercase hex>",
  "size": 2145920,
  "url": "https://packs.nocturn9x.space/files/<sha256>",
  "notes": "Update Bouncy Castle to 1.8x and fix Prism path detection"
}
```

Validation rules:
- `origin` MUST match the manifest URL's origin.
- `revision` MUST be `>= local_state.client_revision` (monotonic anti-rollback).
- `url` MUST be `https://` (same transport rules) and stream-verified against exact `size` and `sha256`.
- If `min_java > Runtime.version().feature()`, do not load the incompatible JAR; log a clear warning and continue with the current compatible core (unless a manifest's `min_client_revision` forces an abort).

### 3.4 Optional Freeze-Defense Pinning in Pack Manifests

Pack manifests (`schema: 2`) may include two optional integer fields:
- `"min_keys_revision": <u64>`
- `"min_client_revision": <u64>`

If the running core's verified `keys_revision` or `client_revision` is lower than what the signed manifest demands, the core raises `SecurityViolationException` and aborts launch. This defeats a compromised server trying to return `404` or a stale cached `/client/release.json` to suppress a security patch.

> **Operational note (offline key revocation window):** When `/client/keys.json` is unreachable (`IOException`), existing clients continue using their cached `keys.json` until its mandatory `expires` timestamp (recommended 90–180 days). Following any emergency operational key revocation, bump `min_keys_revision` on active pack manifests so clients cannot be kept on pre-revocation keys by a network attacker dropping `/client/keys.json`.

---

## 4. Client Architecture (Bootstrap + Updatable Core With Dual Bouncy Castle)

### 4.1 Module & Packaging Layout

Split the Java project into three Gradle subprojects built by `./build.sh`:

```
client/
├── boot-api/   # Tiny, frozen ABI (~3 classes, JDK-only, zero dependencies)
├── boot/       # Immutable -javaagent bootstrapper + shaded BC (com.cl3t4p.packsync.boot.shaded.*)
└── core/       # Updatable runner (Sync, Update, Installer, ProgressUi, SignedPayload + OWN shaded BC)
```

Build outputs:
1. **`packsync-core.jar`** (~2.1 MB): Self-contained runner with its **own** shaded & relocated Bouncy Castle (`com.cl3t4p.packsync.core.shaded.org.bouncycastle.*`). Published to `packsync-srv` via `/client/release.json` + `/files/<sha256>`.
2. **`packsync.jar`** (~4.2 MB, or ~2.2 MB if baseline core is stripped/compressed): Immutable `-javaagent` and double-click installer containing:
   - `boot-api` classes
   - `boot` classes + bootstrapper's own relocated Bouncy Castle (`com.cl3t4p.packsync.boot.shaded.org.bouncycastle.*`)
   - `/packsync-root.json` (pinned initial 2-of-3 Root keys)
   - `/packsync-server.txt` (optional baked server URL)
   - `/baseline-core.jar` (embedded known-good `packsync-core.jar` + its SHA-256 in `/baseline-core.sha256`, extracted on first launch or used as last-resort fallback).

**Why Bouncy Castle ships in BOTH JARs:**
- The bootstrapper (`packsync.jar`) only uses its Bouncy Castle copy to verify `packsync-root-v1`, `packsync-keys-v1`, and `packsync-client-v1` (small fixed-schema envelopes).
- The core (`packsync-core.jar`) uses its **own** independently shaded Bouncy Castle copy for all manifest/index verification, future algorithm upgrades, and security patches.
- Because the two relocations live in distinct packages **and** run in isolated classloaders, updating Bouncy Castle in `packsync-core.jar` immediately patches all runtime crypto without touching `packsync.jar` and with zero class-conflict risk.

### 4.2 Frozen `BootBridge` ABI (`boot-api`)

Keep `boot-api` minimal and strictly JDK-typed so it almost never needs to change:

```java
package com.cl3t4p.packsync.bootapi;

import java.nio.file.Path;
import java.util.Map;

public interface CoreEntry {
    /**
     * Runs pre-launch sync. Must throw CoreSecurityAbort for fail-closed
     * security violations (which MUST NOT trigger bootstrapper fallback).
     */
    void runAgent(CoreContext ctx) throws CoreSecurityAbort;

    /** Runs CLI/GUI mode when invoked via `java -jar packsync.jar ...`. */
    int runMain(String[] args, CoreContext ctx) throws Exception;
}

public record CoreContext(
    Path gameDir,
    Path selfJar,
    String agentArgs,              // raw -javaagent argument (manifest URL)
    String clientOrigin,           // derived https://host[:port]
    String verifiedKeysJson,       // exact verified UTF-8 bytes of active operational keys.json (or null if offline baseline)
    long verifiedKeysRevision,
    long verifiedClientRevision,
    String coreSha256,
    int bootAbiVersion,
    Map<String, String> extras     // forward-compatible key/value bag
) {}

public final class CoreSecurityAbort extends Exception {
    public CoreSecurityAbort(String message) { super(message); }
    public CoreSecurityAbort(String message, Throwable cause) { super(message, cause); }
}
```

### 4.3 Child-First Classloader Isolation & Windows Lock Release

```java
final class CoreClassLoader extends URLClassLoader {
    CoreClassLoader(URL coreJarUrl, ClassLoader bootLoader) {
        super("packsync-core", new URL[]{coreJarUrl}, bootLoader);
    }

    @Override
    protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
        synchronized (getClassLoadingLock(name)) {
            Class<?> c = findLoadedClass(name);
            if (c != null) return c;

            // Only delegate JDK classes and the frozen boot-api ABI to parent
            if (name.startsWith("java.")
                    || name.startsWith("javax.")
                    || name.startsWith("jdk.")
                    || name.startsWith("sun.")
                    || name.startsWith("com.cl3t4p.packsync.bootapi.")) {
                return super.loadClass(name, resolve);
            }

            // Everything else — including core's own relocated Bouncy Castle — loads strictly from core JAR
            try {
                c = findClass(name);
                if (resolve) resolveClass(c);
                return c;
            } catch (ClassNotFoundException ignored) {
                return super.loadClass(name, resolve);
            }
        }
    }
}
```

**Lifecycle guarantee:**
- `CoreClassLoader` is opened in a `try (CoreClassLoader cl = ...)` block inside `Agent.premain()`.
- When `core.runAgent(ctx)` returns, `cl.close()` runs **before** Minecraft's `main()` begins.
- All file handles to `.packsync/core/<sha256>.jar` are closed immediately (even on Windows), so subsequent launches or pruning never hit `ERROR_SHARING_VIOLATION`, and zero core/Bouncy Castle classes leak into Minecraft's classloader.

### 4.4 Local State Layout & Boot Sequence

Directory layout inside `<gameDir>/.packsync/core/`:

```
.packsync/
├── state.json                # Existing packsync mod/revision state
├── packsync.log
└── core/
    ├── root.json             # Latest verified chained Root envelope
    ├── keys.json             # Latest verified operational keyset envelope
    ├── state.json            # { origin, root_version, keys_revision, client_revision,
    │                         #   current_sha256, last_good_sha256, failed_sha256s[] }
    ├── trying.json           # Present ONLY while testing an unproven core SHA-256
    ├── <current_sha256>.jar  # Active core JAR
    └── <last_good>.jar       # Previous known-good core JAR (for instant rollback)
```

**Step-by-step `Agent.premain()` flow:**

1. **Path & symlink check:** Verify `<gameDir>/.packsync` and `<gameDir>/.packsync/core` have no symlinks under `<gameDir>`.
2. **Crash-loop detection:** If `trying.json` exists from a previous launch (meaning a newly downloaded core crashed the JVM hard before finishing), add its `sha256` to `failed_sha256s` and delete `trying.json`.
3. **Load local trust state:**
   - Load `current_root` from `.packsync/core/root.json` (if present, verify it chains cleanly from baked `/packsync-root.json`; otherwise initialize from `/packsync-root.json`).
   - Load cached `current_keys` from `.packsync/core/keys.json` if present and re-verify against `current_root`.
4. **Online self-update check** (using origin derived from manifest URL, unless `-Dpacksync.noSelfUpdate=true` for debugging):
   - **4a. Root chaining:** Probe `/client/root/<V+1>.json` sequentially; verify dual-threshold signatures and persist each step atomically.
   - **4b. Keyset fetch:** Fetch `/client/keys.json`; verify against `current_root` (threshold, origin, monotonic `revision`, non-expired); persist atomically.
   - **4c. Release fetch:** Fetch `/client/release.json`; verify against `current_keys` (`client` role + threshold, origin, monotonic `revision`, non-expired).
   - **Network vs. Security errors:**
     - Transient network failure (DNS/timeout/connect refused/5xx) → log warning, keep cached `current_keys` + cached `current_sha256` core (or baseline) and proceed.
     - **Any** cryptographic, rollback, origin-mismatch, expiry, or transport-security error → show error dialog and `System.exit(1)` immediately (**fail closed**).
   - **4d. Core download:** If `release.sha256` is not in `failed_sha256s`, `min_java <= current_java`, and `.packsync/core/<sha256>.jar` does not exist (or its on-disk SHA-256 doesn't match):
     - Stream-download `release.url` to `.packsync/core/<sha256>.jar.part`, enforce exact `size` + `sha256`, `fsync`, atomic rename to `.packsync/core/<sha256>.jar`.
5. **Candidate execution with automatic fallback:**
   Build ordered candidate list: `[latest_verified_core (if not failed), last_good_core (if different), embedded /baseline-core.jar]`.
   For each candidate:
   - Re-hash the JAR on disk and verify it matches its expected `sha256` (defends against disk corruption or local tampering).
   - If candidate != `last_good`, write `trying.json` with `fsync`.
   - Load via `try (CoreClassLoader cl = ...)`, instantiate `CoreEntry`, call `runAgent(ctx)`.
   - **If `CoreSecurityAbort` is thrown:** Delete `trying.json`, show error, `System.exit(1)` (**NEVER fall back**).
   - **If any other `Throwable` (`LinkageError`, `RuntimeException`, etc.) is thrown:** Log stack trace, record candidate `sha256` in `failed_sha256s`, delete `trying.json`, and continue loop to the next fallback candidate!
   - **On clean return:** Delete `trying.json`, promote candidate to `last_good_sha256`, persist `state.json`, and prune any `.jar` in `.packsync/core/` not matching `current_sha256` or `last_good_sha256`.

### 4.5 Mandatory Path Isolation in `Sync.java`

In `core`'s `Sync.resolveSafeUnder(root, rel)`:
- Explicitly reject any path whose first path segment (case-insensitive) is `.packsync` (in addition to existing `assertNotSelfJar`, symlink checks, and traversal checks).
- A pack manifest can therefore **never** read, overwrite, or delete `.packsync/core/*` or `.packsync/state.json`.

### 4.6 Installer Mode (`java -jar packsync.jar`)

When a player double-clicks `packsync.jar` (or runs `java -jar packsync.jar install ...`):
- If a server URL is baked in (`/packsync-server.txt`) or passed on CLI, `packsync.jar` runs the same bootstrap check (using a temporary cache dir or system user cache dir `~/.cache/packsync` / `%LOCALAPPDATA%\packsync`) and launches the latest `CoreEntry.runMain(...)`, falling back to `/baseline-core.jar` if offline.
- During install, it copies the immutable **`packsync.jar`** (not `packsync-core.jar`) into `<gameDir>/packsync.jar` and optionally pre-seeds `<gameDir>/.packsync/core/` with the already-verified core JAR so the very first Minecraft launch is instant.

---

## 5. Server (`packsync-srv`) & 2-of-3 Co-Signing Workflow

### 5.1 Storage Layout (under `PACKSYNC_DATA_DIR`)

```
data/
├── blobs/<sha256>              # Existing content-addressed blobs (now also holds packsync-core.jar)
├── packs/...                   # Existing pack manifests & index.json
├── client/
│   ├── root/
│   │   ├── 1.json              # Immutable signed packsync-root-v1 envelopes
│   │   └── 2.json
│   ├── keys.json               # Current signed packsync-keys-v1 envelope
│   └── release.json            # Current signed packsync-client-v1 envelope
└── publish.log                 # Existing JSONL audit log (records root/keys/client updates too)
```

### 5.2 Server Invariants
- **GC protection (`packsync-srv gc`):** Add `data/client/release.json`'s `sha256` (and optionally the previous release's `sha256` during grace period) to GC's live blob roots.
- **Integrity check (`packsync-srv verify`):** Verify the full Root chain `1..N`, verify `data/client/keys.json` against Root `N`, verify `data/client/release.json` against `keys.json` (`client` role + threshold), and re-hash its blob in `data/blobs/<sha256>`.
- **Server-side verification of pack publishes:** Once dynamic keysets are active, `packsync-srv` loads its trusted pack-signing keys from `data/client/keys.json` (verified against pinned `/config/packsync-root.json` on startup, and refreshed atomically whenever a new valid `keys.json` is pushed via the co-signed API!). That also eliminates manual container recreations for operational key changes.
- **No server-side signing:** All `/api/admin/client/*` upload endpoints strictly verify thresholds & invariants on already-signed envelopes before atomically committing them.

### 5.3 Offline Co-Signing CLI Commands

Because `packsync-signed-v1` already carries `signatures: []` over exact `payload_b64` bytes, 2-of-3 co-signing works cleanly via small JSON files passed in chat:

```sh
# 1. Push a packsync-core.jar update (2-of-3 client keys)
# Maintainer 1 builds proposal + adds signature #1:
packsync-srv client propose ./build/libs/packsync-core.jar \
  --version 2.2.0 --min-java 17 --expires-days 180 \
  --server https://packs.nocturn9x.space \
  --key ~/keys/nocturn9x-op.key \
  -o client-2.2.0.psproposal

# Maintainer 2 inspects sanitized human-readable summary & appends signature #2 + pushes:
packsync-srv cosign client-2.2.0.psproposal \
  --key ~/keys/cl3t4p-op.key \
  --push --server https://packs.nocturn9x.space --token-env PACKSYNC_PUSH_TOKEN

# 2. Add or revoke an operational key (2-of-3 cold Root keys)
packsync-srv keyset propose \
  --revoke 1f15095a2c7cd5089f243c586e795b99 \
  --add ./neto-new-op.pub.json --roles client,pack,index \
  --expires-days 180 \
  --server https://packs.nocturn9x.space \
  --key /mnt/usb/nocturn9x-root.key \
  -o keys-rev8.psproposal

packsync-srv cosign keys-rev8.psproposal \
  --key /mnt/usb/cl3t4p-root.key \
  --push --server https://packs.nocturn9x.space --token-env PACKSYNC_PUSH_TOKEN

# 3. Rotate a Root key (2-of-3 old Root AND 2-of-3 new Root)
packsync-srv root propose \
  --replace-key <old-root-id> --with ./neto-new-root.pub.json \
  --key /mnt/usb/nocturn9x-root.key \
  -o root-v2.psproposal
# Co-signed by cl3t4p (old+new) and neto (new), then pushed to /client/root/2.json
```

`cosign` MUST render a sanitized (ANSI/BiDi-stripped) diff showing exact changes (added/removed key IDs & labels, role changes, core SHA-256/version/min_java, revision bump, expiry date) and prompt for explicit confirmation before signing.

### 5.4 Admin Web UI (`/admin`) Visibility
Add a read-only **Client & Keys** status panel in `/admin` displaying:
- Current Root version & Root key labels/IDs (with threshold).
- Current `keys.json` revision, active operational keys/roles, and **expiry countdown badge** (warning banner when `< 30` days remain so nobody forgets to refresh `expires`).
- Current `packsync-core.jar` version, revision, SHA-256, `min_java`, and expiry countdown.
- Drag-and-drop upload box for co-signed `.psproposal` envelopes (validates signatures & previews diff before commit).

---

## 6. Rollout & Migration Plan (Zero Disruption & 0-Click Upgrade)

1. **Generate 3 cold Root keys** (one per maintainer: `cl3t4p`, `Neto`, `nocturn9x`) and assemble `root/1.json` (`threshold: 2`). Keep existing workstation keys as initial operational keys in `keys.json` (`revision: 1`) so legacy `packsync.jar` clients continue verifying pack manifests seamlessly throughout the transition.
2. **Deploy `packsync-srv` update** serving `/client/root/1.json`, `/client/keys.json`, and `/client/release.json` alongside existing `/packs/*` endpoints. Existing legacy `packsync.jar` clients ignore `/client/*` and keep working untouched.
3. **Build & stage the new bootstrapper + 0-click Forge migration bridge (Section 6.1):** Build the new immutable bootstrapper `packsync.jar` (with `root/1.json` pinned and baseline core embedded) and publish it into the production Forge pack alongside the temporary `mods/packsync-migrator.jar` mod. Validate end-to-end on a local Prism instance (`Val di Foggia`) and on Windows (with Defender active + VirusTotal check) before rolling out to players.
4. **Monitor adoption & clean up:** Watch server logs comparing `/client/release.json` requests against `/packs/.../manifest.json` requests. Once all active players are hitting `/client/release.json`, drop `mods/packsync-migrator.jar` and `packsync-next.jar` from the pack manifest (`packsync` removes both automatically on the next launch). Manual installer update remains available as a fallback for any offline straggler or third-party-AV-blocked machine.
5. **Post-migration:** Only after rollout completes, optionally rotate/revoke legacy keys or enforce `min_client_revision` / `min_keys_revision`. From this point on, every future `packsync-core.jar` update (including Bouncy Castle upgrades), operational key addition/revocation, and Root key rotation happens automatically on launch.

### 6.1 0-Click Legacy Client Migration (Temporary Forge Migration Mod)

Because all existing production users run the Forge modpack on Prism Launcher with `-javaagent:packsync.jar=<manifest-url>`, **zero launcher configuration changes are required**.

**Why `instance.cfg` MUST NOT be edited:**
- Legacy `Sync.resolveSafeUnder` already rejects `..` and paths outside `<gameDir>`, so manifests cannot write `../instance.cfg`.
- Prism Launcher caches `instance.cfg` in memory (`INISettingsObject`) while open and dumps its in-memory map back to disk on game exit (`totalTimePlayed` / `lastTimePlayed`), silently overwriting external edits and ignoring disk changes until Prism restarts.
- In contrast, Prism never opens, locks, or caches `<gameDir>/minecraft/packsync.jar`; swapping `packsync.jar` on disk takes effect on the very next **Play** click even while Prism stays open.

**Manifest artifacts during the migration window:**
1. **`packsync-next.jar`** (at `<gameDir>/packsync-next.jar`): The new immutable bootstrapper JAR, synced and verified by legacy `packsync.jar`'s existing hybrid Ed25519 + ML-DSA-87 manifest verification.
2. **`mods/packsync-migrator.jar`**: A tiny, un-obfuscated, **client-only** Forge 1.20.1 mod (`clientSideOnly=true`, `displayTest="IGNORE_ALL_VERSION"` in `META-INF/mods.toml`) containing **zero networking code** (plain `java.nio.file` + `ProcessHandle` only, minimizing Windows Defender / AV heuristics).

**Execution flow (2 launches, 0 clicks):**
1. **Launch #1 (legacy `packsync.jar`):**
   - Legacy `packsync.jar` verifies the signed pack manifest and installs `packsync-next.jar` and `mods/packsync-migrator.jar`.
   - Forge loads `mods/packsync-migrator.jar` during client startup.
   - **Idempotency & path safety check (<1 ms):**
     - Locate the active `-javaagent` JAR path from `ManagementFactory.getRuntimeMXBean().getInputArguments()` (falling back to `<gameDir>/packsync.jar`).
     - Verify both `<dst>` (`packsync.jar`) and `<src>` (`<gameDir>/packsync-next.jar`) are regular non-symlink files inside `<gameDir>` (same symlink/containment checks as `Sync`).
     - Open `<dst>` as a `ZipFile` and check for `/packsync-root.json`. If already present, delete any leftover `.packsync/migrate/` temp files or `packsync.jar.new` and return immediately (no-op).
   - **Defense-in-depth verification:**
     - Verify `<src>` (`packsync-next.jar`) matches the exact SHA-256 baked into `packsync-migrator.jar` and contains `/packsync-root.json`. If missing or mismatched, log a warning and abort migration without touching `packsync.jar` or crashing Minecraft.
   - **OS-specific atomic replacement:**
     - **Linux & macOS (POSIX):** Copy `<src>` → `<gameDir>/packsync.jar.new`, `fsync`, re-verify SHA-256, and atomically rename (`Files.move(..., REPLACE_EXISTING, ATOMIC_MOVE)`) onto `<dst>` immediately. Because `rename()` replaces the directory entry with a new inode while the running JVM's open file descriptor remains attached to the old unlinked inode (and `Agent.premain()` has already completed), this is safe while Minecraft is running and succeeds even if the game later crashes.
     - **Windows:** Register a JVM shutdown hook (`Runtime.getRuntime().addShutdownHook`) that spawns the **same JVM binary** currently running Minecraft (`ProcessHandle.current().info().command()`, i.e., `javaw.exe`/`java.exe` — **never** `cmd.exe`, `.bat`, or `powershell.exe`) running a minimal `ReplaceHelper` main class inside `mods/packsync-migrator.jar`:
       - Detach all standard streams (`Redirect.DISCARD`, logging only to `<gameDir>/.packsync/migrate/migrate.log`) so Prism Launcher's `QProcess` never hangs waiting on inherited pipes.
       - Pass `--wait-pid <currentPid>`, `--src <packsync-next.jar>`, `--dst <packsync.jar>`, `--sha256 <expectedSha256>`.
       - `ReplaceHelper` waits via `ProcessHandle.of(pid).ifPresent(p -> p.onExit().orTimeout(30, SECONDS).join())`, re-verifies `<src>`'s SHA-256, copies `<src>` → `<gameDir>/packsync.jar.new` with `fsync`, and atomically moves `packsync.jar.new` → `packsync.jar` (`REPLACE_EXISTING`, `ATOMIC_MOVE` with fallback) using a bounded retry/backoff loop (~15 s total) to tolerate transient Windows Defender (`MsMpEng.exe`) scan locks and JVM handle teardown.
       - Re-verifies final `<dst>` SHA-256, cleans up `packsync.jar.new`, and exits cleanly (~150 ms typical).
2. **Launch #2 (new bootstrapper `packsync.jar`):**
   - Player clicks **Play** in Prism as usual (unchanged `JvmArgs`, no Prism restart needed).
   - The new immutable `packsync.jar` runs, chains `/client/root/*`, verifies `/client/keys.json` and `/client/release.json`, and executes `packsync-core.jar`.
   - `mods/packsync-migrator.jar` sees `/packsync-root.json`, cleans up `.packsync/migrate/`, and returns in <1 ms.

**Zero-brick & fail-soft invariants for migration:**
- Migration MUST NEVER crash Minecraft, display blocking dialogs, or leave a half-written `packsync.jar` (all replacements are atomic same-directory moves from a verified `.new` temp file).
- If anything fails (Windows kill/crash before shutdown hook, AV lock/block, rapid relaunch while helper is running, missing/corrupt `packsync-next.jar`), the legacy `packsync.jar` remains 100% intact and migration retries automatically on the next launch.
- Because the Forge mod is strictly `clientSideOnly=true` with `displayTest="IGNORE_ALL_VERSION"`, the multiplayer server never needs the mod installed.

---

## 7. Security & Functional Acceptance Test Matrix

| Category | Test Case | Expected Result |
|---|---|---|
| **Threshold** | Duplicate 1 valid signature twice in `signatures[]` when `threshold = 2` | Rejected (`SecurityViolationException`) |
| **Domain sep** | Replay a valid `packsync-manifest-v1` envelope at `/client/release.json` | Rejected (wrong domain context) |
| **Rollback** | Serve `keys.json` or `release.json` with `revision < local_state` | Launch aborted (fail closed) |
| **Freeze** | Serve expired `keys.json` or manifest with `min_client_revision > current` | Launch aborted (fail closed) |
| **Tamper** | Modify 1 byte of cached `.packsync/core/<sha256>.jar` on disk | Hash mismatch detected; re-downloads or falls back, never loads tampered JAR |
| **Path escape** | Pack manifest attempts to write `.packsync/core/state.json` | Rejected (`SecurityViolationException`) |
| **No downgrade** | New core throws `CoreSecurityAbort` (bad manifest signature) | Bootstrapper aborts launch; does **not** fall back to older core |
| **Anti-brick** | Push a core JAR that throws `RuntimeException` or `UnsupportedClassVersionError` | Bootstrapper marks SHA-256 failed and falls back to `last_good` / baseline |
| **Crash loop** | New core calls `Runtime.getRuntime().halt(1)` before clearing `trying.json` | Next launch detects `trying.json`, blacklists SHA-256, runs `last_good` |
| **Root chain** | Player offline across `root/1.json -> 2.json -> 3.json` | Walks `1 -> 2 -> 3` sequentially and validates `keys.json` under v3 |
| **Dual BC** | Core uses newer relocated BC class/version than bootstrapper | Loads cleanly from child-first `CoreClassLoader` with zero class conflicts |
| **Windows lock** | Immediately delete/rename `.packsync/core/<old>.jar` after `premain()` returns | Succeeds (`CoreClassLoader.close()` released all file handles) |
| **Migration (POSIX)** | Legacy `packsync.jar` launches once with `mods/packsync-migrator.jar` + `packsync-next.jar` in manifest (Prism kept open) | `packsync.jar` atomically swapped on Launch #1; Launch #2 runs new bootstrapper with unchanged `instance.cfg` |
| **Migration (Windows)** | Close Minecraft on Windows after Launch #1 with `mods/packsync-migrator.jar` + `packsync-next.jar` | Detached `javaw.exe` helper (no shell/network) waits via `ProcessHandle.onExit()`, survives Defender lock retries, swaps `packsync.jar`, Prism does not hang |
| **Migration (Safety)** | Tamper with `packsync-next.jar` or point `packsync.jar` through a symlink, or launch after migration already succeeded | Tampered/symlinked target rejected without crashing Minecraft or altering `packsync.jar`; already-migrated client is a <1 ms no-op |
| **Migration (Cleanup)** | Remove `mods/packsync-migrator.jar` and `packsync-next.jar` from manifest after rollout | `packsync` automatically deletes both files from players' game directories on next launch |

---

## 8. Implementation Status & Pomni Production Deployment Notes

### 8.1 Implemented Artifacts & Verification

All components specified in Sections 2–7 are implemented and verified:

- **Rust Server (`server/`):**
  - `server/src/crypto.rs` & `server/src/client_trust.rs`: TUF-lite contexts (`packsync-root-v1`, `packsync-keys-v1`, `packsync-client-v1`), threshold signature verification with mandatory `key_id` deduplication, sequential Root chaining (64-hop cap, dual-threshold handoff), keyset/release verification, and `.psproposal` preview/apply logic.
  - `server/src/http.rs`, `server/src/storage.rs`, `server/src/publish.rs`, `server/src/validate.rs`, `server/src/main.rs`: public `/client/root/<version>.json` (`immutable`), `/client/keys.json` (`no-cache`), `/client/release.json` (`no-cache`); authenticated `/api/admin/client/{status,proposal/preview,proposal/apply}` (zero private keys on server); dynamic operational keyset loading & atomic refresh; GC blob root protection & `verify --root-keys`; optional manifest `min_keys_revision` / `min_client_revision`; offline CLI (`root init`, `root propose`, `keyset propose`, `client propose`, `cosign`).
  - `server/src/admin_ui.html` & `server/src/admin_ui.js`: **Client & Keys** tab with Root/Keyset/Release status, `< 30d` expiry warning banner, and drag-and-drop `.psproposal` preview + commit.
  - `server/deploy/nginx.conf` & `server/deploy/Caddyfile`: updated route allowlists for `/client/*` and `/api/admin/client/proposal/(preview|apply)`.
- **Java Client (`client/boot-api`, `client/core`, `client/boot`):**
  - `packsync-core.jar` (~632 KB): updatable runner with its own relocated Bouncy Castle (`com.cl3t4p.packsync.core.shaded.org.bouncycastle.*`), dynamic keyset role/pack-scope verification, freeze-defense revision pinning, `.packsync` path isolation, and `CoreContext.selfJar()` propagation.
  - `packsync.jar` (~1.1 MB): immutable `-javaagent` / installer bootstrapper with its own relocated Bouncy Castle (`com.cl3t4p.packsync.boot.shaded.org.bouncycastle.*`), embedded `/baseline-core.jar` + `/baseline-core.sha256`, child-first `CoreClassLoader` (closed before Minecraft `main()` to release Windows locks), `trying.json` crash-loop detection, fail-closed `CoreSecurityAbort` handling, and automatic `last_good` (preserving `last_good_client_revision`) / baseline fallback.
- **Temporary 0-Click Forge 1.20.1 Migration Mod (`migrator/`):**
  - `build/libs/packsync-migrator.jar` (~16 KB): client-only (`clientSideOnly=true`, `displayTest="IGNORE_ALL_VERSION"`), zero networking code, baked `/packsync-next.sha256`, <1 ms idempotency check, POSIX atomic replacement, and Windows detached `javaw.exe` `ReplaceHelper` (`ProcessHandle.onExit()` + Defender lock retry/backoff).
- **Automated Test Verification:**
  - `cargo test --manifest-path server/Cargo.toml`: 37/37 passed.
  - `python3 server/tests/run_self_update_acceptance.py`: 16/16 Section 7 matrix cases + live `packsync-srv serve` HTTP header checks passed (headless).
  - `python3 server/tests/run_acceptance.py`: 17/17 passed (headless).
  - `python3 server/tests/run_oidc_admin_tests.py`: 14/14 passed (headless).

### 8.2 Pomni & HA Ingress Operational Rollout Details

Production runs on **Pomni** (`10.0.0.14:8089`, container `deploy-packsync-1`, distroless non-root UID/GID `65532:65532`, `read_only: true`, SELinux enforcing) fronted by shared HA Nginx ingress on **Heimdall** (`10.0.0.4`) replicated to **Pyra** (`10.0.0.5`) via `ingress-sync.timer`, with Authentik OIDC (`tpc-packsync` group: `nocturn9x`, `cl3t4p`, `Neto`) and `PACKSYNC_KEY_BINDINGS` bound to each maintainer's immutable Authentik `sub`.

1. **Initialize 2-of-3 cold Root v1 offline first (prerequisite for production startup):**
   - Each maintainer (`nocturn9x`, `cl3t4p`, `Neto`) generates an offline cold Root keypair (`packsync-srv keygen --out <name>-root.key --pub-out <name>-root.pub.json --label <name>-root`).
   - Assemble and 2-of-3 co-sign Root v1 (`packsync-srv root init --origin https://packs.nocturn9x.space --threshold 2 --pub-key <m2-root.pub.json> --pub-key <m3-root.pub.json> --key <m1-root.key> -o root-v1.psproposal`, then `packsync-srv cosign root-v1.psproposal --key <m2-root.key> --raw-out packsync-root.json`), producing both the 2-of-3 `root-v1.psproposal` and the fully threshold-signed `packsync-root.json` trust anchor.
2. **Server & HA ingress deploy (with mandatory `PACKSYNC_ROOT_KEYS`):**
   - Copy `packsync-root.json` to `/home/nocturn9x/packsync/packsync-root.json` (`0644`), mount `packsync-root.json:/config/packsync-root.json:ro,Z`, and set `PACKSYNC_ROOT_KEYS=/config/packsync-root.json` in Pomni's `docker-compose.yml` (`packsync-srv serve` refuses startup in production without a valid `PACKSYNC_ROOT_KEYS`).
   - Back up `/home/nocturn9x/packsync/server/` (excluding `.env`) and tag current image on Pomni; sync updated `server/` sources and rebuild `deploy-packsync-1` via `docker compose up -d --build` while preserving `/data` and `.env`.
   - On Heimdall (under `/var/lib/ingress-ha/nginx.lock`, after backing up `/etc/nginx/conf.d/packs.conf`), update the public GET/HEAD location regex to include `/client/root/[1-9][0-9]*\.json|/client/keys\.json|/client/release\.json` and add the **dedicated 96 MiB** `location ~ "^/api/admin/client/proposal/(preview|apply)$"` block from `server/deploy/nginx.conf` (do **not** place it in the 2 GiB bundle block); validate with `nginx -t`, reload Nginx, and confirm Pyra syncs the new release.
   - Commit `root-v1.psproposal` via `/admin` → **Client & Keys** (or `cosign --push` using a `trust-admin` CLI token).
3. **Grandfather existing operational keys & move principal bindings into signed `keys.json`:**
   - Grandfather the 3 already-registered operational keys (`nocturn9x`, `cl3t4p`, `Neto` — no keypair regeneration or manifest re-signing required; expiration applies only to the signed `/client/keys.json` document), attaching each maintainer's immutable Authentik `sub:` via `--principal` so future operational key rotations require zero `.env` edits or container restarts:
     ```sh
     # Example: seed keys rev 1 (or add each maintainer's key with --principal sub:<authentik_sub>)
     packsync-srv keyset propose \
       --origin https://packs.nocturn9x.space \
       --add ./nocturn9x-op.pub.json --principal sub:<nocturn9x_sub> \
       --roles client,pack,index \
       --client-threshold 2 --pack-threshold 1 --index-threshold 1 \
       --expires-days 180 \
       --key /path/to/nocturn9x-root.key \
       -o keys-rev1.psproposal
     ```
   - Once signed `keys.json` defines `principals` on operational keys, the server enforces them automatically and supersedes legacy `PACKSYNC_KEY_BINDINGS` (any rotated-out entry remaining in `.env` logs a startup warning rather than blocking startup).
   - Renew `/client/keys.json` every ~5–6 months (before the `/admin` `< 30d` warning expires) with `packsync-srv keyset propose --server https://packs.nocturn9x.space --expires-days 180` + 2-of-3 Root `cosign` (same keys, no client rebuild).
4. **Publish initial `packsync-core.jar` & execute 0-click migration:**
   - Build finalized bootstrapper, core, and migrator: `./build.sh --root packsync-root.json` (which produces `packsync-core.jar`, `packsync.jar`, and `build/libs/packsync-migrator.jar` with the exact baked SHA-256 of `packsync.jar`).
   - Propose & 2-of-3 co-sign `packsync-core.jar` (`packsync-srv client propose ./packsync-core.jar --version 2.2.0 --min-java 17 --expires-days 180 --server https://packs.nocturn9x.space ...` + `cosign --push`).
   - Validate on a local Prism instance + Windows (with Defender active), then publish `packsync-next.jar` + `mods/packsync-migrator.jar` into the Forge pack and drop both once server logs confirm players are hitting `/client/release.json`.

### 8.3 Post-Audit Hardening & Finalized Defaults

Following a full security & deployment review, the following invariants are enforced:

- **Mandatory Self-Update Trust & Deprecation of Legacy Static Keys:**
  - `packsync.jar` requires `packsync-root.json` (`./build.sh --root <file>` / `build.bat --root <file>`); legacy static `packsync-keys.json` is completely removed and unsupported.
  - `Bootstrapper` fails closed if `/client/keys.json` is unavailable/404 with no non-expired cached keyset, immediately invalidates stale cached `keys.json` after a Root rotation, and enforces `state.rootVersion` monotonicity.
  - `packsync-srv serve` **requires `PACKSYNC_ROOT_KEYS`** in production mode (refusing container startup if missing or invalid) and rejects unpinned Root v1 bootstrap via HTTP API.
  - `Installer.loadIndex()` uses the verified dynamic operational keyset (`CoreMain.activeKeyset()`, role `"index"`), `Installer.preseedCoreCache()` copies `roots/*.json`, `CoreMain.runMain()` fails closed via `CoreSecurityAbort`, and `CoreLaunchCancelled` cleans up `trying.json` without blacklisting healthy cores.
- **Decoupled Server Trust Loading & Full Dynamic Policy Enforcement:**
  - Server trust loading decouples Root, Keyset, and Release tiers so emergency Root rotation or operational key revocation immediately refreshes in-memory keys and never deadlocks replacement `.psproposal` uploads.
  - Server-side pack publish, `.psbundle` apply, and `verify --root-keys` enforce dynamic keyset roles (`pack` vs `index`), per-pack scoping (`packs[]`), thresholds, and live expiry.
  - Proposal upload endpoints (`/api/admin/client/proposal/(preview|apply)`) are capped tightly at **96 MiB** across Axum, Nginx, and Caddy (safe within the 1 GiB container memory limit) and enforce `MAX_SIGNATURES_PER_ENVELOPE` during preview.
- **Scoped CLI Push Tokens:**
  - CLI tokens carry an explicit scope persisted in SQLite (`pack-publish` default, `client-release` for `kind="client"` proposals only, `trust-admin` for `root`/`keys`/`client` proposals) selectable in `/admin`.
- **Local Verified Maintainer Trust Cache (`packsync-srv trust`):**
  - `packsync-srv trust init --server <url> [--root-keys <file>]` (or interactive TOFU prompt with out-of-band Root fingerprint warning on first use) seeds a verified local trust cache (`~/.config/packsync/trust/`).
  - All subsequent `root propose`, `keyset propose`, `client propose`, `cosign`, `push`, `sign`, and `bundle` commands automatically chain and cryptographically verify Root/keys/releases from `--server` using the local trust cache without needing `--root-keys` or `--pub`, and `cosign` verifies existing signatures and renders full added/modified/revoked key diffs.
- **Additional Hardening & Native Key Management:**
  - `preview_client_proposal()` validates `SHA256_RE` unconditionally before checking `blobs/` (eliminating path-traversal file-existence probing on unsigned proposals), rejected proposal uploads emit security audit log entries, `/api/admin/keys` mutations are blocked whenever dynamic `/client/keys.json` is active, and `MAX_CONCURRENT_PROPOSALS` is capped at `1`.
  - Maintainer CLI commands (`push`, `sign`, `bundle`, `apply --root-keys`) preserve full dynamic `VerifiedKeyset` role (`pack` vs `index`), `packs[]` scope, and threshold checks instead of flattening keys; `cosign --server` enforces origin, sequential version/monotonic revision, and non-expiry checks and supports `--raw-out` for exporting fully co-signed `packsync-root.json`.
  - Java client `Bootstrapper` holds `.boot.lock` across agent execution and guards `trying.json` with a companion OS lock (`.trying.lock`) so concurrent launches never falsely blacklist healthy cores; `Installer.preseedCoreCache()` never downgrades existing `root_version` / `keys_revision` / `client_revision` floors and performs atomic symlink-checked copies.
  - Legacy static `packsync-keys.json` and `manage-keys.sh` have been completely removed in favor of native TUF-lite key management (`keyset propose` + `cosign` + `/admin` → **Client & Keys**).
- **Forge 1.20.1 Migrator Hardening:**
  - `PacksyncMigrator` resolves its physical JAR path across Forge 1.20.1 `ModLauncher` `union:` URIs, `jar:file:` URIs, and a `<gameDir>/mods/` fallback scan, and includes the Windows `sun.java.command` `--gameDir` parser. `migrator/build.gradle.kts` refuses to build against a `packsync.jar` missing `/packsync-root.json`.

