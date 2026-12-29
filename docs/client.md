# Player Client & Installer (`packsync.jar`)

`packsync.jar` is the self-contained, immutable Java bootstrapper (Java 17+) distributed to players. It contains an embedded baseline copy of the updatable runner (`packsync-core.jar`) and a pinned TUF-lite Root trust anchor (`packsync-root.json`), with independently shaded & relocated Bouncy Castle Ed25519 + ML-DSA-87 (FIPS 204) verifiers.

---

## 1. Installing a Pack

### GUI Installer (recommended)
1. Download `packsync-installer.jar` (or `packsync.jar`) from the pack server's landing page (`/`).
2. Double-click `packsync.jar` (or run `java -jar packsync.jar`).
3. Enter the server URL (pre-filled automatically when downloaded from `packsync-srv`), choose a pack & variant, pick **Minecraft Launcher** or **Prism Launcher**, adjust RAM if desired, and click **Install** (or **Update** for an existing installation).

The installer verifies `/packs/index.json` against `/client/keys.json` (chained from the baked-in `packsync-root.json`), installs Fabric, Quilt, Forge, or NeoForge automatically, pre-seeds `.packsync/core/` so the first launch works cleanly, configures the launcher profile with `-javaagent:packsync.jar=<manifest-url>`, and runs an initial sync.

### CLI Installer
```sh
java -jar packsync.jar install https://packs.example.com \
  [--prism | --vanilla] \
  [--pack <name>] [--variant <name>] [--memory <GB>] \
  [--minecraft-dir <dir>] [--game-dir <dir>] [--no-sync]
```

For offline builds (see §5), pass `--zip <mods.zip>`.

### Manual Setup
Place `packsync.jar` in your game directory and add the following to your launcher's JVM arguments:

```text
-javaagent:packsync.jar=https://packs.example.com/packs/<pack>/<variant>/manifest.json
```

### Launcher Bundles (`.mrpack` & Prism `.zip`)
When published with `--client-jar`, `packsync-srv` also generates ready-to-import launcher archives on the public catalog (`/`):
- **Prism Launcher (`prism.zip`):** **Add Instance → Import** — includes `instance.cfg` with `-javaagent:` already configured, `mmc-pack.json`, and `minecraft/packsync.jar`.
- **Modrinth App (`pack.mrpack`):** creates the instance with Minecraft + loader, `packsync.jar`, and setup instructions (`PACKSYNC-README.txt`).

---

## 2. How Pre-Launch Sync & Self-Update Work

On every Minecraft launch, before the game loads:

1. **Bootstrap & self-update:** `packsync.jar` checks `/client/root/*`, `/client/keys.json`, and `/client/release.json` against its pinned `packsync-root.json`. If a newer `packsync-core.jar` is available and passes threshold hybrid signature verification, it downloads and verifies its SHA-256 into `.packsync/core/`, then loads it in an isolated child-first `CoreClassLoader` (closed before `main()` to release Windows file locks). Crash loops are detected via `trying.json` and automatically fall back to `last_good` or the embedded baseline.
2. **Manifest verification:** `packsync-core.jar` fetches the pack's `manifest.json` and verifies both Ed25519 and ML-DSA-87 signatures (logical AND) under the verified `/client/keys.json` operational keyset, checking role (`pack`), per-pack `packs[]` scope, URL-to-`(pack, variant)` binding, monotonic `revision`, freeze pins (`min_keys_revision`, `min_client_revision`), and optional `expires`.
3. **Parallel streaming downloads:** Missing or changed files are downloaded (up to 8 in parallel, 3 retries) into `.packsync/downloads/` with strict declared-size caps, stall/timeout detection, and SHA-256 verification.
4. **Transactional apply:** Once every download verifies, files are atomically swapped in via `.packsync/update/journal.json`. Previously synced files removed from the manifest are deleted, and any unlisted `.jar` files inside `clean` folders (e.g. `mods/`) are removed while leaving player-editable files (`options.txt`, worlds, screenshots) untouched. Interrupted updates roll back automatically on the next launch.
5. **Fail-closed security:** Any cryptographic, scope, rollback, expiry, symlink, or transport violation aborts launch immediately. Transient network errors prompt whether to continue offline (unless `-Dpacksync.required=true`).

Logs are written to `<gameDir>/.packsync/packsync.log`.

---

## 3. Client CLI Commands

```sh
java -jar packsync.jar                                                      # open GUI installer
java -jar packsync.jar gui                                                  # open GUI installer explicitly
java -jar packsync.jar install [server-url] [options]                       # CLI installer
java -jar packsync.jar sync <manifest-url> [game-dir]                       # sync a folder without launching Minecraft
java -jar packsync.jar verify <file> [--index] [--server <url>]             # verify signed manifest or index against pinned Root & /client/keys.json
java -jar packsync.jar generate <root> [--include mods] [--clean mods]      # write an unsigned file list
java -jar packsync.jar hash <file>...                                       # print SHA-256 digests
```

---

## 4. JVM System Properties

| Property | Effect |
|---|---|
| `-Dpacksync.required=true` | Abort launch if sync fails or no manifest URL is configured |
| `-Dpacksync.ui=false` | Disable the Swing progress window |
| `-Dpacksync.gameDir=<dir>` | Override the detected Minecraft game directory |
| `-Dpacksync.root=<file>` | Override the baked-in pinned Root trust anchor (`packsync-root.json`) |
| `-Dpacksync.cacheDir=<dir>` | Override the CLI/GUI bootstrapper cache directory (default: `$XDG_CACHE_HOME/packsync` or `%LOCALAPPDATA%\packsync`) |
| `-Dpacksync.noSelfUpdate=true` | Skip online `/client/*` self-update fetches (uses cached/baseline core; debugging only) |
| `-Dpacksync.insecureDev=true` | Allow non-loopback `http://` URLs (development only) |

---

## 5. Building `packsync.jar` & Custom Installers

Building requires JDK 17+ (via the included Gradle wrapper). Place your 2-of-3 co-signed `packsync-root.json` in the repo root or pass `--root <file>`:

```sh
# Linux / macOS convenience wrapper (builds packsync-core.jar & packsync.jar into repo root)
./build.sh --root ./packsync-root.json

# Windows convenience wrapper
build.bat --root packsync-root.json

# Direct Gradle build (produces build/libs/packsync.jar, packsync-core.jar, packsync-migrator.jar)
./gradlew clean shadowJar -Proot=packsync-root.json
```

### Baking Installer Defaults (`installer.properties`)
Copy `installer.properties.example` to `installer.properties` inside a config folder (or the repo root) to pre-configure `server`, `pack`, `lock`, `variant`, `name`, `memory`, `launcher`, `icon`, `root`, `title`, or an air-gapped `offline=` zip build:

```sh
./build.sh --root ./packsync-root.json ./my-pack-config/
```

For local dev/test builds without an embedded `packsync-root.json`, pass `--allow-no-keys` (`-PallowNoKeys=true`) and supply `-Dpacksync.root=<file>` at runtime.

---

## 6. Forge 1.20.1 Migration Mod (`migrator/`)

`migrator/` builds a temporary, client-only, zero-network Forge 1.20.1 mod (`packsync-migrator.jar`) used to migrate existing players from pre-self-update `packsync.jar` installations to the new immutable bootstrapper with zero manual steps:

```sh
./gradlew :migrator:jar -PnextJar=./packsync.jar
```

It bakes the target `packsync.jar` SHA-256 at build time, verifies `packsync-next.jar` on disk, performs an atomic swap on POSIX (or spawns a detached `ReplaceHelper` on Windows after JVM exit), and automatically cleans itself up once removed from the pack manifest. See [Self-Update Architecture & Runbook](self-update.md) for full details.
