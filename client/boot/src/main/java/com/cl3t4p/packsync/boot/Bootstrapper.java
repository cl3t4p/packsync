package com.cl3t4p.packsync.boot;

import com.cl3t4p.packsync.bootapi.CoreContext;
import com.cl3t4p.packsync.bootapi.CoreEntry;
import com.cl3t4p.packsync.bootapi.CoreLaunchCancelled;
import com.cl3t4p.packsync.bootapi.CoreSecurityAbort;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.channels.FileChannel;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.StandardOpenOption;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.jar.JarFile;
import java.util.jar.Manifest;

/**
 * Immutable bootstrapper coordinator implementing the TUF-lite self-update, crash-loop detection,
 * child-first isolated execution, and zero-brick fallback lifecycle from {@code SELF_UPDATE_SPEC.md}.
 */
public final class Bootstrapper {
    public static final String ROOT_RESOURCE = "/packsync-root.json";
    public static final String BASELINE_JAR_RESOURCE = "/baseline-core.jar";
    public static final String BASELINE_SHA_RESOURCE = "/baseline-core.sha256";
    public static final String SERVER_RESOURCE = "/packsync-server.txt";
    private static final String DEFAULT_CORE_ENTRY = "com.cl3t4p.packsync.CoreMain";
    private static final int MAX_ROOT_HOPS = 64;

    private Bootstrapper() {}

    static final class CoreState {
        String origin;
        long rootVersion;
        long keysRevision;
        long clientRevision;
        long lastGoodClientRevision;
        String currentSha256;
        String lastGoodSha256;
        final Set<String> failedSha256s = new LinkedHashSet<>();

        Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            if (origin != null) m.put("origin", origin);
            m.put("root_version", rootVersion);
            m.put("keys_revision", keysRevision);
            m.put("client_revision", clientRevision);
            m.put("last_good_client_revision", lastGoodClientRevision);
            if (currentSha256 != null) m.put("current_sha256", currentSha256);
            if (lastGoodSha256 != null) m.put("last_good_sha256", lastGoodSha256);
            m.put("failed_sha256s", new ArrayList<>(failedSha256s));
            return m;
        }

        static CoreState fromMap(Map<String, Object> m) {
            CoreState s = new CoreState();
            if (m.get("origin") instanceof String o && !o.isBlank()) s.origin = o;
            if (m.get("root_version") instanceof Number n) s.rootVersion = Math.max(0L, n.longValue());
            if (m.get("keys_revision") instanceof Number n) s.keysRevision = Math.max(0L, n.longValue());
            if (m.get("client_revision") instanceof Number n) s.clientRevision = Math.max(0L, n.longValue());
            if (m.get("last_good_client_revision") instanceof Number n) s.lastGoodClientRevision = Math.max(0L, n.longValue());
            if (m.get("current_sha256") instanceof String c && c.matches("[0-9a-f]{64}")) s.currentSha256 = c;
            if (m.get("last_good_sha256") instanceof String g && g.matches("[0-9a-f]{64}")) s.lastGoodSha256 = g;
            if (m.get("failed_sha256s") instanceof List<?> list) {
                for (Object item : list) {
                    if (item instanceof String f && f.matches("[0-9a-f]{64}")) s.failedSha256s.add(f);
                }
            }
            return s;
        }
    }

    private record Candidate(String label, String sha256, long clientRevision, boolean isBaseline) {}

    /** Runs pre-launch agent mode ({@code -javaagent:packsync.jar=<manifest-url>}). */
    public static void runAgent(Path gameDir, Path selfJar, String agentArgs)
            throws BootSecurityException, CoreSecurityAbort, CoreLaunchCancelled {
        Path normGame = gameDir.toAbsolutePath().normalize();
        Path packsyncDir = normGame.resolve(".packsync");
        Path coreDir = packsyncDir.resolve("core");
        assertNoSymlinkUnderRoot(normGame, packsyncDir);
        assertNoSymlinkUnderRoot(normGame, coreDir);
        BootLog.toFile(packsyncDir.resolve("packsync.log"));

        String rawUrl = agentArgs != null && !agentArgs.isBlank()
                ? agentArgs.trim()
                : System.getProperty("packsync.url");
        String origin = deriveOrigin(rawUrl);

        ensureCoreDirReady(normGame, coreDir);
        Path lockPath = coreDir.resolve(".boot.lock");
        assertNoSymlinkUnderRoot(normGame, lockPath);
        try (FileChannel bootLock = openBootLock(lockPath)) {
            PreparedBoot prep = prepareLocked(normGame, coreDir, origin, true, true);
            executeCandidates(prep, normGame, selfJar, agentArgs, null, true, bootLock != null);
        } catch (IOException e) {
            throw new BootSecurityException("Failed to release core cache lock: " + e.getMessage(), e);
        } finally {
            BootHttp.shutdown();
        }
    }

    /** Runs CLI/GUI installer mode ({@code java -jar packsync.jar ...}). */
    public static int runMain(String[] args, Path selfJar, Path cacheRoot, String serverHint)
            throws BootSecurityException, CoreSecurityAbort, CoreLaunchCancelled {
        Path normCache = cacheRoot.toAbsolutePath().normalize();
        Path coreDir = normCache.resolve("core");
        assertNoSymlinkUnderRoot(normCache, coreDir);
        boolean localOnly = isLocalOnlyCliCommand(args, serverHint);
        String origin = localOnly ? null : deriveOrigin(serverHint);
        boolean requireVerifiedKeys = !localOnly && (origin != null || isOnlineCliCommand(args));

        try {
            PreparedBoot prep = prepare(normCache, coreDir, origin, requireVerifiedKeys, !localOnly);
            return executeCandidates(prep, normCache, selfJar, null, args, false, false);
        } finally {
            BootHttp.shutdown();
        }
    }

    private static boolean isOnlineCliCommand(String[] args) {
        if (args == null || args.length == 0) return true; // double-click GUI
        return "install".equals(args[0]) || "gui".equals(args[0]) || "sync".equals(args[0]) || "verify".equals(args[0]);
    }

    private static boolean isLocalOnlyCliCommand(String[] args, String serverHint) {
        if (args == null || args.length == 0) return serverHint == null && hasEmbeddedOfflineProperty();
        if ("-h".equals(args[0]) || "--help".equals(args[0])
                || "hash".equals(args[0]) || "generate".equals(args[0])) {
            return true;
        }
        if ("gui".equals(args[0])) {
            return serverHint == null && hasEmbeddedOfflineProperty();
        }
        if ("install".equals(args[0])) {
            for (int i = 1; i < args.length; i++) {
                if ("--zip".equals(args[i])) return true;
            }
            return serverHint == null && hasEmbeddedOfflineProperty();
        }
        return false;
    }

    private static boolean hasEmbeddedOfflineProperty() {
        try (InputStream in = Bootstrapper.class.getResourceAsStream("/packsync-installer.properties")) {
            if (in == null) return false;
            java.util.Properties p = new java.util.Properties();
            p.load(new java.io.InputStreamReader(in, StandardCharsets.UTF_8));
            String s = p.getProperty("offline");
            return s != null && !s.isBlank();
        } catch (IOException ignored) {
            return false;
        }
    }

    private record PreparedBoot(
            Path rootGuardDir,
            Path coreDir,
            String origin,
            CoreState state,
            BootCrypto.VerifiedKeyset keyset,
            BootCrypto.VerifiedRelease latestRelease,
            String baselineSha256
    ) {}

    private static void ensureCoreDirReady(Path guardRoot, Path coreDir) throws BootSecurityException {
        try {
            assertNoSymlinkUnderRoot(guardRoot, coreDir);
            Files.createDirectories(coreDir);
            assertNoSymlinkUnderRoot(guardRoot, coreDir);
        } catch (BootSecurityException e) {
            throw e;
        } catch (IOException e) {
            throw new BootSecurityException("Cannot create core cache directory " + coreDir + ": " + e.getMessage(), e);
        }
    }

    private static PreparedBoot prepare(
            Path guardRoot,
            Path coreDir,
            String origin,
            boolean requireVerifiedKeys,
            boolean allowOnlineCheck
    ) throws BootSecurityException {
        ensureCoreDirReady(guardRoot, coreDir);
        Path lockPath = coreDir.resolve(".boot.lock");
        assertNoSymlinkUnderRoot(guardRoot, lockPath);
        try (FileChannel lockChannel = openBootLock(lockPath)) {
            return prepareLocked(guardRoot, coreDir, origin, requireVerifiedKeys, allowOnlineCheck);
        } catch (IOException e) {
            throw new BootSecurityException("Failed to release core cache lock: " + e.getMessage(), e);
        }
    }

    /**
     * Attempts a non-blocking exclusive OS lock on {@code .trying.lock}.
     * Returns an open channel holding the lock, or {@code null} if another live process currently holds it.
     */
    private static FileChannel tryAcquireTryingLock(Path guardRoot, Path coreDir) throws BootSecurityException {
        Path lockPath = coreDir.resolve(".trying.lock");
        assertNoSymlinkUnderRoot(guardRoot, lockPath);
        try {
            FileChannel ch = FileChannel.open(lockPath, StandardOpenOption.CREATE, StandardOpenOption.WRITE);
            try {
                if (ch.tryLock() != null) {
                    return ch;
                }
                ch.close();
                return null;
            } catch (OverlappingFileLockException | IOException e) {
                try { ch.close(); } catch (IOException ignored) {}
                return null;
            }
        } catch (IOException e) {
            BootLog.warn("Could not open trying lock " + lockPath + ": " + e.getMessage());
            return null;
        }
    }

    private static FileChannel openBootLock(Path lockPath) {
        try {
            FileChannel ch = FileChannel.open(lockPath, StandardOpenOption.CREATE, StandardOpenOption.WRITE);
            try {
                ch.lock();
                return ch;
            } catch (OverlappingFileLockException | IOException e) {
                BootLog.warn("Could not acquire core cache lock " + lockPath + ": " + e.getMessage());
                try { ch.close(); } catch (IOException ignored) {}
                return null;
            }
        } catch (IOException e) {
            BootLog.warn("Could not open core cache lock " + lockPath + ": " + e.getMessage());
            return null;
        }
    }

    private static PreparedBoot prepareLocked(
            Path guardRoot,
            Path coreDir,
            String origin,
            boolean requireVerifiedKeys,
            boolean allowOnlineCheck
    ) throws BootSecurityException {
        CoreState state = loadState(guardRoot, coreDir);
        // 1. Crash-loop detection: if trying.json exists AND .trying.lock is NOT held by a live sibling process,
        // the previous launch crashed hard before finishing — blacklist its SHA-256.
        Path tryingFile = coreDir.resolve("trying.json");
        assertNoSymlinkUnderRoot(guardRoot, tryingFile);
        if (Files.isRegularFile(tryingFile, LinkOption.NOFOLLOW_LINKS)) {
            try (FileChannel probeLock = tryAcquireTryingLock(guardRoot, coreDir)) {
                if (probeLock != null) {
                    try {
                        Map<String, Object> tm = BootJson.parseObjectStrict(Files.readString(tryingFile, StandardCharsets.UTF_8));
                        if (tm.get("sha256") instanceof String crashedSha && crashedSha.matches("[0-9a-f]{64}")) {
                            BootLog.warn("Detected unfinished trying.json from previous hard crash; blacklisting core " + crashedSha);
                            state.failedSha256s.add(crashedSha);
                            saveState(guardRoot, coreDir, state);
                        }
                    } catch (Exception e) {
                        BootLog.warn("Ignoring unreadable trying.json: " + e.getMessage());
                    }
                    try { Files.deleteIfExists(tryingFile); } catch (IOException ignored) {}
                } else {
                    BootLog.info("Another live packsync process is currently testing a core candidate; preserving trying.json");
                }
            } catch (IOException ignored) {
            }
        }

        // 2. Load pinned initial root (if configured)
        BootCrypto.VerifiedRoot currentRoot = loadPinnedRoot();
        String baselineSha = readBaselineSha();

        if (currentRoot == null) {
            BootLog.info("No /packsync-root.json configured; running embedded baseline core directly");
            return new PreparedBoot(guardRoot, coreDir, origin, state, null, null, baselineSha);
        }

        // Verify origin consistency with pinned root if an origin was provided
        if (origin != null && !origin.equals(currentRoot.origin)) {
            throw new BootSecurityException(
                    "Manifest/server origin '" + origin + "' does not match pinned Root origin '" + currentRoot.origin + "'");
        }
        String effectiveOrigin = origin != null ? origin : currentRoot.origin;
        if (state.origin != null && !state.origin.equals(effectiveOrigin)) {
            throw new BootSecurityException(
                    "Local core state origin '" + state.origin + "' does not match '" + effectiveOrigin + "'");
        }
        state.origin = effectiveOrigin;

        // Replay persisted root chain cleanly from immutable pinned root
        Path rootsDir = coreDir.resolve("roots");
        for (int hop = 0; hop < MAX_ROOT_HOPS; hop++) {
            long nextVer = currentRoot.version + 1;
            Path localNext = rootsDir.resolve(nextVer + ".json");
            assertNoSymlinkUnderRoot(guardRoot, localNext);
            if (!Files.isRegularFile(localNext, LinkOption.NOFOLLOW_LINKS)) break;
            try {
                String raw = Files.readString(localNext, StandardCharsets.UTF_8);
                currentRoot = BootCrypto.verifyRootTransition(currentRoot, raw, effectiveOrigin);
            } catch (BootSecurityException e) {
                BootLog.warn("Ignoring invalid cached root v" + nextVer + ": " + e.getMessage());
                break;
            } catch (IOException e) {
                BootLog.warn("Ignoring unreadable cached root v" + nextVer + ": " + e.getMessage());
                break;
            }
        }
        long recordedRootVersion = state.rootVersion;
        state.rootVersion = Math.max(state.rootVersion, currentRoot.version);

        // Load cached operational keyset if present (re-verified against currentRoot; expiry checked after online attempt)
        BootCrypto.VerifiedKeyset currentKeys = null;
        Path localKeysFile = coreDir.resolve("keys.json");
        assertNoSymlinkUnderRoot(guardRoot, localKeysFile);
        if (Files.isRegularFile(localKeysFile, LinkOption.NOFOLLOW_LINKS)) {
            try {
                String raw = Files.readString(localKeysFile, StandardCharsets.UTF_8);
                currentKeys = BootCrypto.verifyKeyset(raw, currentRoot, effectiveOrigin, state.keysRevision, false);
                state.keysRevision = Math.max(state.keysRevision, currentKeys.revision);
            } catch (BootSecurityException e) {
                BootLog.warn("Cached keys.json failed re-verification against root v" + currentRoot.version + ": " + e.getMessage());
            } catch (IOException e) {
                BootLog.warn("Could not read cached keys.json: " + e.getMessage());
            }
        }

        // 3. Online self-update check (unless disabled via -Dpacksync.noSelfUpdate=true or local-only CLI command)
        BootCrypto.VerifiedRelease latestRelease = null;
        boolean onlineEnabled = allowOnlineCheck && !Boolean.getBoolean("packsync.noSelfUpdate");
        if (onlineEnabled) {
            try {
                // 3a. Sequential Root Chaining (/client/root/<V+1>.json)
                long rootBeforeOnline = currentRoot.version;
                for (int hop = 0; hop < MAX_ROOT_HOPS; hop++) {
                    long nextVer = currentRoot.version + 1;
                    URI rootUri = URI.create(effectiveOrigin + "/client/root/" + nextVer + ".json");
                    BootHttp.FetchResult res = BootHttp.getText(rootUri, BootHttp.MAX_METADATA_BYTES);
                    if (res.isNotFound()) break;
                    BootCrypto.VerifiedRoot nextRoot = BootCrypto.verifyRootTransition(currentRoot, res.body(), effectiveOrigin);
                    persistRootStep(guardRoot, coreDir, nextRoot);
                    currentRoot = nextRoot;
                    state.rootVersion = currentRoot.version;
                    BootLog.info("Chained Root metadata to v" + currentRoot.version);
                }

                // If Root rotated online, immediately re-verify any cached keys.json against the NEW Root
                // so rotated-out Root keys cannot remain trusted if /client/keys.json subsequently fails or 404s.
                if (currentRoot.version > rootBeforeOnline && currentKeys != null) {
                    try {
                        currentKeys = BootCrypto.verifyKeyset(
                                currentKeys.rawEnvelopeJson, currentRoot, effectiveOrigin, state.keysRevision, false);
                    } catch (BootSecurityException rotatedOut) {
                        BootLog.warn("Cached keys.json is no longer valid under rotated Root v"
                                + currentRoot.version + " (" + rotatedOut.getMessage() + "); requiring fresh /client/keys.json");
                        currentKeys = null;
                    }
                }

                // 3b. Operational Keyset (/client/keys.json)
                URI keysUri = URI.create(effectiveOrigin + "/client/keys.json");
                BootHttp.FetchResult keysRes = BootHttp.getText(keysUri, BootHttp.MAX_METADATA_BYTES);
                if (keysRes.isOk()) {
                    BootCrypto.VerifiedKeyset freshKeys = BootCrypto.verifyKeyset(
                            keysRes.body(), currentRoot, effectiveOrigin, state.keysRevision, true);
                    assertNoSymlinkUnderRoot(guardRoot, localKeysFile);
                    BootHttp.atomicWrite(localKeysFile, keysRes.body().getBytes(StandardCharsets.UTF_8));
                    currentKeys = freshKeys;
                    state.keysRevision = freshKeys.revision;
                    BootLog.info("Verified operational keyset rev " + freshKeys.revision);
                } else if (keysRes.isNotFound()) {
                    if (state.keysRevision == 0) {
                        BootLog.info("Server has not published /client/keys.json yet; using baseline");
                    } else {
                        BootLog.warn("Server returned 404 for /client/keys.json; keeping cached rev " + state.keysRevision);
                    }
                }

                // 3c. Client Release (/client/release.json)
                if (currentKeys != null) {
                    URI relUri = URI.create(effectiveOrigin + "/client/release.json");
                    BootHttp.FetchResult relRes = BootHttp.getText(relUri, BootHttp.MAX_METADATA_BYTES);
                    if (relRes.isOk()) {
                        BootCrypto.VerifiedRelease rel = BootCrypto.verifyClientRelease(
                                relRes.body(), currentKeys, effectiveOrigin, state.clientRevision, true);
                        latestRelease = rel;
                        int runningJava = Runtime.version().feature();
                        if (rel.minJava > runningJava) {
                            BootLog.warn("Client core " + rel.version + " requires Java " + rel.minJava
                                    + " (running Java " + runningJava + "); keeping current compatible core");
                        } else if (state.failedSha256s.contains(rel.sha256)) {
                            BootLog.warn("Skipping previously failed client core " + rel.version + " (" + rel.sha256 + ")");
                        } else {
                            ensureCoreDownloaded(guardRoot, coreDir, rel);
                            state.clientRevision = rel.revision;
                            state.currentSha256 = rel.sha256;
                        }
                    } else if (relRes.isNotFound()) {
                        BootLog.info("Server returned 404 for /client/release.json; using cached/baseline core");
                    }
                }
            } catch (BootSecurityException sec) {
                // Fail closed immediately on any cryptographic, rollback, expiry, origin, or transport violation!
                throw sec;
            } catch (IOException net) {
                BootLog.warn("Self-update check offline/unreachable (" + net.getMessage() + "); continuing with cached state");
            }
        }

        // Anti-rollback on Root version: if local state recorded a higher Root version than we verified, fail closed
        if (recordedRootVersion > 0 && currentRoot.version < recordedRootVersion) {
            throw new BootSecurityException(
                    "Root metadata rollback or missing local root chain: verified Root v" + currentRoot.version
                            + ", but local state previously verified v" + recordedRootVersion);
        }

        // Enforce expiry on cached operational keyset when verification is active (online / agent / verify)
        if (allowOnlineCheck && currentKeys != null && Instant.now().isAfter(currentKeys.expires)) {
            throw new BootSecurityException(
                    "Cached operational keyset expired at " + currentKeys.expires
                            + " and could not be refreshed (refusing stale/frozen keys)");
        }

        // Fail closed when a pinned Root is configured: NEVER silently downgrade to legacy/unverified keys on 404 or missing cache
        if (requireVerifiedKeys && currentKeys == null) {
            throw new BootSecurityException(
                    "No verified operational keyset (/client/keys.json) is available for " + effectiveOrigin
                            + " (fail-closed: verified /client/keys.json is required)");
        }

        try {
            saveState(guardRoot, coreDir, state);
        } catch (IOException e) {
            BootLog.warn("Could not save bootstrap state: " + e.getMessage());
        }

        return new PreparedBoot(guardRoot, coreDir, effectiveOrigin, state, currentKeys, latestRelease, baselineSha);
    }

    private static int executeCandidates(
            PreparedBoot prep,
            Path gameOrCacheDir,
            Path selfJar,
            String agentArgs,
            String[] cliArgs,
            boolean isAgent,
            boolean bootLockHeld
    ) throws BootSecurityException, CoreSecurityAbort, CoreLaunchCancelled {
        List<Candidate> candidates = new ArrayList<>();
        Set<String> addedShas = new LinkedHashSet<>();

        // 1. Latest verified core (if not blacklisted)
        if (prep.state.currentSha256 != null
                && !prep.state.failedSha256s.contains(prep.state.currentSha256)
                && addedShas.add(prep.state.currentSha256)) {
            candidates.add(new Candidate("latest", prep.state.currentSha256, prep.state.clientRevision, false));
        }
        // 2. Last known-good core (if different)
        if (prep.state.lastGoodSha256 != null
                && addedShas.add(prep.state.lastGoodSha256)) {
            long rev = prep.state.lastGoodSha256.equals(prep.state.currentSha256)
                    ? prep.state.clientRevision
                    : prep.state.lastGoodClientRevision;
            candidates.add(new Candidate("last-good", prep.state.lastGoodSha256, rev, false));
        }
        // 3. Embedded /baseline-core.jar
        if (prep.baselineSha256 != null && addedShas.add(prep.baselineSha256)) {
            candidates.add(new Candidate("baseline", prep.baselineSha256, 0L, true));
        }

        if (candidates.isEmpty()) {
            throw new BootSecurityException("No packsync-core.jar candidate available (missing /baseline-core.jar)");
        }

        Throwable lastError = null;
        for (Candidate cand : candidates) {
            Path jarPath = prep.coreDir.resolve(cand.sha256 + ".jar");
            assertNoSymlinkUnderRoot(prep.rootGuardDir, jarPath);

            // Prepare & verify exact SHA-256 on disk BEFORE opening CoreClassLoader
            try {
                if (cand.isBaseline) {
                    ensureBaselineExtracted(prep.rootGuardDir, jarPath, cand.sha256);
                } else {
                    if (!verifyOnDiskSha(jarPath, cand.sha256)) {
                        BootLog.warn("Cached core JAR " + jarPath.getFileName() + " missing or hash mismatch (possible tamper/corruption)");
                        try { Files.deleteIfExists(jarPath); } catch (IOException ignored) {}
                        if (prep.latestRelease != null
                                && cand.sha256.equals(prep.latestRelease.sha256)
                                && !Boolean.getBoolean("packsync.noSelfUpdate")) {
                            BootLog.info("Re-downloading verified core " + cand.sha256);
                            ensureCoreDownloaded(prep.rootGuardDir, prep.coreDir, prep.latestRelease);
                        }
                        if (!verifyOnDiskSha(jarPath, cand.sha256)) {
                            BootLog.warn("Skipping unverified candidate " + cand.label + " (" + cand.sha256 + ")");
                            continue;
                        }
                    }
                }
            } catch (BootSecurityException sec) {
                throw sec;
            } catch (IOException io) {
                BootLog.warn("Cannot prepare core candidate " + cand.label + ": " + io.getMessage());
                lastError = io;
                continue;
            }

            // Write trying.json (fsynced) under an OS advisory lock (.trying.lock) if testing an unproven core.
            // If another live process already holds .trying.lock, skip touching trying.json so we don't clobber it.
            Path tryingFile = prep.coreDir.resolve("trying.json");
            FileChannel tryingLock = null;
            boolean wroteTrying = false;
            Thread tryingShutdownHook = null;
            if (!cand.sha256.equals(prep.state.lastGoodSha256)) {
                tryingLock = tryAcquireTryingLock(prep.rootGuardDir, prep.coreDir);
                if (tryingLock != null) {
                    try {
                        Map<String, Object> tm = new LinkedHashMap<>();
                        tm.put("sha256", cand.sha256);
                        tm.put("pid", ProcessHandle.current().pid());
                        tm.put("started", Instant.now().toString());
                        BootHttp.atomicWrite(tryingFile, BootJson.write(tm).getBytes(StandardCharsets.UTF_8));
                        wroteTrying = true;
                        // In interactive CLI/GUI mode, remove trying.json on clean signal shutdown (Ctrl+C/SIGTERM)
                        // so interrupting the installer window never falsely blacklists a healthy core.
                        // Hard crashes (Runtime.halt / SIGKILL / JVM crash) still bypass shutdown hooks.
                        if (!isAgent) {
                            tryingShutdownHook = new Thread(() -> {
                                try { Files.deleteIfExists(tryingFile); } catch (IOException ignored) {}
                            }, "packsync-trying-cleanup");
                            try {
                                Runtime.getRuntime().addShutdownHook(tryingShutdownHook);
                            } catch (IllegalStateException ignored) {
                                tryingShutdownHook = null;
                            }
                        }
                    } catch (IOException e) {
                        BootLog.warn("Could not write trying.json: " + e.getMessage());
                    }
                }
            }

            Map<String, String> extras = new LinkedHashMap<>();
            extras.put("coreCacheDir", prep.coreDir.toString());
            CoreContext ctx = new CoreContext(
                    gameOrCacheDir,
                    selfJar,
                    agentArgs,
                    prep.origin,
                    prep.keyset != null ? prep.keyset.innerJson : null,
                    prep.keyset != null ? prep.keyset.revision : 0L,
                    cand.clientRevision,
                    cand.sha256,
                    CoreEntry.BOOT_ABI_VERSION,
                    Map.copyOf(extras)
            );

            try (CoreClassLoader cl = new CoreClassLoader(jarPath.toUri().toURL(), Bootstrapper.class.getClassLoader())) {
                String entryClassName = readCoreEntryClass(jarPath);
                Class<?> cls = Class.forName(entryClassName, true, cl);
                CoreEntry entry = (CoreEntry) cls.getDeclaredConstructor().newInstance();
                int exitCode = 0;
                if (isAgent) {
                    entry.runAgent(ctx);
                } else {
                    exitCode = entry.runMain(cliArgs != null ? cliArgs : new String[0], ctx);
                }

                // Clean return -> clear trying.json, promote to last_good, merge+save state under lock, prune stale JARs
                if (wroteTrying) {
                    try { Files.deleteIfExists(tryingFile); } catch (IOException ignored) {}
                    wroteTrying = false;
                }
                if (tryingLock != null) {
                    try { tryingLock.close(); } catch (IOException ignored) {}
                    tryingLock = null;
                }
                prep.state.lastGoodSha256 = cand.sha256;
                prep.state.lastGoodClientRevision = cand.clientRevision;
                persistPostRunState(prep, bootLockHeld, true, cand.sha256, cand.clientRevision);
                return exitCode;
            } catch (CoreLaunchCancelled cancel) {
                // Clean user cancel or required-sync offline abort: clear trying.json WITHOUT blacklisting the core!
                throw cancel;
            } catch (CoreSecurityAbort secAbort) {
                // Fail-closed security violation from core: NEVER fall back to an older core!
                throw secAbort;
            } catch (Throwable t) {
                BootLog.error("Core candidate '" + cand.label + "' (" + cand.sha256 + ") failed; falling back", t);
                lastError = t;
                if (!cand.isBaseline) {
                    prep.state.failedSha256s.add(cand.sha256);
                    persistPostRunState(prep, bootLockHeld, false, cand.sha256, cand.clientRevision);
                }
            } finally {
                if (tryingShutdownHook != null) {
                    try { Runtime.getRuntime().removeShutdownHook(tryingShutdownHook); }
                    catch (IllegalStateException | IllegalArgumentException ignored) {}
                }
                if (wroteTrying) {
                    try { Files.deleteIfExists(tryingFile); } catch (IOException ignored) {}
                }
                if (tryingLock != null) {
                    try { tryingLock.close(); } catch (IOException ignored) {}
                }
            }
        }

        throw new BootSecurityException("All packsync-core.jar candidates failed to execute", lastError);
    }

    private static String readCoreEntryClass(Path jarPath) throws IOException {
        try (JarFile jf = new JarFile(jarPath.toFile())) {
            Manifest mf = jf.getManifest();
            if (mf != null) {
                String v = mf.getMainAttributes().getValue("Core-Entry-Class");
                if (v != null && !v.isBlank()) return v.trim();
            }
        }
        return DEFAULT_CORE_ENTRY;
    }

    private static void ensureCoreDownloaded(Path guardRoot, Path coreDir, BootCrypto.VerifiedRelease rel)
            throws IOException, BootSecurityException {
        Path target = coreDir.resolve(rel.sha256 + ".jar");
        assertNoSymlinkUnderRoot(guardRoot, target);
        if (verifyOnDiskSha(target, rel.sha256)) return;
        Path part = Files.createTempFile(coreDir, "." + rel.sha256 + ".", ".jar.part");
        assertNoSymlinkUnderRoot(guardRoot, part);
        BootLog.info("Downloading packsync-core " + rel.version + " (rev " + rel.revision + ", " + rel.size + " bytes)...");
        try {
            BootHttp.downloadVerified(rel.url, part, target, rel.size, rel.sha256);
        } finally {
            try { Files.deleteIfExists(part); } catch (IOException ignored) {}
        }
        BootLog.info("Verified packsync-core " + rel.version + " (" + rel.sha256 + ")");
    }

    private static void ensureBaselineExtracted(Path guardRoot, Path target, String expectedSha)
            throws IOException, BootSecurityException {
        assertNoSymlinkUnderRoot(guardRoot, target);
        if (verifyOnDiskSha(target, expectedSha)) return;
        try (InputStream in = Bootstrapper.class.getResourceAsStream(BASELINE_JAR_RESOURCE)) {
            if (in == null) {
                throw new BootSecurityException("Embedded " + BASELINE_JAR_RESOURCE + " is missing from packsync.jar");
            }
            byte[] bytes = in.readAllBytes();
            String got = BootCrypto.sha256(bytes);
            if (!got.equals(expectedSha)) {
                throw new BootSecurityException(
                        "Embedded baseline core SHA-256 mismatch: got " + got + ", expected " + expectedSha);
            }
            BootHttp.atomicWrite(target, bytes);
        }
    }

    private static boolean verifyOnDiskSha(Path file, String expectedSha) {
        try {
            if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) return false;
            return BootCrypto.sha256(file).equals(expectedSha);
        } catch (IOException e) {
            return false;
        }
    }

    private static void persistRootStep(Path guardRoot, Path coreDir, BootCrypto.VerifiedRoot root)
            throws IOException, BootSecurityException {
        Path rootsDir = coreDir.resolve("roots");
        assertNoSymlinkUnderRoot(guardRoot, rootsDir);
        Files.createDirectories(rootsDir);
        Path stepFile = rootsDir.resolve(root.version + ".json");
        Path currentFile = coreDir.resolve("root.json");
        assertNoSymlinkUnderRoot(guardRoot, stepFile);
        assertNoSymlinkUnderRoot(guardRoot, currentFile);
        byte[] bytes = root.rawJson.getBytes(StandardCharsets.UTF_8);
        BootHttp.atomicWrite(stepFile, bytes);
        BootHttp.atomicWrite(currentFile, bytes);
    }

    private static void persistPostRunState(
            PreparedBoot prep,
            boolean bootLockHeld,
            boolean succeeded,
            String candidateSha,
            long candidateRev
    ) {
        Runnable action = () -> {
            try {
                CoreState merged = loadState(prep.rootGuardDir, prep.coreDir);
                if (merged.origin == null) merged.origin = prep.state.origin;
                merged.rootVersion = Math.max(merged.rootVersion, prep.state.rootVersion);
                merged.keysRevision = Math.max(merged.keysRevision, prep.state.keysRevision);
                if (prep.state.clientRevision >= merged.clientRevision && prep.state.currentSha256 != null) {
                    merged.clientRevision = prep.state.clientRevision;
                    merged.currentSha256 = prep.state.currentSha256;
                }
                merged.failedSha256s.addAll(prep.state.failedSha256s);
                if (succeeded) {
                    // Never let an older concurrent CLI/GUI process downgrade a newer known-good core
                    if (merged.lastGoodSha256 == null
                            || merged.failedSha256s.contains(merged.lastGoodSha256)
                            || candidateRev >= merged.lastGoodClientRevision) {
                        merged.lastGoodSha256 = candidateSha;
                        merged.lastGoodClientRevision = candidateRev;
                    }
                } else {
                    merged.failedSha256s.add(candidateSha);
                }
                saveState(prep.rootGuardDir, prep.coreDir, merged);
                if (succeeded) {
                    pruneOldCoreJars(prep.coreDir, merged.currentSha256, merged.lastGoodSha256, prep.baselineSha256);
                }
            } catch (Exception ignored) {
            }
        };
        if (bootLockHeld) {
            action.run();
            return;
        }
        Path lockPath = prep.coreDir.resolve(".boot.lock");
        try (FileChannel ch = openBootLock(lockPath)) {
            action.run();
        } catch (IOException ignored) {
        }
    }

    private static void pruneOldCoreJars(Path coreDir, String currentSha, String lastGoodSha, String baselineSha) {
        Set<String> keep = new LinkedHashSet<>();
        if (currentSha != null) keep.add(currentSha + ".jar");
        if (lastGoodSha != null) keep.add(lastGoodSha + ".jar");
        if (baselineSha != null) keep.add(baselineSha + ".jar");
        Path tryingFile = coreDir.resolve("trying.json");
        if (Files.isRegularFile(tryingFile, LinkOption.NOFOLLOW_LINKS)) {
            try {
                Map<String, Object> tm = BootJson.parseObjectStrict(Files.readString(tryingFile, StandardCharsets.UTF_8));
                if (tm.get("sha256") instanceof String activeSha && activeSha.matches("[0-9a-f]{64}")) {
                    keep.add(activeSha + ".jar");
                }
            } catch (Exception ignored) {
            }
        }
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(coreDir, "*.jar")) {
            for (Path p : ds) {
                String name = p.getFileName().toString();
                if (!keep.contains(name)) {
                    try { Files.deleteIfExists(p); } catch (IOException ignored) {}
                }
            }
        } catch (IOException ignored) {
        }
    }

    private static BootCrypto.VerifiedRoot loadPinnedRoot() throws BootSecurityException {
        String override = System.getProperty("packsync.root");
        if (override != null && !override.isBlank()) {
            Path p = Path.of(override.trim());
            try {
                return BootCrypto.parsePinnedRoot(Files.readString(p, StandardCharsets.UTF_8), p.toString());
            } catch (IOException e) {
                throw new BootSecurityException("Cannot read -Dpacksync.root file " + p + ": " + e.getMessage(), e);
            }
        }
        try (InputStream in = Bootstrapper.class.getResourceAsStream(ROOT_RESOURCE)) {
            if (in == null) return null;
            String raw = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            return BootCrypto.parsePinnedRoot(raw, ROOT_RESOURCE);
        } catch (IOException e) {
            throw new BootSecurityException("Cannot read embedded " + ROOT_RESOURCE + ": " + e.getMessage(), e);
        }
    }

    private static String readBaselineSha() {
        try (InputStream in = Bootstrapper.class.getResourceAsStream(BASELINE_SHA_RESOURCE)) {
            if (in == null) return null;
            String s = new String(in.readAllBytes(), StandardCharsets.UTF_8).trim().toLowerCase(Locale.ROOT);
            return s.matches("[0-9a-f]{64}") ? s : null;
        } catch (IOException e) {
            return null;
        }
    }

    private static CoreState loadState(Path guardRoot, Path coreDir) throws BootSecurityException {
        Path f = coreDir.resolve("state.json");
        assertNoSymlinkUnderRoot(guardRoot, f);
        if (!Files.isRegularFile(f, LinkOption.NOFOLLOW_LINKS)) return new CoreState();
        try {
            return CoreState.fromMap(BootJson.parseObjectStrict(Files.readString(f, StandardCharsets.UTF_8)));
        } catch (Exception e) {
            BootLog.warn("Ignoring unreadable core state.json: " + e.getMessage());
            return new CoreState();
        }
    }

    private static void saveState(Path guardRoot, Path coreDir, CoreState state)
            throws IOException, BootSecurityException {
        Path f = coreDir.resolve("state.json");
        assertNoSymlinkUnderRoot(guardRoot, f);
        BootHttp.atomicWrite(f, BootJson.write(state.toMap()).getBytes(StandardCharsets.UTF_8));
    }

    static String deriveOrigin(String rawUrl) throws BootSecurityException {
        if (rawUrl == null || rawUrl.isBlank()) return null;
        String s = rawUrl.trim();
        if (!s.contains("://")) s = "https://" + s;
        URI uri;
        try {
            uri = URI.create(s);
        } catch (IllegalArgumentException e) {
            throw new BootSecurityException("Invalid URL: " + rawUrl, e);
        }
        if ("file".equalsIgnoreCase(uri.getScheme())) return null;
        BootHttp.checkTransportSecurity(uri);
        return BootCrypto.canonicalOrigin(uri);
    }

    static void assertNoSymlinkUnderRoot(Path root, Path target) throws BootSecurityException {
        Path normBase = root.toAbsolutePath().normalize();
        Path normTarget = target.toAbsolutePath().normalize();
        if (!normTarget.startsWith(normBase)) {
            throw new BootSecurityException("Path escapes root directory: " + normTarget);
        }
        try {
            Path realBase = Files.exists(normBase) ? normBase.toRealPath() : null;
            Path rel = normBase.relativize(normTarget);
            Path cur = normBase;
            for (Path part : rel) {
                if (part.toString().isEmpty()) continue;
                cur = cur.resolve(part);
                if (Files.exists(cur, LinkOption.NOFOLLOW_LINKS)) {
                    BasicFileAttributes attrs = Files.readAttributes(
                            cur, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                    if (attrs.isSymbolicLink() || attrs.isOther()) {
                        throw new BootSecurityException("Refusing symbolic link / reparse point inside root: " + cur);
                    }
                    if (realBase != null && !cur.toRealPath().startsWith(realBase)) {
                        throw new BootSecurityException("Path resolves outside root directory: " + cur);
                    }
                }
            }
        } catch (BootSecurityException e) {
            throw e;
        } catch (IOException e) {
            throw new BootSecurityException("Failed to verify path safety for " + target + ": " + e.getMessage(), e);
        }
    }

    static Path selfJar() {
        try {
            Path p = Path.of(Bootstrapper.class.getProtectionDomain().getCodeSource().getLocation().toURI());
            return Files.isRegularFile(p) ? p.toAbsolutePath().normalize() : null;
        } catch (Exception e) {
            return null;
        }
    }

    static String embeddedServerUrl() {
        try (InputStream in = Bootstrapper.class.getResourceAsStream(SERVER_RESOURCE)) {
            if (in != null) {
                String s = new String(in.readAllBytes(), StandardCharsets.UTF_8).trim();
                if (!s.isEmpty()) return s;
            }
        } catch (IOException ignored) {
        }
        try (InputStream in = Bootstrapper.class.getResourceAsStream("/packsync-installer.properties")) {
            if (in != null) {
                java.util.Properties p = new java.util.Properties();
                p.load(new java.io.InputStreamReader(in, StandardCharsets.UTF_8));
                String s = p.getProperty("server");
                if (s != null && !s.isBlank()) return s.trim();
            }
        } catch (IOException ignored) {
        }
        return null;
    }

    static Path userCacheDir() {
        String override = System.getProperty("packsync.cacheDir");
        if (override != null && !override.isBlank()) return Path.of(override).toAbsolutePath().normalize();
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (os.contains("win")) {
            String local = System.getenv("LOCALAPPDATA");
            if (local != null && !local.isBlank()) return Path.of(local, "packsync").toAbsolutePath().normalize();
        }
        String xdg = System.getenv("XDG_CACHE_HOME");
        if (xdg != null && !xdg.isBlank()) return Path.of(xdg, "packsync").toAbsolutePath().normalize();
        return Path.of(System.getProperty("user.home", "."), ".cache", "packsync").toAbsolutePath().normalize();
    }
}
