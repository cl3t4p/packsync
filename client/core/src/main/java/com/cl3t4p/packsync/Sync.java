package com.cl3t4p.packsync;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.OverlappingFileLockException;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryIteratorException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Downloads every file listed in a signed remote manifest into a game directory, verifying:
 * <ul>
 *   <li>Hybrid Ed25519 + ML-DSA-87 (FIPS 204) signature against pinned public keys,</li>
 *   <li>Manifest scope ({@code pack}/{@code variant} matches requested URL),</li>
 *   <li>Monotonic anti-rollback {@code revision} per {@code (pack, variant)},</li>
 *   <li>Optional {@code expires} timestamp,</li>
 *   <li>Exact byte {@code size} limit while streaming and SHA-256 hash before transactional installation ({@link Update}).</li>
 * </ul>
 */
public final class Sync {

    public interface Listener {
        default void status(String text) {}
        default void progress(int done, int total) {}
    }

    public static final class Result {
        public int upToDate, downloaded, removed;
        public final List<String> failures = new ArrayList<>();

        @Override
        public String toString() {
            return downloaded + " downloaded, " + upToDate + " up to date, " + removed + " removed, "
                    + failures.size() + " failed";
        }
    }

    private static final class Entry {
        String path;
        String sha256;
        long size;
        URI url;
        boolean disabled;
        Path enabledTarget;
        Path disabledTarget;
        Path target;
        boolean targetDisabled;

        String targetRelPath() {
            return targetDisabled ? path + DISABLED_SUFFIX : path;
        }
    }

    private static final class LocalState {
        final Map<String, Map<String, Object>> files = new LinkedHashMap<>();
        final Map<String, Long> revisions = new TreeMap<>();
    }

    private static final int THREADS = 8;
    private static final int ATTEMPTS = 3;
    private static final int MANIFEST_SECONDS = 120, FILE_SECONDS = 1800;
    private static final String STATE_DIR = ".packsync";
    private static final String DISABLED_SUFFIX = ".disabled";
    private static final Pattern MOD_STEM_SUFFIX_RE = Pattern.compile(
            "(?i)([-_+.\\s]+(fabric|neoforge|forge|quilt|mc\\d[\\d.]*|v?\\d[\\d.+a-z-]*))+$");
    private static final Set<String> MANIFEST_KEYS = Set.of(
            "schema", "pack", "variant", "revision", "generated", "expires", "files", "clean",
            "min_keys_revision", "min_client_revision");
    private static final Set<String> FILE_KEYS = Set.of("path", "sha256", "size", "url", "disabled");
    private static final Pattern PACK_NAME_RE = Pattern.compile("^[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9_-])?$");
    private static final Pattern VARIANT_NAME_RE = Pattern.compile("^[a-z0-9][a-z0-9_-]{0,63}$");
    private static final Pattern MANIFEST_URL_SCOPE_RE =
            Pattern.compile(".*/packs/([^/]+)/([^/]+)/manifest\\.json$");
    static final Set<String> WIN_RESERVED = Set.of(
            "con", "prn", "aux", "nul",
            "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
            "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9");

    static boolean isWindowsReservedName(String name) {
        if (name == null || name.isEmpty()) return false;
        String stem = name.split("\\.", 2)[0].stripTrailing().toLowerCase(Locale.ROOT);
        return WIN_RESERVED.contains(stem);
    }

    static boolean isValidPackName(String name) {
        return name != null && PACK_NAME_RE.matcher(name).matches() && !isWindowsReservedName(name);
    }

    static boolean isValidVariantName(String name) {
        return name != null && VARIANT_NAME_RE.matcher(name).matches() && !isWindowsReservedName(name);
    }

    /** The configured address, which also identifies the pack in the state file. */
    private final URI manifestUri;
    /** Where the manifest was after redirects: relative file URLs start from here. */
    private URI baseUri;
    private final Path root;
    private final Listener listener;
    private final SignedPayload.Keyset keyset;
    private final long verifiedKeysRevision;
    private final long verifiedClientRevision;

    public Sync(URI manifestUri, Path gameDir, Listener listener) throws SecurityViolationException {
        this(manifestUri, gameDir, listener, CoreMain.activeKeyset(),
                CoreMain.activeContext() != null ? CoreMain.activeContext().verifiedKeysRevision() : 0L,
                CoreMain.activeContext() != null ? CoreMain.activeContext().verifiedClientRevision() : 0L);
    }

    public Sync(URI manifestUri, Path gameDir, Listener listener, List<SignedPayload.TrustedKey> trustedKeys) {
        this(manifestUri, gameDir, listener, new SignedPayload.Keyset(trustedKeys, 1, 1, 1), 0L, 0L);
    }

    public Sync(URI manifestUri, Path gameDir, Listener listener,
                SignedPayload.Keyset keyset, long verifiedKeysRevision, long verifiedClientRevision) {
        this.manifestUri = manifestUri;
        this.baseUri = manifestUri;
        this.root = gameDir.toAbsolutePath().normalize();
        this.listener = listener != null ? listener : new Listener() {};
        this.keyset = keyset;
        this.verifiedKeysRevision = verifiedKeysRevision;
        this.verifiedClientRevision = verifiedClientRevision;
    }

    public Result run() throws IOException, InterruptedException {
        checkTransportSecurity(manifestUri, true);
        Path lockFile = stateFile().resolveSibling("lock");
        assertNoSymlinkUnderRoot(root, stateFile());
        assertNoSymlinkUnderRoot(root, lockFile);
        Files.createDirectories(stateFile().getParent());
        assertNoSymlinkUnderRoot(root, stateFile());
        assertNoSymlinkUnderRoot(root, lockFile);
        // two launches at once would undo each other's half-finished update
        try (FileChannel channel = FileChannel.open(lockFile,
                StandardOpenOption.CREATE, StandardOpenOption.WRITE)) {
            lock(channel);
            new Update(root, stateFile()).recover();
            return sync();
        }
    }

    /** Waits for another packsync on this folder. Closing the channel, or dying, releases the lock. */
    private void lock(FileChannel channel) throws IOException {
        try {
            if (channel.tryLock() != null) return;
            listener.status("Waiting for another sync...");
            Log.info("Waiting for another packsync to finish with " + root);
            channel.lock();
        } catch (OverlappingFileLockException e) {
            throw new IOException("This folder is already being synced", e);
        } catch (IOException e) {
            Log.warn("Could not lock " + root + ": " + e.getMessage()); // a file system without locks
        }
    }

    private Result sync() throws IOException, InterruptedException {
        Result result = new Result();
        boolean allowFile = "file".equalsIgnoreCase(manifestUri.getScheme());

        listener.status("Fetching manifest...");
        Log.info("Fetching manifest " + manifestUri);
        Http.Document doc = Http.fetch(manifestUri, Http.MAX_JSON, MANIFEST_SECONDS, allowFile, null);
        baseUri = doc.uri();
        checkTransportSecurity(baseUri, allowFile);

        String rawEnvelope;
        try {
            rawEnvelope = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(doc.body())).toString();
        } catch (CharacterCodingException e) {
            throw new IOException("Invalid manifest: it is not valid UTF-8 text", e);
        }

        listener.status("Verifying manifest signature...");
        SignedPayload.Verified verified = SignedPayload.verifyAndParseObject(
                rawEnvelope, SignedPayload.CTX_MANIFEST, keyset, "pack");
        Map<String, Object> manifest = verified.object;
        String pack = requireString(manifest, "pack", "manifest");
        String variant = requireString(manifest, "variant", "manifest");
        if (!isValidPackName(pack) || !isValidVariantName(variant)) {
            throw new SecurityViolationException("Invalid pack/variant scope in manifest: " + pack + "/" + variant);
        }
        verifyUrlScope(manifestUri, pack, variant);

        // Verify per-pack key scoping from operational keyset
        int scopedSigners = 0;
        for (String kid : verified.verifiedKeyIds) {
            SignedPayload.TrustedKey tk = keyset.findById(kid);
            if (tk != null && tk.allowsPack(pack)) scopedSigners++;
        }
        if (scopedSigners < keyset.packThreshold) {
            throw new SecurityViolationException(
                    "Manifest for pack '" + pack + "' was not signed by enough keys authorized for this pack ("
                            + scopedSigners + " < " + keyset.packThreshold + ")");
        }

        // Freeze-defense pinning: optional min_keys_revision and min_client_revision
        Object minKeysObj = manifest.get("min_keys_revision");
        if (minKeysObj != null) {
            if (!(minKeysObj instanceof Long mkr) || mkr < 1L) {
                throw new SecurityViolationException("Invalid min_keys_revision in manifest: " + minKeysObj);
            }
            if (verifiedKeysRevision < mkr) {
                throw new SecurityViolationException(
                        "Freeze defense: manifest requires operational keyset revision >= " + mkr
                                + ", but client only verified revision " + verifiedKeysRevision);
            }
        }
        Object minClientObj = manifest.get("min_client_revision");
        if (minClientObj != null) {
            if (!(minClientObj instanceof Long mcr) || mcr < 1L) {
                throw new SecurityViolationException("Invalid min_client_revision in manifest: " + minClientObj);
            }
            if (verifiedClientRevision < mcr) {
                throw new SecurityViolationException(
                        "Freeze defense: manifest requires client core revision >= " + mcr
                                + ", but client only verified revision " + verifiedClientRevision);
            }
        }

        String scopeKey = pack + "/" + variant;
        Log.info("Verified manifest " + scopeKey + " rev " + verified.revision
                + " (Ed25519+ML-DSA-87 key " + verified.keyId + ")");

        // validate everything before touching any file
        List<Entry> entries = parseEntries(manifest);
        List<String> clean = parseClean(manifest);
        if (entries.isEmpty() && !clean.isEmpty())
            throw new IOException("Invalid manifest: \"files\" is empty but \"clean\" is set, "
                    + "which would delete every jar in " + clean);

        LocalState state = loadState();
        long prevRev = state.revisions.getOrDefault(scopeKey, 0L);
        if (verified.revision < prevRev) {
            throw new SecurityViolationException(
                    "Rollback detected for " + scopeKey + ": server offered revision " + verified.revision
                            + ", but this installation already verified revision " + prevRev);
        }

        Map<String, Map<String, Object>> oldState = state.files;
        Map<String, Map<String, Object>> newState = new ConcurrentHashMap<>();

        // 0. resolve effective enabled/.disabled targets, preserving user choices on optional entries
        resolveTargets(entries, oldState);

        // 1. find what is missing or outdated
        listener.status("Checking files...");
        List<Entry> todo = new ArrayList<>();
        int checked = 0;
        for (Entry e : entries) {
            listener.progress(checked++, entries.size());
            if (isUpToDate(e, oldState.get(e.path), newState)) result.upToDate++;
            else todo.add(e);
        }

        // 2. download everything into the staging folder; the game's files are not touched yet
        if (!todo.isEmpty()) {
            Log.info(todo.size() + " file(s) to download");
            AtomicInteger done = new AtomicInteger();
            AtomicReference<SecurityViolationException> fatalSecurity = new AtomicReference<>();
            listener.progress(0, todo.size());
            ExecutorService pool = Executors.newFixedThreadPool(Math.min(THREADS, todo.size()), r -> {
                Thread t = new Thread(r, "packsync-download");
                t.setDaemon(true);
                return t;
            });
            for (Entry e : todo) {
                pool.submit(() -> {
                    if (fatalSecurity.get() != null) return;
                    listener.status("Downloading " + fileName(e.path));
                    String err;
                    try {
                        err = download(e);
                    } catch (SecurityViolationException sec) {
                        fatalSecurity.compareAndSet(null, sec);
                        return;
                    } catch (RuntimeException | Error ex) {
                        err = ex.toString(); // otherwise the pool would swallow it and the sync would look fine
                    }
                    synchronized (result) {
                        if (err != null) result.failures.add(e.path + ": " + err);
                    }
                    listener.progress(done.incrementAndGet(), todo.size());
                });
            }
            pool.shutdown();
            if (!pool.awaitTermination(1, TimeUnit.HOURS)) {
                pool.shutdownNow();
                throw new IOException("Downloads timed out");
            }
            if (fatalSecurity.get() != null) {
                throw fatalSecurity.get();
            }
        }

        if (!result.failures.isEmpty()) return failed(result);

        // 3. every download is verified: work out what has to go
        Map<String, Entry> listed = new HashMap<>();
        Set<Path> listedPaths = new HashSet<>();
        for (Entry e : entries) {
            listed.put(e.targetRelPath().toLowerCase(Locale.ROOT), e);
            listedPaths.add(e.target);
        }
        Set<Path> remove = new LinkedHashSet<>();
        // remove inactive enabled/.disabled sibling files for current manifest entries
        for (Entry e : entries) {
            Path inactive = null;
            if (e.disabled) {
                inactive = e.targetDisabled ? e.enabledTarget : e.disabledTarget;
            } else {
                Map<String, Object> prev = oldState.get(e.path);
                if (prev != null && (Boolean.TRUE.equals(prev.get("disabled"))
                        || Boolean.TRUE.equals(prev.get("manifestDisabled")))) {
                    inactive = safeDisabledSibling(e.path);
                }
            }
            if (inactive != null) {
                String inactiveRel = e.targetDisabled ? e.path : (e.path + DISABLED_SUFFIX);
                maybeQueueRemoval(inactiveRel, inactive, listed, listedPaths, remove);
            }
        }
        for (Map.Entry<String, Map<String, Object>> oldEntry : oldState.entrySet()) {
            String old = oldEntry.getKey();
            Map<String, Object> oldMeta = oldEntry.getValue();
            try {
                maybeQueueRemoval(old, resolveSafe(old), listed, listedPaths, remove);
            } catch (SecurityViolationException ex) {
                throw ex;
            } catch (IOException | IllegalArgumentException ex) {
                Log.warn("Could not remove " + old + ": " + ex.getMessage());
            }
            if (oldMeta != null && (Boolean.TRUE.equals(oldMeta.get("disabled"))
                    || Boolean.TRUE.equals(oldMeta.get("manifestDisabled")))) {
                Path oldDis = safeDisabledSibling(old);
                if (oldDis != null) {
                    try {
                        maybeQueueRemoval(old + DISABLED_SUFFIX, oldDis, listed, listedPaths, remove);
                    } catch (SecurityViolationException ex) {
                        throw ex;
                    } catch (IOException | IllegalArgumentException ex) {
                        Log.warn("Could not remove " + old + DISABLED_SUFFIX + ": " + ex.getMessage());
                    }
                }
            }
        }
        // optional strict folders: drop any jar not in the manifest
        for (String d : clean) findUnlisted(d, listedPaths, remove);

        // 4. replace and delete, all or nothing
        listener.status("Installing files...");
        state.revisions.put(scopeKey, Math.max(prevRev, verified.revision));
        if (todo.isEmpty() && remove.isEmpty()) {
            saveState(newState, state.revisions);
        } else {
            List<Update.Install> installs = new ArrayList<>();
            for (Entry e : todo) installs.add(new Update.Install(e.target, staged(e), e.sha256));
            Update update = new Update(root, stateFile());
            try {
                result.failures.addAll(update.plan(installs, remove));
                if (!result.failures.isEmpty()) return failed(result);
                update.apply(() -> {
                    for (Entry e : todo)
                        newState.put(e.path, stateEntry(e.sha256, Files.size(e.target),
                                Files.getLastModifiedTime(e.target).toMillis(), e.targetDisabled, e.disabled));
                    saveState(newState, state.revisions);
                });
            } catch (SecurityViolationException ex) {
                throw ex;
            } catch (IOException ex) {
                result.failures.add("could not apply the update: " + ex);
                return failed(result);
            }
            result.downloaded = todo.size();
            result.removed = remove.size();
            for (Path p : remove) Log.info("Removed " + root.relativize(p) + " (not in the manifest)");
        }
        clearStaging();
        listener.progress(1, 1);
        Log.info("Sync finished: " + result);
        return result;
    }

    /** The game's files and the state file still are those of the last successful sync. */
    private static Result failed(Result result) {
        Log.warn("Update not applied, the previous files were kept: " + result);
        for (String f : result.failures) Log.warn("FAILED " + f);
        return result;
    }

    // ------------------------------------------------------------------ validation & transport

    /** Throws if the client would reject this manifest's files/clean sections. */
    static void validate(Map<String, Object> manifest, URI manifestUri) throws IOException {
        Sync s = new Sync(manifestUri, Path.of(""), null, List.of());
        if (s.parseEntries(manifest).isEmpty() && !s.parseClean(manifest).isEmpty())
            throw new IOException("Invalid manifest: \"files\" is empty but \"clean\" is set");
    }

    static byte[] readBounded(InputStream in, int maxBytes, String what) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[16 * 1024];
        int total = 0;
        int n;
        while ((n = in.read(buf)) > 0) {
            total += n;
            if (total > maxBytes) {
                throw new SecurityViolationException(what + " exceeds maximum allowed size (" + maxBytes + " bytes)");
            }
            out.write(buf, 0, n);
        }
        return out.toByteArray();
    }

    static void verifyUrlScope(URI manifestUri, String pack, String variant) throws SecurityViolationException {
        String scheme = manifestUri.getScheme() == null ? "" : manifestUri.getScheme().toLowerCase(Locale.ROOT);
        String path = manifestUri.getPath();
        if (path == null) {
            throw new SecurityViolationException("Manifest URL has no path: " + manifestUri);
        }
        Matcher m = MANIFEST_URL_SCOPE_RE.matcher(path);
        if (m.matches()) {
            String urlPack = m.group(1);
            String urlVariant = m.group(2);
            if (!pack.equals(urlPack) || !variant.equals(urlVariant)) {
                throw new SecurityViolationException(
                        "Manifest scope mismatch: URL requested " + urlPack + "/" + urlVariant
                                + ", but signed manifest is for " + pack + "/" + variant);
            }
        } else if (!scheme.equals("file")) {
            throw new SecurityViolationException(
                    "Manifest URL does not match required /packs/<pack>/<variant>/manifest.json scope path: " + manifestUri);
        }
    }

    static boolean isLiteralLoopbackHost(String host) {
        if (host == null) return false;
        String h = host.toLowerCase(Locale.ROOT);
        return h.equals("localhost") || h.equals("127.0.0.1") || h.equals("::1") || h.equals("[::1]");
    }

    static void checkTransportSecurity(URI uri, boolean allowFileScheme) throws SecurityViolationException {
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (scheme.equals("https")) {
            if (uri.getHost() == null || uri.getHost().isBlank()) {
                throw new SecurityViolationException("URL is missing host: " + uri);
            }
            return;
        }
        if (scheme.equals("file") && allowFileScheme) {
            return;
        }
        if (scheme.equals("http") && uri.getHost() != null) {
            if (Boolean.getBoolean("packsync.insecureDev") || isLiteralLoopbackHost(uri.getHost())) return;
        }
        throw new SecurityViolationException(
                "Refusing insecure URL (https:// required in production; localhost/127.0.0.1/[::1] or -Dpacksync.insecureDev=true for dev): "
                        + uri);
    }

    private List<Entry> parseEntries(Map<String, Object> manifest) throws IOException {
        Object files = manifest.get("files");
        if (!(files instanceof List)) throw new IOException("Invalid manifest: missing \"files\" array");
        Set<String> unknown = new TreeSet<>();
        addUnknownKeys(manifest, MANIFEST_KEYS, unknown);
        List<Entry> out = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        int index = 0;
        for (Object o : (List<?>) files) {
            String where = "files[" + index++ + "]";
            if (!(o instanceof Map)) throw new IOException("Invalid manifest: " + where + " is not an object");
            Map<?, ?> m = (Map<?, ?>) o;
            addUnknownKeys(m, FILE_KEYS, unknown);
            Entry e = new Entry();
            e.path = requireString(m, "path", where);
            e.sha256 = requireString(m, "sha256", where + " (" + e.path + ")").toLowerCase(Locale.ROOT);
            if (!e.sha256.matches("[0-9a-f]{64}"))
                throw new IOException("Invalid manifest: bad sha256 for " + e.path);
            Object szObj = m.get("size");
            if (!(szObj instanceof Long sn) || sn < 0L)
                throw new IOException("Invalid manifest: missing or invalid \"size\" for " + e.path);
            e.size = sn;
            Object disObj = m.get("disabled");
            if (disObj != null) {
                if (!(disObj instanceof Boolean b)) {
                    throw new IOException("Invalid manifest: \"disabled\" for " + e.path + " must be a boolean");
                }
                e.disabled = b;
            }
            try {
                e.enabledTarget = resolveSafe(e.path);
            } catch (IllegalArgumentException ex) {
                throw new SecurityViolationException("Invalid manifest: " + ex.getMessage(), ex);
            }
            assertNotSelfJar(e.enabledTarget);
            e.target = e.enabledTarget;
            if (!seen.add(e.path.toLowerCase(Locale.ROOT)))
                throw new IOException("Invalid manifest: duplicate path " + e.path);
            if (e.disabled) {
                if (e.path.toLowerCase(Locale.ROOT).endsWith(DISABLED_SUFFIX)) {
                    throw new IOException("Invalid manifest: disabled entry must not already end with .disabled: " + e.path);
                }
                String disRel = e.path + DISABLED_SUFFIX;
                try {
                    e.disabledTarget = resolveSafe(disRel);
                } catch (IllegalArgumentException ex) {
                    throw new SecurityViolationException("Invalid manifest: " + ex.getMessage(), ex);
                }
                assertNotSelfJar(e.disabledTarget);
                if (!seen.add(disRel.toLowerCase(Locale.ROOT))) {
                    throw new IOException("Invalid manifest: disabled path collides with another entry: " + disRel);
                }
            }
            try {
                String url = m.get("url") != null ? requireString(m, "url", where + " (" + e.path + ")") : null;
                e.url = url != null
                        ? baseUri.resolve(new URI(url))
                        : baseUri.resolve("./" + new URI(null, null, e.path, null).getRawPath());
            } catch (URISyntaxException ex) {
                throw new IOException("Invalid manifest: bad url for " + e.path + ": " + ex.getMessage());
            }
            checkTransportSecurity(e.url, "file".equalsIgnoreCase(manifestUri.getScheme()));
            if ("https".equalsIgnoreCase(manifestUri.getScheme())
                    && !Boolean.getBoolean("packsync.insecureDev")
                    && !"https".equalsIgnoreCase(e.url.getScheme())) {
                throw new SecurityViolationException(
                        "Refusing non-HTTPS file URL inside HTTPS manifest: " + e.url);
            }
            out.add(e);
        }
        for (Entry e : out) {
            checkPrefixCollision(e.path, seen);
            if (e.disabled) checkPrefixCollision(e.path + DISABLED_SUFFIX, seen);
        }
        if (!unknown.isEmpty()) Log.warn("Ignoring unknown manifest keys (misspelled?): " + String.join(", ", unknown));
        return out;
    }

    private List<String> parseClean(Map<String, Object> manifest) throws IOException {
        Object clean = manifest.get("clean");
        List<String> out = new ArrayList<>();
        if (clean == null) return out;
        if (!(clean instanceof List)) throw new IOException("Invalid manifest: \"clean\" must be an array of folders");
        for (Object d : (List<?>) clean) {
            if (!(d instanceof String s)) throw new IOException("Invalid manifest: \"clean\" must only contain strings");
            try {
                resolveSafe(s);
            } catch (IllegalArgumentException ex) {
                throw new SecurityViolationException("Invalid manifest clean folder '" + s + "': " + ex.getMessage(), ex);
            }
            out.add(s);
        }
        return out;
    }

    private static String requireString(Map<?, ?> m, String key, String where) throws IOException {
        Object v = m.get(key);
        if (v == null) throw new IOException("Invalid manifest: " + where + " is missing \"" + key + "\"");
        if (!(v instanceof String) || ((String) v).isBlank())
            throw new IOException("Invalid manifest: " + where + ": \"" + key + "\" must be a non-empty string");
        return (String) v;
    }

    private static void addUnknownKeys(Map<?, ?> m, Set<String> known, Set<String> unknown) {
        for (Object k : m.keySet()) {
            if (!known.contains(k)) unknown.add("\"" + k + "\"");
        }
    }

    private static void checkPrefixCollision(String relPath, Set<String> seen) throws IOException {
        String p = relPath.toLowerCase(Locale.ROOT);
        for (int i = p.lastIndexOf('/'); i > 0; i = p.lastIndexOf('/', i - 1)) {
            if (seen.contains(p.substring(0, i))) {
                throw new IOException("Invalid manifest: " + relPath.substring(0, i) + " is both a file and a folder");
            }
        }
    }

    /** Normalized `(dir, stem, ext)` key for matching versioned mod replacements (e.g. iris-1.7.0.jar -> iris-1.7.5.jar). */
    static String normalizedStemKey(String relPath) {
        String s = relPath == null ? "" : relPath;
        int slash = s.lastIndexOf('/');
        String dir = slash >= 0 ? s.substring(0, slash + 1).toLowerCase(Locale.ROOT) : "";
        String name = slash >= 0 ? s.substring(slash + 1) : s;
        int dot = name.lastIndexOf('.');
        String base = dot > 0 ? name.substring(0, dot) : name;
        String ext = dot > 0 ? name.substring(dot).toLowerCase(Locale.ROOT) : "";
        String stem = MOD_STEM_SUFFIX_RE.matcher(base.toLowerCase(Locale.ROOT)).replaceFirst("");
        stem = stem.replaceAll("[-_+.\\s]+$", "");
        if (stem.isEmpty()) stem = base.toLowerCase(Locale.ROOT);
        return dir + "\0" + stem + "\0" + ext;
    }

    private Path safeDisabledSibling(String relPath) {
        if (relPath == null || relPath.toLowerCase(Locale.ROOT).endsWith(DISABLED_SUFFIX)) return null;
        try {
            return resolveSafe(relPath + DISABLED_SUFFIX);
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }

    private void maybeQueueRemoval(String relPath, Path p, Map<String, Entry> listed,
                                   Set<Path> listedPaths, Set<Path> remove) throws IOException {
        if (listedPaths.contains(p) || !Files.exists(p, LinkOption.NOFOLLOW_LINKS)) return;
        assertNotSelfJar(p);
        assertNoSymlinkUnderRoot(root, p);
        if (Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS)) return;
        Entry e = listed.get(relPath.toLowerCase(Locale.ROOT));
        if (e != null && Files.exists(e.target, LinkOption.NOFOLLOW_LINKS) && Files.isSameFile(p, e.target)) return;
        remove.add(p);
    }

    /**
     * Resolves each entry's effective on-disk target (`<path>` vs `<path>.disabled`), respecting
     * user toggles on optional (`disabled: true`) entries across launches and mod version updates.
     */
    private void resolveTargets(List<Entry> entries, Map<String, Map<String, Object>> oldState) throws IOException {
        Map<String, String> oldPathByLower = new HashMap<>();
        for (String oldPath : oldState.keySet()) {
            oldPathByLower.putIfAbsent(oldPath.toLowerCase(Locale.ROOT), oldPath);
        }
        Set<String> newPathsLower = new HashSet<>();
        Map<String, Integer> addedOptionalStemCount = new HashMap<>();
        for (Entry e : entries) {
            String lower = e.path.toLowerCase(Locale.ROOT);
            newPathsLower.add(lower);
            if (e.disabled && !oldState.containsKey(e.path) && !oldPathByLower.containsKey(lower)) {
                String sk = normalizedStemKey(e.path);
                addedOptionalStemCount.merge(sk, 1, Integer::sum);
            }
        }

        // Detect live user-enabled optional mods being replaced by a new versioned filename
        Map<String, Integer> removedOptionalStemCount = new HashMap<>();
        Map<String, Boolean> removedOptionalUserEnabled = new HashMap<>();
        for (Map.Entry<String, Map<String, Object>> oe : oldState.entrySet()) {
            String oldPath = oe.getKey();
            Map<String, Object> oldMeta = oe.getValue();
            if (oldMeta == null || !Boolean.TRUE.equals(oldMeta.get("manifestDisabled"))) continue;
            if (newPathsLower.contains(oldPath.toLowerCase(Locale.ROOT))) continue;
            Path oldEnabled;
            Path oldDisabled;
            try {
                oldEnabled = resolveSafe(oldPath);
                oldDisabled = safeDisabledSibling(oldPath);
            } catch (IllegalArgumentException ex) {
                continue;
            }
            if (oldDisabled == null) continue;
            assertNoSymlinkUnderRoot(root, oldEnabled);
            assertNoSymlinkUnderRoot(root, oldDisabled);
            boolean enExists = Files.isRegularFile(oldEnabled, LinkOption.NOFOLLOW_LINKS);
            boolean disExists = Files.isRegularFile(oldDisabled, LinkOption.NOFOLLOW_LINKS);
            boolean wasDis = Boolean.TRUE.equals(oldMeta.get("disabled"));
            boolean liveEnabled = (enExists && !disExists) || (enExists && disExists && !wasDis);
            String sk = normalizedStemKey(oldPath);
            removedOptionalStemCount.merge(sk, 1, Integer::sum);
            if (liveEnabled) {
                removedOptionalUserEnabled.put(sk, Boolean.TRUE);
            }
        }

        for (Entry e : entries) {
            if (!e.disabled) {
                e.targetDisabled = false;
                e.target = e.enabledTarget;
                continue;
            }
            assertNoSymlinkUnderRoot(root, e.enabledTarget);
            assertNoSymlinkUnderRoot(root, e.disabledTarget);
            boolean enExists = Files.isRegularFile(e.enabledTarget, LinkOption.NOFOLLOW_LINKS);
            boolean disExists = Files.isRegularFile(e.disabledTarget, LinkOption.NOFOLLOW_LINKS);
            String oldKey = oldState.containsKey(e.path)
                    ? e.path
                    : oldPathByLower.get(e.path.toLowerCase(Locale.ROOT));
            Map<String, Object> oldMeta = oldKey != null ? oldState.get(oldKey) : null;
            boolean wasOptional = oldMeta != null && Boolean.TRUE.equals(oldMeta.get("manifestDisabled"));
            boolean wasDis = oldMeta == null || Boolean.TRUE.equals(oldMeta.get("disabled"));

            if (wasOptional) {
                if (!enExists && !disExists && oldKey != null && !oldKey.equals(e.path)) {
                    try {
                        Path oldEn = resolveSafe(oldKey);
                        Path oldDis = safeDisabledSibling(oldKey);
                        assertNoSymlinkUnderRoot(root, oldEn);
                        if (oldDis != null) assertNoSymlinkUnderRoot(root, oldDis);
                        enExists = Files.isRegularFile(oldEn, LinkOption.NOFOLLOW_LINKS);
                        disExists = oldDis != null && Files.isRegularFile(oldDis, LinkOption.NOFOLLOW_LINKS);
                    } catch (IllegalArgumentException ignored) {
                        // ignore malformed legacy state key
                    }
                }
                if (enExists && !disExists) {
                    e.targetDisabled = false;
                } else if (disExists && !enExists) {
                    e.targetDisabled = true;
                } else if (enExists && disExists) {
                    e.targetDisabled = wasDis;
                } else {
                    e.targetDisabled = true;
                }
            } else if (oldMeta == null) {
                String sk = normalizedStemKey(e.path);
                if (Boolean.TRUE.equals(removedOptionalUserEnabled.get(sk))
                        && removedOptionalStemCount.getOrDefault(sk, 0) == 1
                        && addedOptionalStemCount.getOrDefault(sk, 0) == 1) {
                    e.targetDisabled = false;
                    Log.info("Preserving enabled choice for updated optional mod " + e.path);
                } else {
                    e.targetDisabled = true;
                }
            } else {
                // Previously installed as a required/enabled entry; now disabled by default in manifest
                e.targetDisabled = true;
            }
            e.target = e.targetDisabled ? e.disabledTarget : e.enabledTarget;
        }
    }

    private boolean isUpToDate(Entry e, Map<String, Object> cached, Map<String, Map<String, Object>> newState)
            throws SecurityViolationException {
        try {
            assertNoSymlinkUnderRoot(root, e.target);
            if (!Files.isRegularFile(e.target, LinkOption.NOFOLLOW_LINKS)) return false;
            long size = Files.size(e.target);
            if (size != e.size) return false;
            long mtime = Files.getLastModifiedTime(e.target).toMillis();
            if (cached != null && e.sha256.equals(cached.get("sha256"))
                    && Long.valueOf(size).equals(cached.get("size"))
                    && Long.valueOf(mtime).equals(cached.get("mtime"))
                    && e.targetDisabled == Boolean.TRUE.equals(cached.get("disabled"))
                    && e.disabled == Boolean.TRUE.equals(cached.get("manifestDisabled"))) {
                newState.put(e.path, cached);
                return true;
            }
            if (sha256(e.target).equals(e.sha256)) {
                newState.put(e.path, stateEntry(e.sha256, size, mtime, e.targetDisabled, e.disabled));
                return true;
            }
        } catch (SecurityViolationException ex) {
            throw ex;
        } catch (IOException ex) {
            Log.warn("Could not check " + e.targetRelPath() + ": " + ex.getMessage());
        }
        return false;
    }

    /** Copies an already-present sibling (`<path>` <-> `<path>.disabled`) into staging if its SHA-256 matches. */
    private boolean tryStageFromLocalSibling(Entry e, Path staged, Path part) throws IOException {
        Path sibling = e.targetDisabled
                ? e.enabledTarget
                : (e.disabledTarget != null ? e.disabledTarget : safeDisabledSibling(e.path));
        if (sibling == null) return false;
        assertNoSymlinkUnderRoot(root, sibling);
        if (!Files.isRegularFile(sibling, LinkOption.NOFOLLOW_LINKS)) return false;
        if (Files.size(sibling) != e.size) return false;
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            long written = 0L;
            try (InputStream in = Files.newInputStream(sibling);
                 FileChannel ch = FileChannel.open(part,
                         StandardOpenOption.CREATE, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
                byte[] buf = new byte[64 * 1024];
                int n;
                while ((n = in.read(buf)) > 0) {
                    written += n;
                    if (written > e.size) {
                        Files.deleteIfExists(part);
                        return false;
                    }
                    md.update(buf, 0, n);
                    ByteBuffer bb = ByteBuffer.wrap(buf, 0, n);
                    while (bb.hasRemaining()) ch.write(bb);
                }
                ch.force(true);
            }
            String got = HexFormat.of().formatHex(md.digest());
            if (written == e.size && got.equals(e.sha256)) {
                Update.move(part, staged);
                Log.info("Reused local file for " + e.targetRelPath());
                return true;
            }
            Files.deleteIfExists(part);
            return false;
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException(ex);
        }
    }

    /** Downloads into staging with strict size enforcement + fsync + SHA-256 verification. */
    private String download(Entry e) throws SecurityViolationException {
        Path staged = staged(e);
        Path part = staged.resolveSibling(staged.getFileName() + ".part");
        boolean allowFile = "file".equalsIgnoreCase(manifestUri.getScheme());
        String last = "unknown error";
        for (int attempt = 1; attempt <= ATTEMPTS; attempt++) {
            try {
                assertNoSymlinkUnderRoot(root, staged);
                assertNoSymlinkUnderRoot(root, part);
                Files.createDirectories(staged.getParent());
                assertNoSymlinkUnderRoot(root, staged);
                assertNoSymlinkUnderRoot(root, part);
                if (Files.isRegularFile(staged, LinkOption.NOFOLLOW_LINKS)
                        && Files.size(staged) == e.size && sha256(staged).equals(e.sha256)) {
                    return null;
                }
                if (tryStageFromLocalSibling(e, staged, part)) {
                    return null;
                }
                MessageDigest md = MessageDigest.getInstance("SHA-256");
                try (Http.Limited in = Http.open(e.url, e.size, FILE_SECONDS, allowFile, null)) {
                    if (in.contentLength.isPresent() && in.contentLength.getAsLong() != e.size) {
                        throw new IOException("Content-Length mismatch (expected " + e.size
                                + ", server sent " + in.contentLength.getAsLong() + ")");
                    }
                    long written = 0L;
                    try (FileChannel ch = FileChannel.open(part,
                            StandardOpenOption.CREATE, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
                        byte[] buf = new byte[64 * 1024];
                        int n;
                        while ((n = in.read(buf)) > 0) {
                            written += n;
                            if (written > e.size) {
                                throw new IOException("Download exceeded declared manifest size (" + e.size + " bytes)");
                            }
                            md.update(buf, 0, n);
                            ByteBuffer bb = ByteBuffer.wrap(buf, 0, n);
                            while (bb.hasRemaining()) ch.write(bb);
                        }
                        ch.force(true);
                    }
                    if (written != e.size) {
                        throw new IOException("Size mismatch (expected " + e.size + " bytes, got " + written + ")");
                    }
                }
                String got = HexFormat.of().formatHex(md.digest());
                if (!got.equals(e.sha256)) {
                    throw new IOException("SHA-256 mismatch (expected " + e.sha256 + ", got " + got + ")");
                }
                Update.move(part, staged);
                Log.info("Downloaded " + e.targetRelPath());
                return null;
            } catch (SecurityViolationException ex) {
                try { Files.deleteIfExists(part); } catch (IOException ignored) { }
                throw ex;
            } catch (IOException ex) {
                last = ex.getMessage() != null ? ex.getMessage() : ex.toString();
                Log.warn("Attempt " + attempt + "/" + ATTEMPTS + " failed for " + e.path + ": " + last);
                try { Files.deleteIfExists(part); } catch (IOException ignored) { }
                try { Thread.sleep(1000L * attempt); } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    return "interrupted";
                }
            } catch (NoSuchAlgorithmException ex) {
                throw new IllegalStateException(ex);
            }
        }
        return last;
    }

    static void moveWithRetry(Path from, Path to) throws IOException {
        Update.move(from, to);
    }

    private Path stagingDir() {
        return root.resolve(STATE_DIR).resolve("downloads");
    }

    private Path staged(Entry e) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] d = md.digest(e.path.getBytes(StandardCharsets.UTF_8));
            String tag = HexFormat.of().formatHex(d, 0, 8);
            return stagingDir().resolve(e.sha256 + "-" + tag);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException(ex);
        }
    }

    private void clearStaging() {
        Path dir = stagingDir();
        if (!Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) return;
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(dir)) {
            for (Path p : ds) Files.deleteIfExists(p);
        } catch (IOException ex) {
            Log.warn("Could not empty " + dir + ": " + ex.getMessage());
            return;
        }
        try { Files.deleteIfExists(dir); } catch (IOException ignored) { }
    }

    /** Adds the jars in a strict folder that are not in the manifest to {@code remove}. */
    private void findUnlisted(String dir, Set<Path> keep, Set<Path> remove) throws SecurityViolationException {
        Path d;
        try {
            d = resolveSafe(dir);
        } catch (IllegalArgumentException ex) {
            Log.warn("Ignoring clean dir " + dir + ": " + ex.getMessage());
            return;
        }
        try {
            assertNoSymlinkUnderRoot(root, d);
        } catch (SecurityViolationException ex) {
            throw ex;
        } catch (IOException ex) {
            Log.warn("Refusing to clean unsafe dir " + dir + ": " + ex.getMessage());
            return;
        }
        if (!Files.isDirectory(d, LinkOption.NOFOLLOW_LINKS)) return;
        Set<String> keepLower = new HashSet<>();
        for (Path kp : keep) keepLower.add(kp.toAbsolutePath().normalize().toString().toLowerCase(Locale.ROOT));
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(d)) {
            for (Path p : ds) {
                String name = p.getFileName().toString().toLowerCase(Locale.ROOT);
                if (Files.isSymbolicLink(p) || !Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS) || !name.endsWith(".jar")) continue;
                if (isSelfJar(p)) continue;
                Path norm = p.toAbsolutePath().normalize();
                if (!keep.contains(norm) && !keepLower.contains(norm.toString().toLowerCase(Locale.ROOT))) {
                    remove.add(norm);
                }
            }
        } catch (IOException | DirectoryIteratorException ex) {
            Log.warn("Could not clean " + dir + ": " + ex.getMessage());
        }
    }

    // ---------------------------------------------------------------- helpers

    /** Returns true if {@code target} points to the running packsync agent jar itself. */
    private static boolean isSelfJar(Path target) {
        Path norm = target.toAbsolutePath().normalize();
        Path bootSelf = CoreMain.activeSelfJar();
        if (bootSelf != null && norm.equals(bootSelf.toAbsolutePath().normalize())) return true;
        Path self = Installer.selfJar();
        return self != null && norm.equals(self.toAbsolutePath().normalize());
    }

    /** Refuses to overwrite or delete the running packsync agent jar itself. */
    static void assertNotSelfJar(Path target) throws SecurityViolationException {
        if (isSelfJar(target)) {
            throw new SecurityViolationException(
                    "Refusing to overwrite or delete the running packsync agent jar: " + target);
        }
    }

    /** Verifies no path component strictly under {@code base} (up to and including {@code target}) is a symlink. */
    static void assertNoSymlinkUnderRoot(Path base, Path target) throws IOException {
        Path normBase = base.toAbsolutePath().normalize();
        Path normTarget = target.toAbsolutePath().normalize();
        if (!normTarget.startsWith(normBase) || normTarget.equals(normBase)) {
            throw new IOException("Path escapes game directory: " + target);
        }
        Path realBase = Files.exists(normBase) ? normBase.toRealPath() : null;
        Path rel = normBase.relativize(normTarget);
        Path cur = normBase;
        for (Path part : rel) {
            cur = cur.resolve(part);
            if (Files.isSymbolicLink(cur)) {
                throw new SecurityViolationException("Refusing to traverse or overwrite symbolic link inside game directory: " + cur);
            }
            if (Files.exists(cur, LinkOption.NOFOLLOW_LINKS)) {
                BasicFileAttributes attrs = Files.readAttributes(
                        cur, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                if (attrs.isSymbolicLink() || attrs.isOther()) {
                    throw new SecurityViolationException(
                            "Refusing to traverse or overwrite symbolic link / reparse point inside game directory: " + cur);
                }
                if (realBase != null && !cur.toRealPath().startsWith(realBase)) {
                    throw new SecurityViolationException("Path resolves outside game directory: " + cur);
                }
            }
        }
    }

    /** Validates a relative POSIX path against POSIX + Windows safety rules and resolves it inside {@code base}. */
    static Path resolveSafeUnder(Path base, String rel) {
        if (rel == null || rel.isEmpty() || rel.startsWith("/") || rel.contains("\\") || rel.contains(":"))
            throw new IllegalArgumentException("unsafe path '" + rel + "'");
        String[] segs = rel.split("/", -1);
        if (segs[0].equalsIgnoreCase(STATE_DIR))
            throw new IllegalArgumentException("reserved path '" + rel + "'");
        if (segs.length == 1 && segs[0].equalsIgnoreCase("packsync.jar"))
            throw new IllegalArgumentException("reserved path '" + rel + "'");
        for (String seg : segs) {
            if (seg.isEmpty() || seg.equals(".") || seg.equals(".."))
                throw new IllegalArgumentException("unsafe path '" + rel + "'");
            if (seg.endsWith(".") || seg.endsWith(" "))
                throw new IllegalArgumentException("Windows-invalid trailing dot/space in '" + rel + "'");
            for (int i = 0; i < seg.length(); i++) {
                char c = seg.charAt(i);
                boolean bidi = c == '\u061C' || c == '\u200E' || c == '\u200F'
                        || (c >= '\u202A' && c <= '\u202E')
                        || (c >= '\u2066' && c <= '\u2069');
                if (Character.isISOControl(c) || bidi || "<>\"|?*".indexOf(c) >= 0)
                    throw new IllegalArgumentException("Disallowed control or Windows-invalid character in '" + rel + "'");
            }
            if (isWindowsReservedName(seg))
                throw new IllegalArgumentException("Windows reserved name in '" + rel + "'");
        }
        Path normBase = base.toAbsolutePath().normalize();
        Path p = normBase.resolve(rel).normalize();
        if (!p.startsWith(normBase) || p.equals(normBase))
            throw new IllegalArgumentException("unsafe path '" + rel + "'");
        return p;
    }

    /** Resolves a manifest path inside the game dir, enforcing POSIX + Windows safety rules. */
    private Path resolveSafe(String rel) {
        return resolveSafeUnder(root, rel);
    }

    public static String sha256(Path file) throws IOException {
        try (InputStream in = Files.newInputStream(file)) {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[64 * 1024];
            int n;
            while ((n = in.read(buf)) > 0) md.update(buf, 0, n);
            return HexFormat.of().formatHex(md.digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static Map<String, Object> stateEntry(
            String sha, long size, long mtime, boolean disabled, boolean manifestDisabled) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("sha256", sha);
        m.put("size", size);
        m.put("mtime", mtime);
        if (disabled) m.put("disabled", true);
        if (manifestDisabled) m.put("manifestDisabled", true);
        return m;
    }

    private static String fileName(String path) {
        int i = path.lastIndexOf('/');
        return i < 0 ? path : path.substring(i + 1);
    }

    private Path stateFile() {
        return root.resolve(STATE_DIR).resolve("state.json");
    }

    @SuppressWarnings("unchecked")
    private LocalState loadState() throws SecurityViolationException {
        LocalState out = new LocalState();
        Path f = stateFile();
        try {
            assertNoSymlinkUnderRoot(root, f);
        } catch (SecurityViolationException ex) {
            throw ex;
        } catch (IOException ex) {
            Log.warn("Ignoring unreadable state file path: " + ex.getMessage());
            return out;
        }
        if (!Files.isRegularFile(f, LinkOption.NOFOLLOW_LINKS)) return out;
        try {
            Map<String, Object> parsed = Json.parseObject(Files.readString(f, StandardCharsets.UTF_8));
            Object files = parsed.get("files");
            if (files instanceof Map) {
                for (Map.Entry<String, Object> e : ((Map<String, Object>) files).entrySet()) {
                    if (e.getValue() instanceof Map) out.files.put(e.getKey(), (Map<String, Object>) e.getValue());
                }
            }
            Object revs = parsed.get("revisions");
            if (revs instanceof Map) {
                for (Map.Entry<String, Object> e : ((Map<String, Object>) revs).entrySet()) {
                    if (e.getValue() instanceof Number n && n.longValue() > 0) {
                        out.revisions.put(e.getKey(), n.longValue());
                    }
                }
            }
        } catch (IOException | IllegalArgumentException e) {
            Log.warn("Ignoring unreadable state file: " + e.getMessage());
        }
        return out;
    }

    /** Only for a completed sync: it records what is installed, not what was attempted. */
    private void saveState(Map<String, Map<String, Object>> files, Map<String, Long> revisions) throws IOException {
        Map<String, Object> rootObj = new LinkedHashMap<>();
        rootObj.put("manifest", manifestUri.toString());
        rootObj.put("revisions", new TreeMap<>(revisions));
        rootObj.put("files", new TreeMap<>(files));
        Path f = stateFile();
        Path tmp = f.resolveSibling("state.json.tmp");
        assertNoSymlinkUnderRoot(root, f);
        assertNoSymlinkUnderRoot(root, tmp);
        Files.createDirectories(f.getParent());
        assertNoSymlinkUnderRoot(root, f);
        assertNoSymlinkUnderRoot(root, tmp);
        byte[] bytes = Json.write(rootObj).getBytes(StandardCharsets.UTF_8);
        try (FileChannel ch = FileChannel.open(tmp,
                StandardOpenOption.CREATE, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
            ByteBuffer bb = ByteBuffer.wrap(bytes);
            while (bb.hasRemaining()) ch.write(bb);
            ch.force(true);
        }
        Update.move(tmp, f);
    }
}
