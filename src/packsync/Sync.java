package packsync;

import java.io.IOException;
import java.io.InputStream;
import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.DirectoryStream;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.OptionalLong;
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
 *   <li>Exact byte {@code size} limit while streaming and SHA-256 hash before installation.</li>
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
        Path target;
    }

    private static final class HttpStream {
        final InputStream body;
        final OptionalLong contentLength;

        HttpStream(InputStream body, OptionalLong contentLength) {
            this.body = body;
            this.contentLength = contentLength;
        }
    }

    private static final class LocalState {
        final Map<String, Map<String, Object>> files = new LinkedHashMap<>();
        final Map<String, Long> revisions = new TreeMap<>();
    }

    private static final int THREADS = 4;
    private static final int ATTEMPTS = 3;
    private static final int MAX_MANIFEST_BYTES = 32 * 1024 * 1024; // 32 MiB cap for signed manifests
    private static final String STATE_DIR = ".packsync";
    private static final Set<String> MANIFEST_KEYS = Set.of(
            "schema", "pack", "variant", "revision", "generated", "expires", "files", "clean");
    private static final Set<String> FILE_KEYS = Set.of("path", "sha256", "size", "url");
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

    private final URI manifestUri;
    private final Path root;
    private final Listener listener;
    private final List<SignedPayload.TrustedKey> trustedKeys;
    private static final int MAX_REDIRECTS = 5;
    private final HttpClient http = HttpClient.newBuilder()
            .followRedirects(HttpClient.Redirect.NEVER)
            .connectTimeout(Duration.ofSeconds(10))
            .build();

    public Sync(URI manifestUri, Path gameDir, Listener listener) throws SecurityViolationException {
        this(manifestUri, gameDir, listener, SignedPayload.loadTrustedKeys());
    }

    public Sync(URI manifestUri, Path gameDir, Listener listener, List<SignedPayload.TrustedKey> trustedKeys) {
        this.manifestUri = manifestUri;
        this.root = gameDir.toAbsolutePath().normalize();
        this.listener = listener != null ? listener : new Listener() {};
        this.trustedKeys = trustedKeys;
    }

    public Result run() throws IOException, InterruptedException {
        Result result = new Result();
        checkTransportSecurity(manifestUri, true);

        listener.status("Fetching manifest...");
        Log.info("Fetching manifest " + manifestUri);
        String rawEnvelope;
        HttpStream hs = open(manifestUri);
        if (hs.contentLength.isPresent() && hs.contentLength.getAsLong() > MAX_MANIFEST_BYTES) {
            hs.body.close();
            throw new SecurityViolationException("Manifest exceeds maximum allowed size (" + MAX_MANIFEST_BYTES + " bytes)");
        }
        try (InputStream in = hs.body) {
            rawEnvelope = new String(readBounded(in, MAX_MANIFEST_BYTES, "manifest"), StandardCharsets.UTF_8);
        }

        listener.status("Verifying manifest signature...");
        SignedPayload.Verified verified = SignedPayload.verifyAndParseObject(
                rawEnvelope, SignedPayload.CTX_MANIFEST, trustedKeys);
        Map<String, Object> manifest = verified.object;
        String pack = requireString(manifest, "pack", "manifest");
        String variant = requireString(manifest, "variant", "manifest");
        if (!isValidPackName(pack) || !isValidVariantName(variant)) {
            throw new SecurityViolationException("Invalid pack/variant scope in manifest: " + pack + "/" + variant);
        }
        verifyUrlScope(manifestUri, pack, variant);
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
                    } catch (RuntimeException ex) {
                        err = ex.toString();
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

        // 3. every download is verified: put the new files in place
        // Index old paths by lowercase so case-only renames on Windows are handled cleanly.
        Map<String, String> oldByLower = new HashMap<>();
        for (String oldPath : oldState.keySet()) oldByLower.put(oldPath.toLowerCase(Locale.ROOT), oldPath);

        if (result.failures.isEmpty()) {
            for (Entry e : todo) {
                try {
                    String prevExact = oldByLower.get(e.path.toLowerCase(Locale.ROOT));
                    if (prevExact != null && !prevExact.equals(e.path)) {
                        try {
                            Path prevPath = resolveSafe(prevExact);
                            assertNoSymlinkUnderRoot(root, prevPath);
                            Files.deleteIfExists(prevPath);
                        } catch (SecurityViolationException ex) {
                            throw ex;
                        } catch (IOException | IllegalArgumentException ignored) { }
                    }
                    install(e, newState);
                    result.downloaded++;
                } catch (SecurityViolationException ex) {
                    throw ex;
                } catch (IOException ex) {
                    result.failures.add(e.path + ": could not replace the file: " + ex);
                }
            }
        }
        if (!result.failures.isEmpty()) {
            for (Map.Entry<String, Map<String, Object>> old : oldState.entrySet())
                newState.putIfAbsent(old.getKey(), old.getValue());
            saveState(newState, state.revisions);
            Log.warn("Update incomplete, no old files were removed: " + result);
            for (String f : result.failures) Log.warn("FAILED " + f);
            return result;
        }

        // 4. remove files we installed earlier that are no longer listed (case-insensitive for Windows)
        Set<String> listedLower = new HashSet<>();
        Set<String> listedPathLower = new HashSet<>();
        for (Entry e : entries) {
            listedLower.add(e.path.toLowerCase(Locale.ROOT));
            listedPathLower.add(e.target.toAbsolutePath().normalize().toString().toLowerCase(Locale.ROOT));
        }
        for (String old : oldState.keySet()) {
            if (listedLower.contains(old.toLowerCase(Locale.ROOT))) continue;
            try {
                Path p = resolveSafe(old);
                assertNotSelfJar(p);
                assertNoSymlinkUnderRoot(root, p);
                if (Files.deleteIfExists(p)) {
                    result.removed++;
                    Log.info("Removed " + old + " (no longer in manifest)");
                }
            } catch (SecurityViolationException ex) {
                throw ex;
            } catch (IOException | IllegalArgumentException ex) {
                Log.warn("Could not remove " + old + ": " + ex.getMessage());
            }
        }

        // 5. optional strict folders: drop any jar not in the manifest
        for (String d : clean) result.removed += cleanDir(d, listedPathLower);

        state.revisions.put(scopeKey, Math.max(prevRev, verified.revision));
        saveState(newState, state.revisions);
        clearStaging();
        listener.progress(1, 1);
        Log.info("Sync finished: " + result);
        return result;
    }

    // ------------------------------------------------------------------ validation & transport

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
            try {
                e.target = resolveSafe(e.path);
            } catch (IllegalArgumentException ex) {
                throw new SecurityViolationException("Invalid manifest: " + ex.getMessage(), ex);
            }
            assertNotSelfJar(e.target);
            if (!seen.add(e.path.toLowerCase(Locale.ROOT)))
                throw new IOException("Invalid manifest: duplicate path " + e.path);
            try {
                String url = m.get("url") != null ? requireString(m, "url", where + " (" + e.path + ")") : null;
                e.url = url != null
                        ? manifestUri.resolve(new URI(url))
                        : manifestUri.resolve("./" + new URI(null, null, e.path, null).getRawPath());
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

    private boolean isUpToDate(Entry e, Map<String, Object> cached, Map<String, Map<String, Object>> newState)
            throws SecurityViolationException {
        try {
            assertNoSymlinkUnderRoot(root, e.target);
            if (!Files.isRegularFile(e.target, java.nio.file.LinkOption.NOFOLLOW_LINKS)) return false;
            long size = Files.size(e.target);
            if (size != e.size) return false;
            long mtime = Files.getLastModifiedTime(e.target).toMillis();
            if (cached != null && e.sha256.equals(cached.get("sha256"))
                    && Long.valueOf(size).equals(cached.get("size"))
                    && Long.valueOf(mtime).equals(cached.get("mtime"))) {
                newState.put(e.path, cached);
                return true;
            }
            if (sha256(e.target).equals(e.sha256)) {
                newState.put(e.path, stateEntry(e.sha256, size, mtime));
                return true;
            }
        } catch (SecurityViolationException ex) {
            throw ex;
        } catch (IOException ex) {
            Log.warn("Could not check " + e.path + ": " + ex.getMessage());
        }
        return false;
    }

    /** Downloads into staging with strict size enforcement + fsync + SHA-256 verification. */
    private String download(Entry e) throws SecurityViolationException {
        Path staged = staged(e);
        Path part = staged.resolveSibling(staged.getFileName() + ".part");
        String last = "unknown error";
        for (int attempt = 1; attempt <= ATTEMPTS; attempt++) {
            try {
                assertNoSymlinkUnderRoot(root, staged);
                assertNoSymlinkUnderRoot(root, part);
                Files.createDirectories(staged.getParent());
                assertNoSymlinkUnderRoot(root, staged);
                assertNoSymlinkUnderRoot(root, part);
                if (Files.isRegularFile(staged, java.nio.file.LinkOption.NOFOLLOW_LINKS)
                        && Files.size(staged) == e.size && sha256(staged).equals(e.sha256)) {
                    return null;
                }
                MessageDigest md = MessageDigest.getInstance("SHA-256");
                HttpStream hs = open(e.url);
                if (hs.contentLength.isPresent() && hs.contentLength.getAsLong() != e.size) {
                    hs.body.close();
                    throw new IOException("Content-Length mismatch (expected " + e.size
                            + ", server sent " + hs.contentLength.getAsLong() + ")");
                }
                long written = 0L;
                try (InputStream in = hs.body;
                     FileChannel ch = FileChannel.open(part,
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
                String got = HexFormat.of().formatHex(md.digest());
                if (!got.equals(e.sha256)) {
                    throw new IOException("SHA-256 mismatch (expected " + e.sha256 + ", got " + got + ")");
                }
                moveWithRetry(part, staged);
                Log.info("Downloaded " + e.path);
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

    /** Replaces the game's file with the verified download. */
    private void install(Entry e, Map<String, Map<String, Object>> newState) throws IOException {
        assertNotSelfJar(e.target);
        assertNoSymlinkUnderRoot(root, e.target);
        Files.createDirectories(e.target.getParent());
        assertNoSymlinkUnderRoot(root, e.target);
        moveWithRetry(staged(e), e.target);
        newState.put(e.path, stateEntry(e.sha256, Files.size(e.target),
                Files.getLastModifiedTime(e.target).toMillis()));
    }

    /**
     * Atomic file replace with bounded retry backoff to survive transient Windows Defender / indexer locks.
     */
    static void moveWithRetry(Path from, Path to) throws IOException {
        IOException last = null;
        for (int attempt = 1; attempt <= 6; attempt++) {
            try {
                try {
                    Files.move(from, to, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
                } catch (AtomicMoveNotSupportedException ex) {
                    Files.move(from, to, StandardCopyOption.REPLACE_EXISTING);
                }
                return;
            } catch (FileSystemException ex) {
                last = ex;
                if (attempt == 6) throw ex;
                try {
                    Thread.sleep(50L * attempt);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    throw new IOException("interrupted while moving " + to, ie);
                }
            }
        }
        if (last != null) throw last;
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
        if (!Files.isDirectory(dir)) return;
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(dir)) {
            for (Path p : ds) Files.deleteIfExists(p);
        } catch (IOException ex) {
            Log.warn("Could not empty " + dir + ": " + ex.getMessage());
            return;
        }
        try { Files.deleteIfExists(dir); } catch (IOException ignored) { }
    }

    private int cleanDir(String dir, Set<String> keepPathsLower) throws SecurityViolationException {
        int removed = 0;
        Path d;
        try {
            d = resolveSafe(dir);
        } catch (IllegalArgumentException ex) {
            Log.warn("Ignoring clean dir " + dir + ": " + ex.getMessage());
            return 0;
        }
        try {
            assertNoSymlinkUnderRoot(root, d);
        } catch (SecurityViolationException ex) {
            throw ex;
        } catch (IOException ex) {
            Log.warn("Refusing to clean unsafe dir " + dir + ": " + ex.getMessage());
            return 0;
        }
        if (!Files.isDirectory(d, java.nio.file.LinkOption.NOFOLLOW_LINKS)) return 0;
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(d)) {
            for (Path p : ds) {
                String name = p.getFileName().toString().toLowerCase(Locale.ROOT);
                if (Files.isSymbolicLink(p) || !Files.isRegularFile(p, java.nio.file.LinkOption.NOFOLLOW_LINKS) || !name.endsWith(".jar")) continue;
                if (isSelfJar(p)) continue;
                String normLower = p.toAbsolutePath().normalize().toString().toLowerCase(Locale.ROOT);
                if (keepPathsLower.contains(normLower)) continue;
                Files.delete(p);
                removed++;
                Log.info("Removed unlisted " + root.relativize(p));
            }
        } catch (IOException ex) {
            Log.warn("Could not clean " + dir + ": " + ex.getMessage());
        }
        return removed;
    }

    // ---------------------------------------------------------------- helpers

    /** Returns true if {@code target} points to the running packsync agent jar itself. */
    private static boolean isSelfJar(Path target) {
        Path self = Installer.selfJar();
        return self != null && target.toAbsolutePath().normalize().equals(self.toAbsolutePath().normalize());
    }

    /** Refuses to overwrite or delete the running packsync agent jar itself. */
    private static void assertNotSelfJar(Path target) throws SecurityViolationException {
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
            if (Files.exists(cur, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                java.nio.file.attribute.BasicFileAttributes attrs = Files.readAttributes(
                        cur, java.nio.file.attribute.BasicFileAttributes.class, java.nio.file.LinkOption.NOFOLLOW_LINKS);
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

    private HttpStream open(URI uri) throws IOException {
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (scheme.equals("file")) {
            Path p = Path.of(uri);
            return new HttpStream(Files.newInputStream(p), OptionalLong.of(Files.size(p)));
        }
        if (!scheme.equals("http") && !scheme.equals("https"))
            throw new IOException("Unsupported URL scheme: " + uri);
        boolean requireHttps = scheme.equals("https");
        URI current = uri;
        try {
            for (int hop = 0; hop <= MAX_REDIRECTS; hop++) {
                checkTransportSecurity(current, false);
                HttpRequest req = HttpRequest.newBuilder(current)
                        .timeout(Duration.ofSeconds(60))
                        .header("User-Agent", "packsync/" + Main.VERSION)
                        .header("Cache-Control", "no-cache")
                        .GET().build();
                HttpResponse<InputStream> resp = http.send(req, HttpResponse.BodyHandlers.ofInputStream());
                int code = resp.statusCode();
                if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308) {
                    resp.body().close();
                    if (hop == MAX_REDIRECTS) {
                        throw new IOException("Too many redirects for " + uri);
                    }
                    String loc = resp.headers().firstValue("Location").orElse(null);
                    if (loc == null || loc.isBlank()) {
                        throw new IOException("Redirect (" + code + ") without Location header for " + current);
                    }
                    URI next;
                    try {
                        next = current.resolve(loc);
                    } catch (IllegalArgumentException ex) {
                        throw new IOException("Invalid redirect Location '" + loc + "' from " + current, ex);
                    }
                    if (requireHttps && !"https".equalsIgnoreCase(next.getScheme())) {
                        throw new SecurityViolationException(
                                "Refusing HTTPS-to-non-HTTPS redirect from " + current + " to " + next);
                    }
                    checkTransportSecurity(next, false);
                    current = next;
                    continue;
                }
                if (code != 200) {
                    resp.body().close();
                    throw new IOException("HTTP " + code + " for " + current);
                }
                return new HttpStream(resp.body(), resp.headers().firstValueAsLong("Content-Length"));
            }
            throw new IOException("Too many redirects for " + uri);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("interrupted", e);
        }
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

    private static Map<String, Object> stateEntry(String sha, long size, long mtime) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("sha256", sha);
        m.put("size", size);
        m.put("mtime", mtime);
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
        if (!Files.isRegularFile(f, java.nio.file.LinkOption.NOFOLLOW_LINKS)) return out;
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
        moveWithRetry(tmp, f);
    }
}
