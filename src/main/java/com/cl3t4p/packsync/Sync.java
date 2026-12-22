package com.cl3t4p.packsync;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Downloads every file listed in a remote manifest into a game directory, verifying each with SHA-256.
 *
 * Manifest format:
 * <pre>
 * {
 *   "files": [
 *     { "path": "mods/sodium.jar", "sha256": "...", "url": "optional, absolute or relative to the manifest" }
 *   ],
 *   "clean": ["mods"]   // optional: delete *.jar files in these folders that are not in the manifest
 * }
 * </pre>
 * Downloads go to .packsync/downloads first. The game's files are only replaced or deleted once every download has
 * been verified, so a failed update leaves the previous version of the pack in place.
 * Files previously installed by packsync that disappear from the manifest are deleted.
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
        /** Decrypts the download; null if it isn't encrypted. */
        String key;
        URI url;
        /** The download is cut off after this many bytes. */
        long maxBytes = Http.MAX_FILE;
        Path target;
    }

    private static final int THREADS = 8;
    private static final int ATTEMPTS = 3;
    private static final int MANIFEST_SECONDS = 120, FILE_SECONDS = 1800;
    private static final String STATE_DIR = ".packsync";
    private static final Set<String> MANIFEST_KEYS = Set.of("files", "clean", "generated",
            "name", "minecraft", "loader", "icon");
    private static final Set<String> FILE_KEYS = Set.of("path", "sha256", "size", "url", "key");

    private final URI manifestUri;
    private final Path root;
    private final Listener listener;
    /** When the sealed manifest being installed was sealed; null if manifests aren't sealed. */
    private Instant sealedAt;

    public Sync(URI manifestUri, Path gameDir, Listener listener) {
        this.manifestUri = manifestUri;
        this.root = gameDir.toAbsolutePath().normalize();
        this.listener = listener != null ? listener : new Listener() {};
    }

    public Result run() throws IOException, InterruptedException {
        Result result = new Result();
        listener.status("Fetching manifest...");
        Log.info("Fetching manifest " + manifestUri);
        // without a signature only https shows who sent the manifest
        if (!Sealed.required() && !"file".equalsIgnoreCase(manifestUri.getScheme())) Installer.checkSecure(manifestUri);
        Map<String, Object> manifest = Sealed.read(Http.get(manifestUri, Http.MAX_JSON, MANIFEST_SECONDS));
        if (Sealed.required()) {
            sealedAt = Sealed.sealedAt(manifest);
            refuseOlder();
        }

        // validate everything before touching any file
        List<Entry> entries = parseEntries(manifest);
        List<String> clean = parseClean(manifest);
        if (entries.isEmpty() && !clean.isEmpty())
            throw new IOException("Invalid manifest: \"files\" is empty but \"clean\" is set, "
                    + "which would delete every jar in " + clean);
        Map<String, Map<String, Object>> oldState = loadState();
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
            listener.progress(0, todo.size());
            ExecutorService pool = Executors.newFixedThreadPool(Math.min(THREADS, todo.size()), r -> {
                Thread t = new Thread(r, "packsync-download");
                t.setDaemon(true);
                return t;
            });
            for (Entry e : todo) {
                pool.submit(() -> {
                    listener.status("Downloading " + fileName(e.path));
                    String err;
                    try {
                        err = download(e);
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
        }

        // 3. every download is verified: put the new files in place
        if (result.failures.isEmpty()) {
            for (Entry e : todo) {
                try {
                    install(e, newState);
                    result.downloaded++;
                } catch (IOException ex) {
                    result.failures.add(e.path + ": could not replace the file: " + ex);
                }
            }
        }
        if (!result.failures.isEmpty()) {
            // keep the old files, and keep tracking them so a later sync can still update or remove them
            for (Map.Entry<String, Map<String, Object>> old : oldState.entrySet())
                newState.putIfAbsent(old.getKey(), old.getValue());
            saveState(newState);
            Log.warn("Update incomplete, no old files were removed: " + result);
            for (String f : result.failures) Log.warn("FAILED " + f);
            return result;
        }

        // 4. remove files we installed earlier that are no longer listed
        Set<String> listed = new HashSet<>();
        Set<Path> listedPaths = new HashSet<>();
        for (Entry e : entries) {
            listed.add(e.path);
            listedPaths.add(e.target);
        }
        for (String old : oldState.keySet()) {
            if (listed.contains(old)) continue;
            try {
                Path p = resolveSafe(old);
                if (Files.deleteIfExists(p)) {
                    result.removed++;
                    Log.info("Removed " + old + " (no longer in manifest)");
                }
            } catch (IOException | IllegalArgumentException ex) {
                Log.warn("Could not remove " + old + ": " + ex.getMessage());
            }
        }

        // 5. optional strict folders: drop any jar not in the manifest
        for (String d : clean) result.removed += cleanDir(d, listedPaths);

        saveState(newState);
        clearStaging();
        listener.progress(1, 1);
        Log.info("Sync finished: " + result);
        return result;
    }

    // ------------------------------------------------------------------ steps

    /** A sealed manifest stays valid forever, so the server could hand out an old one to bring back old mods. */
    private void refuseOlder() throws IOException {
        Instant last;
        try {
            Map<String, Object> state = Json.parseObject(Files.readString(stateFile(), StandardCharsets.UTF_8));
            if (!manifestUri.toString().equals(state.get("manifest")) || state.get("sealedAt") == null) return;
            last = Instant.parse(String.valueOf(state.get("sealedAt")));
        } catch (IOException | IllegalArgumentException | java.time.DateTimeException e) {
            return; // first sync, or an unreadable state file
        }
        if (sealedAt.isBefore(last))
            throw new IOException("The server sent an older manifest (" + sealedAt + ") than the installed one (" + last + ")");
    }

    /** Throws if the client would reject this manifest. */
    static void validate(Map<String, Object> manifest, URI manifestUri) throws IOException {
        Sync s = new Sync(manifestUri, Path.of(""), null);
        if (s.parseEntries(manifest).isEmpty() && !parseClean(manifest).isEmpty())
            throw new IOException("Invalid manifest: \"files\" is empty but \"clean\" is set");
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
            try {
                e.target = resolveSafe(e.path);
            } catch (IllegalArgumentException ex) {
                throw new IOException("Invalid manifest: " + ex.getMessage());
            }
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
            if (!isDownloadable(e.url))
                throw new IOException("Invalid manifest: bad url for " + e.path + ": " + e.url);
            if (m.get("size") != null) {
                if (!(m.get("size") instanceof Long size) || size < 0)
                    throw new IOException("Invalid manifest: bad size for " + e.path);
                e.maxBytes = size;
            }
            if (m.get("key") != null) {
                e.key = requireString(m, "key", where + " (" + e.path + ")");
                try {
                    Sealed.fileKey(e.key);
                } catch (IllegalArgumentException ex) {
                    throw new IOException("Invalid manifest: bad key for " + e.path);
                }
            }
            out.add(e);
        }
        if (!unknown.isEmpty()) Log.warn("Ignoring unknown manifest keys (misspelled?): " + String.join(", ", unknown));
        return out;
    }

    /** http(s) with a host; file: only if the manifest is a local file itself. */
    private boolean isDownloadable(URI url) {
        String scheme = url.getScheme() == null ? "" : url.getScheme().toLowerCase(Locale.ROOT);
        if (scheme.equals("http") || scheme.equals("https")) return url.getHost() != null;
        return scheme.equals("file") && "file".equalsIgnoreCase(manifestUri.getScheme());
    }

    private static List<String> parseClean(Map<String, Object> manifest) throws IOException {
        Object clean = manifest.get("clean");
        List<String> out = new ArrayList<>();
        if (clean == null) return out;
        if (!(clean instanceof List)) throw new IOException("Invalid manifest: \"clean\" must be an array of folders");
        for (Object d : (List<?>) clean) {
            if (!(d instanceof String)) throw new IOException("Invalid manifest: \"clean\" must only contain strings");
            out.add((String) d);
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

    private boolean isUpToDate(Entry e, Map<String, Object> cached, Map<String, Map<String, Object>> newState) {
        try {
            if (!Files.isRegularFile(e.target)) return false;
            long size = Files.size(e.target);
            long mtime = Files.getLastModifiedTime(e.target).toMillis();
            // fast path: unchanged since we last verified it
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
        } catch (IOException ex) {
            Log.warn("Could not check " + e.path + ": " + ex.getMessage());
        }
        return false;
    }

    /** Downloads into the staging folder and verifies it there. @return null on success, otherwise an error message */
    private String download(Entry e) {
        Path staged = staged(e);
        Path part = staged.resolveSibling(staged.getFileName() + ".part");
        String last = "unknown error";
        for (int attempt = 1; attempt <= ATTEMPTS; attempt++) {
            try {
                Files.createDirectories(staged.getParent());
                // already downloaded by an earlier sync that could not finish
                if (Files.isRegularFile(staged) && sha256(staged).equals(e.sha256)) return null;
                MessageDigest md = MessageDigest.getInstance("SHA-256");
                try (InputStream in = openFile(e);
                     OutputStream out = Files.newOutputStream(part)) {
                    byte[] buf = new byte[64 * 1024];
                    int n;
                    while ((n = in.read(buf)) > 0) {
                        md.update(buf, 0, n);
                        out.write(buf, 0, n);
                    }
                }
                String got = HexFormat.of().formatHex(md.digest());
                if (!got.equals(e.sha256))
                    throw new IOException("SHA-256 mismatch (expected " + e.sha256 + ", got " + got + ")");
                move(part, staged);
                Log.info("Downloaded " + e.path);
                return null;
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

    private static InputStream openFile(Entry e) throws IOException {
        InputStream in = Http.open(e.url, e.maxBytes, FILE_SECONDS);
        return e.key == null ? in : Sealed.fileStream(in, e.key);
    }

    /** Replaces the game's file with the verified download. */
    private void install(Entry e, Map<String, Map<String, Object>> newState) throws IOException {
        Files.createDirectories(e.target.getParent());
        move(staged(e), e.target);
        newState.put(e.path, stateEntry(e.sha256, Files.size(e.target),
                Files.getLastModifiedTime(e.target).toMillis()));
    }

    private static void move(Path from, Path to) throws IOException {
        try {
            Files.move(from, to, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException ex) {
            Files.move(from, to, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private Path stagingDir() {
        return root.resolve(STATE_DIR).resolve("downloads");
    }

    /** Named by hash and path, because two entries may have the same content. */
    private Path staged(Entry e) {
        return stagingDir().resolve(e.sha256 + "-" + Integer.toHexString(e.path.hashCode()));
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

    private int cleanDir(String dir, Set<Path> keep) {
        int removed = 0;
        Path d;
        try {
            d = resolveSafe(dir);
        } catch (IllegalArgumentException ex) {
            Log.warn("Ignoring clean dir " + dir + ": " + ex.getMessage());
            return 0;
        }
        if (!Files.isDirectory(d)) return 0;
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(d)) {
            for (Path p : ds) {
                String name = p.getFileName().toString().toLowerCase(Locale.ROOT);
                if (!Files.isRegularFile(p) || !name.endsWith(".jar")) continue;
                if (keep.contains(p.toAbsolutePath().normalize())) continue;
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

    /** Resolves a manifest path inside the game dir, refusing anything that could escape it. */
    private Path resolveSafe(String rel) {
        if (rel == null || rel.isEmpty() || rel.startsWith("/") || rel.contains("\\") || rel.contains(":"))
            throw new IllegalArgumentException("unsafe path '" + rel + "'");
        for (String seg : rel.split("/")) {
            if (seg.isEmpty() || seg.equals(".") || seg.equals(".."))
                throw new IllegalArgumentException("unsafe path '" + rel + "'");
        }
        if (rel.split("/")[0].equalsIgnoreCase(STATE_DIR))
            throw new IllegalArgumentException("reserved path '" + rel + "'");
        Path p = root.resolve(rel).normalize();
        if (!p.startsWith(root) || p.equals(root))
            throw new IllegalArgumentException("unsafe path '" + rel + "'");
        return p;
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
    private Map<String, Map<String, Object>> loadState() {
        Map<String, Map<String, Object>> out = new LinkedHashMap<>();
        Path f = stateFile();
        if (!Files.isRegularFile(f)) return out;
        try {
            Object files = Json.parseObject(Files.readString(f, StandardCharsets.UTF_8)).get("files");
            if (files instanceof Map) {
                for (Map.Entry<String, Object> e : ((Map<String, Object>) files).entrySet()) {
                    if (e.getValue() instanceof Map) out.put(e.getKey(), (Map<String, Object>) e.getValue());
                }
            }
        } catch (IOException | IllegalArgumentException e) {
            Log.warn("Ignoring unreadable state file: " + e.getMessage());
        }
        return out;
    }

    private void saveState(Map<String, Map<String, Object>> state) throws IOException {
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("manifest", manifestUri.toString());
        if (sealedAt != null) root.put("sealedAt", sealedAt.toString());
        root.put("files", new java.util.TreeMap<>(state));
        Path f = stateFile();
        Files.createDirectories(f.getParent());
        Path tmp = f.resolveSibling("state.json.tmp");
        Files.writeString(tmp, Json.write(root), StandardCharsets.UTF_8);
        Files.move(tmp, f, StandardCopyOption.REPLACE_EXISTING);
    }
}
