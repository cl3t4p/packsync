package com.cl3t4p.packsync;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.channels.FileChannel;
import java.nio.channels.OverlappingFileLockException;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryIteratorException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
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
 * been verified, and all of them or none ({@link Update}), so a failed update leaves the previous version of the pack.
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

    /** The configured address, which also identifies the pack in the state file. */
    private final URI manifestUri;
    /** Where the manifest was after redirects: relative file URLs start from here. */
    private URI baseUri;
    private final Path root;
    private final Listener listener;
    /** When the sealed manifest being installed was sealed; null if manifests aren't sealed. */
    private Instant sealedAt;

    public Sync(URI manifestUri, Path gameDir, Listener listener) {
        this.manifestUri = manifestUri;
        this.baseUri = manifestUri;
        this.root = gameDir.toAbsolutePath().normalize();
        this.listener = listener != null ? listener : new Listener() {};
    }

    public Result run() throws IOException, InterruptedException {
        Files.createDirectories(stateFile().getParent());
        // two launches at once would undo each other's half-finished update
        try (FileChannel channel = FileChannel.open(stateFile().resolveSibling("lock"),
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
        listener.status("Fetching manifest...");
        Log.info("Fetching manifest " + manifestUri);
        // without a signature only https shows who sent the manifest
        if (!Sealed.required() && !"file".equalsIgnoreCase(manifestUri.getScheme())) Installer.checkSecure(manifestUri);
        Http.Document doc = Http.fetch(manifestUri, Http.MAX_JSON, MANIFEST_SECONDS);
        Map<String, Object> manifest = Sealed.read(doc.body());
        baseUri = doc.uri();
        // http is allowed on the LAN, but it must not redirect to http on the internet
        if (!Sealed.required() && !"file".equalsIgnoreCase(baseUri.getScheme())) Installer.checkSecure(baseUri);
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

        if (!result.failures.isEmpty()) return failed(result);

        // 3. every download is verified: work out what has to go
        Map<String, Entry> listed = new HashMap<>();
        Set<Path> listedPaths = new HashSet<>();
        for (Entry e : entries) {
            listed.put(e.path.toLowerCase(Locale.ROOT), e);
            listedPaths.add(e.target);
        }
        Set<Path> remove = new LinkedHashSet<>();
        for (String old : oldState.keySet()) {
            try {
                Path p = resolveSafe(old);
                if (listedPaths.contains(p) || !Files.exists(p, LinkOption.NOFOLLOW_LINKS)) continue;
                if (Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS)) continue; // no longer the file we installed
                // renamed from a.jar to A.jar, where the file system sees both as the same file
                Entry e = listed.get(old.toLowerCase(Locale.ROOT));
                if (e != null && Files.exists(e.target) && Files.isSameFile(p, e.target)) continue;
                remove.add(p);
            } catch (IOException | IllegalArgumentException ex) {
                Log.warn("Could not remove " + old + ": " + ex.getMessage());
            }
        }
        // optional strict folders: drop any jar not in the manifest
        for (String d : clean) findUnlisted(d, listedPaths, remove);

        // 4. replace and delete, all or nothing
        listener.status("Installing files...");
        if (todo.isEmpty() && remove.isEmpty()) {
            saveState(newState);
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
                                Files.getLastModifiedTime(e.target).toMillis()));
                    saveState(newState);
                });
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
                        ? baseUri.resolve(new URI(url))
                        : baseUri.resolve("./" + new URI(null, null, e.path, null).getRawPath());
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
        for (Entry e : out) {
            String p = e.path.toLowerCase(Locale.ROOT);
            for (int i = p.lastIndexOf('/'); i > 0; i = p.lastIndexOf('/', i - 1)) {
                if (seen.contains(p.substring(0, i)))
                    throw new IOException("Invalid manifest: " + e.path.substring(0, i) + " is both a file and a folder");
            }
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
                Update.move(part, staged);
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

    /** Adds the jars in a strict folder that are not in the manifest to {@code remove}. */
    private void findUnlisted(String dir, Set<Path> keep, Set<Path> remove) {
        Path d;
        try {
            d = resolveSafe(dir);
        } catch (IllegalArgumentException ex) {
            Log.warn("Ignoring clean dir " + dir + ": " + ex.getMessage());
            return;
        }
        if (!Files.isDirectory(d)) return;
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(d)) {
            for (Path p : ds) {
                String name = p.getFileName().toString().toLowerCase(Locale.ROOT);
                if (!Files.isRegularFile(p) || !name.endsWith(".jar")) continue;
                if (!keep.contains(p.toAbsolutePath().normalize())) remove.add(p);
            }
        } catch (IOException | DirectoryIteratorException ex) {
            Log.warn("Could not clean " + dir + ": " + ex.getMessage());
        }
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

    /** Only for a completed sync: it records what is installed, not what was attempted. */
    private void saveState(Map<String, Map<String, Object>> state) throws IOException {
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("manifest", manifestUri.toString());
        if (sealedAt != null) root.put("sealedAt", sealedAt.toString());
        root.put("files", new java.util.TreeMap<>(state));
        Path f = stateFile();
        Files.createDirectories(f.getParent());
        Path tmp = f.resolveSibling("state.json.tmp");
        Files.writeString(tmp, Json.write(root), StandardCharsets.UTF_8);
        Update.move(tmp, f);
    }
}
