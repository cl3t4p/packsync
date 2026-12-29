package com.cl3t4p.packsync.boot;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.HexFormat;
import java.util.Locale;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Minimal hardened HTTP client for the immutable bootstrapper.
 * Enforces HTTPS (unless loopback or {@code -Dpacksync.insecureDev=true}), refuses HTTPS->HTTP redirects,
 * caps response sizes strictly, and stream-verifies SHA-256 + exact byte size for core JAR downloads.
 */
final class BootHttp {
    static final int MAX_METADATA_BYTES = 2 * 1024 * 1024; // 2 MiB
    private static final int MAX_REDIRECTS = 5;
    private static final int METADATA_DEADLINE_SECS = 30;
    private static final int METADATA_STALL_SECS = 15;
    private static final int DOWNLOAD_DEADLINE_SECS = 180;
    private static final int DOWNLOAD_STALL_SECS = 30;
    private static final long STALL_MIN_BYTES = 16 * 1024;

    private static final HttpClient CLIENT = HttpClient.newBuilder()
            .followRedirects(HttpClient.Redirect.NEVER)
            .connectTimeout(Duration.ofSeconds(10))
            .build();

    private static ScheduledExecutorService watchdog;

    private BootHttp() {}

    private static synchronized ScheduledExecutorService watchdog() {
        if (watchdog == null || watchdog.isShutdown()) {
            watchdog = Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "packsync-boot-watchdog");
                t.setDaemon(true);
                return t;
            });
        }
        return watchdog;
    }

    static synchronized void shutdown() {
        if (watchdog != null) {
            watchdog.shutdownNow();
            watchdog = null;
        }
    }

    private static final class BoundedStream implements AutoCloseable {
        final InputStream in;
        private final URI uri;
        private final AtomicLong received = new AtomicLong();
        private final ScheduledFuture<?> stall;
        private final ScheduledFuture<?> deadline;
        private volatile String aborted;
        private long lastReceived;

        BoundedStream(InputStream in, URI uri, int stallSecs, int deadlineSecs, long minStallBytes) {
            this.in = in;
            this.uri = uri;
            ScheduledExecutorService wd = watchdog();
            this.stall = wd.scheduleWithFixedDelay(() -> {
                long now = received.get();
                if (now - lastReceived < minStallBytes) {
                    abort("Server stalled while reading " + uri);
                }
                lastReceived = now;
            }, stallSecs, stallSecs, TimeUnit.SECONDS);
            this.deadline = wd.schedule(
                    () -> abort("Timed out after " + deadlineSecs + "s reading " + uri),
                    deadlineSecs, TimeUnit.SECONDS);
        }

        private void abort(String reason) {
            aborted = reason;
            try { in.close(); } catch (IOException ignored) {}
        }

        int read(byte[] buf) throws IOException {
            int n;
            try {
                n = in.read(buf);
            } catch (IOException e) {
                if (aborted != null) throw new IOException(aborted, e);
                throw e;
            }
            if (aborted != null) throw new IOException(aborted);
            if (n > 0) received.addAndGet(n);
            return n;
        }

        @Override
        public void close() throws IOException {
            stall.cancel(false);
            deadline.cancel(false);
            in.close();
        }
    }

    private static URI resolveRedirect(URI current, String loc, boolean requireHttps, String expectedOrigin)
            throws IOException, BootSecurityException {
        URI next;
        try {
            next = current.resolve(loc);
        } catch (IllegalArgumentException ex) {
            throw new IOException("Invalid redirect Location '" + loc + "' from " + current, ex);
        }
        if (requireHttps && !"https".equalsIgnoreCase(next.getScheme())) {
            throw new BootSecurityException("Refusing HTTPS-to-non-HTTPS redirect to " + next);
        }
        checkTransportSecurity(next);
        if (!BootCrypto.canonicalOrigin(next).equals(expectedOrigin)) {
            throw new BootSecurityException("Refusing cross-origin redirect from " + expectedOrigin + " to " + next);
        }
        return next;
    }

    record FetchResult(int status, String body) {
        boolean isOk() { return status == 200; }
        boolean isNotFound() { return status == 404; }
    }

    static boolean isLiteralLoopbackHost(String host) {
        if (host == null) return false;
        String h = host.toLowerCase(Locale.ROOT);
        return h.equals("localhost") || h.equals("127.0.0.1") || h.equals("::1") || h.equals("[::1]");
    }

    static void checkTransportSecurity(URI uri) throws BootSecurityException {
        if (uri == null) throw new BootSecurityException("Null URL");
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (scheme.equals("https")) {
            if (uri.getHost() == null || uri.getHost().isBlank()) {
                throw new BootSecurityException("URL is missing host: " + uri);
            }
            return;
        }
        if (scheme.equals("http") && uri.getHost() != null) {
            if (Boolean.getBoolean("packsync.insecureDev") || isLiteralLoopbackHost(uri.getHost())) {
                return;
            }
        }
        throw new BootSecurityException(
                "Refusing insecure URL (https:// required in production; localhost/127.0.0.1/[::1] or -Dpacksync.insecureDev=true for dev): "
                        + uri);
    }

    static FetchResult getText(URI uri, int maxBytes) throws IOException, BootSecurityException {
        checkTransportSecurity(uri);
        boolean requireHttps = "https".equalsIgnoreCase(uri.getScheme());
        String initialOrigin = BootCrypto.canonicalOrigin(uri);
        URI current = uri;
        try {
            for (int hop = 0; hop <= MAX_REDIRECTS; hop++) {
                checkTransportSecurity(current);
                HttpRequest req = HttpRequest.newBuilder(current)
                        .timeout(Duration.ofSeconds(20))
                        .header("User-Agent", "packsync-boot/2.2")
                        .header("Cache-Control", "no-cache")
                        .GET().build();
                HttpResponse<InputStream> resp = CLIENT.send(req, HttpResponse.BodyHandlers.ofInputStream());
                int code = resp.statusCode();
                if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308) {
                    resp.body().close();
                    if (hop == MAX_REDIRECTS) throw new IOException("Too many redirects for " + uri);
                    String loc = resp.headers().firstValue("Location").orElse(null);
                    if (loc == null || loc.isBlank()) throw new IOException("Redirect without Location for " + current);
                    current = resolveRedirect(current, loc, requireHttps, initialOrigin);
                    continue;
                }
                if (code == 404) {
                    resp.body().close();
                    return new FetchResult(404, null);
                }
                if (code != 200) {
                    resp.body().close();
                    throw new IOException("HTTP " + code + " for " + current);
                }
                try (BoundedStream in = new BoundedStream(
                        resp.body(), current, METADATA_STALL_SECS, METADATA_DEADLINE_SECS, 1L)) {
                    ByteArrayOutputStream out = new ByteArrayOutputStream();
                    byte[] buf = new byte[16 * 1024];
                    int total = 0;
                    int n;
                    while ((n = in.read(buf)) > 0) {
                        total += n;
                        if (total > maxBytes) {
                            throw new BootSecurityException("Response exceeds " + maxBytes + " bytes: " + current);
                        }
                        out.write(buf, 0, n);
                    }
                    return new FetchResult(200, out.toString(StandardCharsets.UTF_8));
                }
            }
            throw new IOException("Too many redirects for " + uri);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("interrupted", e);
        }
    }

    /**
     * Stream-downloads a verified core JAR to {@code partFile}, enforcing exact {@code expectedSize}
     * and {@code expectedSha256}, fsyncs, and atomically moves into {@code destFile}.
     */
    static void downloadVerified(URI uri, Path partFile, Path destFile, long expectedSize, String expectedSha256)
            throws IOException, BootSecurityException {
        checkTransportSecurity(uri);
        boolean requireHttps = "https".equalsIgnoreCase(uri.getScheme());
        String initialOrigin = BootCrypto.canonicalOrigin(uri);
        URI current = uri;
        try {
            for (int hop = 0; hop <= MAX_REDIRECTS; hop++) {
                checkTransportSecurity(current);
                HttpRequest req = HttpRequest.newBuilder(current)
                        .timeout(Duration.ofSeconds(60))
                        .header("User-Agent", "packsync-boot/2.2")
                        .GET().build();
                HttpResponse<InputStream> resp = CLIENT.send(req, HttpResponse.BodyHandlers.ofInputStream());
                int code = resp.statusCode();
                if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308) {
                    resp.body().close();
                    if (hop == MAX_REDIRECTS) throw new IOException("Too many redirects for " + uri);
                    String loc = resp.headers().firstValue("Location").orElse(null);
                    if (loc == null || loc.isBlank()) throw new IOException("Redirect without Location for " + current);
                    current = resolveRedirect(current, loc, requireHttps, initialOrigin);
                    continue;
                }
                if (code != 200) {
                    resp.body().close();
                    throw new IOException("HTTP " + code + " downloading core JAR from " + current);
                }

                MessageDigest md;
                try {
                    md = MessageDigest.getInstance("SHA-256");
                } catch (NoSuchAlgorithmException e) {
                    throw new IllegalStateException(e);
                }

                long total = 0;
                try (BoundedStream in = new BoundedStream(
                        resp.body(), current, DOWNLOAD_STALL_SECS, DOWNLOAD_DEADLINE_SECS, STALL_MIN_BYTES);
                     FileChannel ch = FileChannel.open(partFile,
                             StandardOpenOption.CREATE, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
                    byte[] buf = new byte[64 * 1024];
                    int n;
                    while ((n = in.read(buf)) > 0) {
                        total += n;
                        if (total > expectedSize) {
                            throw new BootSecurityException(
                                    "Core JAR download exceeded expected size (" + expectedSize + " bytes)");
                        }
                        md.update(buf, 0, n);
                        ByteBuffer bb = ByteBuffer.wrap(buf, 0, n);
                        while (bb.hasRemaining()) ch.write(bb);
                    }
                    ch.force(true);
                } catch (Throwable t) {
                    try { Files.deleteIfExists(partFile); } catch (IOException ignored) {}
                    throw t;
                }

                if (total != expectedSize) {
                    try { Files.deleteIfExists(partFile); } catch (IOException ignored) {}
                    throw new BootSecurityException(
                            "Core JAR size mismatch: downloaded " + total + " bytes, expected " + expectedSize);
                }
                String actualSha = HexFormat.of().formatHex(md.digest());
                if (!actualSha.equals(expectedSha256)) {
                    try { Files.deleteIfExists(partFile); } catch (IOException ignored) {}
                    throw new BootSecurityException(
                            "Core JAR SHA-256 mismatch: downloaded " + actualSha + ", expected " + expectedSha256);
                }
                atomicMove(partFile, destFile);
                return;
            }
            throw new IOException("Too many redirects for " + uri);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("interrupted", e);
        }
    }

    static void atomicWrite(Path dest, byte[] bytes) throws IOException {
        Path parent = dest.toAbsolutePath().normalize().getParent();
        if (parent != null) Files.createDirectories(parent);
        Path tmp = Files.createTempFile(parent, "." + dest.getFileName() + ".", ".tmp");
        try {
            try (FileChannel ch = FileChannel.open(tmp,
                    StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
                ByteBuffer bb = ByteBuffer.wrap(bytes);
                while (bb.hasRemaining()) ch.write(bb);
                ch.force(true);
            }
            atomicMove(tmp, dest);
        } catch (Throwable t) {
            try { Files.deleteIfExists(tmp); } catch (IOException ignored) {}
            throw t;
        }
    }

    static void atomicMove(Path from, Path to) throws IOException {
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
                    throw new IOException("interrupted moving " + to, ie);
                }
            }
        }
        if (last != null) throw last;
    }
}
