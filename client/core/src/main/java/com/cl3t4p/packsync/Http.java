package com.cl3t4p.packsync;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Locale;
import java.util.OptionalLong;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Hardened downloads: bounded in size, total time, slowness, and redirects,
 * with per-hop transport security and optional host allowlisting.
 */
final class Http {
    /** Signed manifests, indexes, and other JSON. */
    static final long MAX_JSON = 32L << 20;
    /** A mod or a mod loader's installer. */
    static final long MAX_FILE = 1L << 30;
    /** A download is dropped if less than this arrives within STALL_SECONDS. */
    private static final long STALL_BYTES = 16 << 10;
    private static final int STALL_SECONDS = 30;
    private static final int MAX_REDIRECTS = 5;

    private static final HttpClient CLIENT = HttpClient.newBuilder()
            .followRedirects(HttpClient.Redirect.NEVER)
            .connectTimeout(Duration.ofSeconds(10))
            .build();
    private static final ScheduledExecutorService WATCHDOG = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "packsync-watchdog");
        t.setDaemon(true);
        return t;
    });

    private Http() {}

    static void shutdown() {
        WATCHDOG.shutdownNow();
    }

    /** What was downloaded, and the address it came from after redirects. */
    record Document(URI uri, byte[] body) {}

    static byte[] get(URI uri, long maxBytes, int maxSeconds) throws IOException {
        return fetch(uri, maxBytes, maxSeconds, false, null).body();
    }

    static byte[] get(URI uri, long maxBytes, int maxSeconds, Set<String> allowedHosts) throws IOException {
        return fetch(uri, maxBytes, maxSeconds, false, allowedHosts).body();
    }

    static Document fetch(URI uri, long maxBytes, int maxSeconds, boolean allowFileScheme, Set<String> allowedHosts)
            throws IOException {
        try (Limited in = connect(uri, maxBytes, maxSeconds, allowFileScheme, allowedHosts, true)) {
            return new Document(in.source, in.readAllBytes());
        }
    }

    /** Reading fails after maxBytes or maxSeconds, or when the server stops sending. */
    static Limited open(URI uri, long maxBytes, int maxSeconds, boolean allowFileScheme, Set<String> allowedHosts)
            throws IOException {
        return connect(uri, maxBytes, maxSeconds, allowFileScheme, allowedHosts, false);
    }

    private static Limited connect(
            URI uri,
            long maxBytes,
            int maxSeconds,
            boolean allowFileScheme,
            Set<String> allowedHosts,
            boolean securityOnOverflow
    ) throws IOException {
        Sync.checkTransportSecurity(uri, allowFileScheme);
        String initialScheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (initialScheme.equals("file")) {
            Path p = Path.of(uri);
            long size = Files.size(p);
            if (securityOnOverflow && size > maxBytes) {
                throw new SecurityViolationException(
                        "Response exceeds maximum allowed size (" + maxBytes + " bytes): " + uri);
            }
            return new Limited(Files.newInputStream(p), uri, uri, OptionalLong.of(size), maxBytes, 0, securityOnOverflow);
        }
        if (!initialScheme.equals("http") && !initialScheme.equals("https")) {
            throw new IOException("Unsupported URL scheme: " + uri);
        }

        boolean requireHttps = initialScheme.equals("https");
        URI current = uri;
        try {
            for (int hop = 0; hop <= MAX_REDIRECTS; hop++) {
                Sync.checkTransportSecurity(current, false);
                if (allowedHosts != null) {
                    String host = current.getHost() == null ? "" : current.getHost().toLowerCase(Locale.ROOT);
                    if (!allowedHosts.contains(host)) {
                        throw new SecurityViolationException(
                                "Refusing unallowlisted host '" + host + "' for " + current);
                    }
                }
                HttpRequest req = HttpRequest.newBuilder(current)
                        .timeout(Duration.ofSeconds(60)) // only until the headers arrive
                        .header("User-Agent", "packsync/" + Main.VERSION)
                        .header("Cache-Control", "no-cache")
                        .GET().build();
                HttpResponse<InputStream> resp = CLIENT.send(req, HttpResponse.BodyHandlers.ofInputStream());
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
                    Sync.checkTransportSecurity(next, false);
                    current = next;
                    continue;
                }
                if (code != 200) {
                    resp.body().close();
                    throw new IOException("HTTP " + code + " for " + current);
                }
                OptionalLong cl = resp.headers().firstValueAsLong("Content-Length");
                if (securityOnOverflow && cl.isPresent() && cl.getAsLong() > maxBytes) {
                    resp.body().close();
                    throw new SecurityViolationException(
                            "Response exceeds maximum allowed size (" + maxBytes + " bytes): " + current);
                }
                return new Limited(resp.body(), uri, current, cl, maxBytes, maxSeconds, securityOnOverflow);
            }
            throw new IOException("Too many redirects for " + uri);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("interrupted", e);
        }
    }

    static final class Limited extends InputStream {
        private final InputStream in;
        private final URI uri;
        /** uri after redirects. */
        final URI source;
        final OptionalLong contentLength;
        private final long maxBytes;
        private final boolean securityOnOverflow;
        private final AtomicLong received = new AtomicLong();
        private final ScheduledFuture<?> stall, deadline;
        private volatile String aborted;
        private long lastReceived;

        /** maxSeconds 0: a local file, no time limits. */
        Limited(InputStream in, URI uri, URI source, OptionalLong contentLength,
                long maxBytes, int maxSeconds, boolean securityOnOverflow) {
            this.in = in;
            this.uri = uri;
            this.source = source;
            this.contentLength = contentLength;
            this.maxBytes = maxBytes;
            this.securityOnOverflow = securityOnOverflow;
            if (maxSeconds == 0) {
                stall = deadline = null;
                return;
            }
            stall = WATCHDOG.scheduleWithFixedDelay(() -> {
                long now = received.get();
                if (now - lastReceived < STALL_BYTES) abort("The server stopped sending");
                lastReceived = now;
            }, STALL_SECONDS, STALL_SECONDS, TimeUnit.SECONDS);
            deadline = WATCHDOG.schedule(() -> abort("The download took more than " + maxSeconds + " s"),
                    maxSeconds, TimeUnit.SECONDS);
        }

        /** Closing the stream wakes up a read that is waiting for data; read() then reports the reason. */
        private void abort(String reason) {
            aborted = reason;
            try { in.close(); } catch (IOException ignored) { }
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            int n;
            try {
                n = in.read(b, off, len);
            } catch (IOException e) {
                if (aborted != null) throw new IOException(aborted + ": " + uri, e);
                throw e;
            }
            if (aborted != null) throw new IOException(aborted + ": " + uri);
            if (n > 0 && received.addAndGet(n) > maxBytes) {
                String msg = "The server sent more than the expected " + maxBytes + " bytes: " + uri;
                if (securityOnOverflow) throw new SecurityViolationException(msg);
                throw new IOException(msg);
            }
            return n;
        }

        @Override
        public int read() throws IOException {
            byte[] one = new byte[1];
            return read(one, 0, 1) < 0 ? -1 : one[0] & 0xff;
        }

        @Override
        public void close() throws IOException {
            if (stall != null) {
                stall.cancel(false);
                deadline.cancel(false);
            }
            in.close();
        }
    }
}
