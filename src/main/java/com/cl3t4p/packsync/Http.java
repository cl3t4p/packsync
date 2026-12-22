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
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/** Downloads that a broken or hostile server can't make endless: limited in size, in total time and in slowness. */
final class Http {
    /** Manifests and other JSON. */
    static final long MAX_JSON = 16L << 20;
    /** A mod whose size the manifest doesn't give, or a mod loader's installer. */
    static final long MAX_FILE = 1L << 30;
    /** A download is dropped if less than this arrives within STALL_SECONDS. */
    private static final long STALL_BYTES = 16 << 10;
    private static final int STALL_SECONDS = 30;

    private static final HttpClient CLIENT = HttpClient.newBuilder()
            .followRedirects(HttpClient.Redirect.NORMAL) // never from https to http
            .connectTimeout(Duration.ofSeconds(10))
            .build();
    private static final ScheduledExecutorService WATCHDOG = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "packsync-watchdog");
        t.setDaemon(true);
        return t;
    });

    private Http() {}

    /** What was downloaded, and the address it came from after redirects. */
    record Document(URI uri, byte[] body) {}

    static byte[] get(URI uri, long maxBytes, int maxSeconds) throws IOException {
        return fetch(uri, maxBytes, maxSeconds).body();
    }

    static Document fetch(URI uri, long maxBytes, int maxSeconds) throws IOException {
        try (Limited in = connect(uri, maxBytes, maxSeconds)) {
            return new Document(in.source, in.readAllBytes());
        }
    }

    /** Reading fails after maxBytes or maxSeconds, or when the server stops sending. */
    static InputStream open(URI uri, long maxBytes, int maxSeconds) throws IOException {
        return connect(uri, maxBytes, maxSeconds);
    }

    private static Limited connect(URI uri, long maxBytes, int maxSeconds) throws IOException {
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (scheme.equals("file")) return new Limited(Files.newInputStream(Path.of(uri)), uri, uri, maxBytes, 0);
        if (!scheme.equals("http") && !scheme.equals("https")) throw new IOException("Unsupported URL scheme: " + uri);
        HttpRequest req = HttpRequest.newBuilder(uri)
                .timeout(Duration.ofSeconds(60)) // only until the headers arrive
                .header("User-Agent", "packsync/" + Main.VERSION)
                .header("Cache-Control", "no-cache")
                .GET().build();
        HttpResponse<InputStream> resp;
        try {
            resp = CLIENT.send(req, HttpResponse.BodyHandlers.ofInputStream());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("interrupted", e);
        }
        if (resp.statusCode() != 200) {
            resp.body().close();
            throw new IOException("HTTP " + resp.statusCode() + " for " + uri);
        }
        return new Limited(resp.body(), uri, resp.uri(), maxBytes, maxSeconds);
    }

    private static final class Limited extends InputStream {
        private final InputStream in;
        private final URI uri;
        /** uri after redirects. */
        final URI source;
        private final long maxBytes;
        private final AtomicLong received = new AtomicLong();
        private final ScheduledFuture<?> stall, deadline;
        private volatile String aborted;
        private long lastReceived;

        /** maxSeconds 0: a local file, no time limits. */
        Limited(InputStream in, URI uri, URI source, long maxBytes, int maxSeconds) {
            this.in = in;
            this.uri = uri;
            this.source = source;
            this.maxBytes = maxBytes;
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
            if (n > 0 && received.addAndGet(n) > maxBytes)
                throw new IOException("The server sent more than the expected " + maxBytes + " bytes: " + uri);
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
