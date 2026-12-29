package com.cl3t4p.packsync.boot;

import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithContext;
import org.bouncycastle.crypto.signers.MLDSASigner;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Bootstrapper-side hybrid Ed25519 + ML-DSA-87 (FIPS 204) threshold verifier.
 * Uses the bootstrapper's own relocated Bouncy Castle copy ({@code com.cl3t4p.packsync.boot.shaded.org.bouncycastle.*}),
 * completely isolated from the updatable core's Bouncy Castle copy.
 */
public final class BootCrypto {
    public static final String CTX_ROOT = "packsync-root-v1";
    public static final String CTX_KEYS = "packsync-keys-v1";
    public static final String CTX_CLIENT = "packsync-client-v1";
    private static final String ENVELOPE_FORMAT = "packsync-signed-v1";
    private static final String HYBRID_ALG = "ed25519+ml-dsa-87";

    private static final int ED25519_PK_LEN = 32;
    private static final int ED25519_SIG_LEN = 64;
    private static final int MLDSA87_PK_LEN = 2592;
    private static final int MLDSA87_SIG_LEN = 4627;
    private static final int MAX_SIGNATURES_PER_ENVELOPE = 16;
    private static final long MAX_CORE_JAR_BYTES = 64L * 1024 * 1024;
    private static final Set<String> VALID_ROLES = Set.of("client", "pack", "index");

    private static final byte[] ED25519_SPKI_PREFIX = HexFormat.of().parseHex("302a300506032b6570032100");

    public static final class BootKey {
        public final String keyId;
        public final String label;
        public final Set<String> roles;
        final PublicKey ed25519Pub;
        final MLDSAPublicKeyParameters mlDsa87Pub;

        BootKey(String keyId, String label, Set<String> roles,
                PublicKey ed25519Pub, MLDSAPublicKeyParameters mlDsa87Pub) {
            this.keyId = keyId;
            this.label = label;
            this.roles = Collections.unmodifiableSet(new LinkedHashSet<>(roles));
            this.ed25519Pub = ed25519Pub;
            this.mlDsa87Pub = mlDsa87Pub;
        }
    }

    public static final class VerifiedRoot {
        public final long version;
        public final String origin;
        public final int threshold;
        public final List<BootKey> keys;
        public final String rawJson;

        VerifiedRoot(long version, String origin, int threshold, List<BootKey> keys, String rawJson) {
            this.version = version;
            this.origin = origin;
            this.threshold = threshold;
            this.keys = Collections.unmodifiableList(new ArrayList<>(keys));
            this.rawJson = rawJson;
        }
    }

    public static final class VerifiedKeyset {
        public final long revision;
        public final String origin;
        public final Instant expires;
        public final int clientThreshold;
        public final List<BootKey> clientKeys;
        public final String innerJson;
        public final String rawEnvelopeJson;

        VerifiedKeyset(long revision, String origin, Instant expires, int clientThreshold,
                       List<BootKey> clientKeys, String innerJson, String rawEnvelopeJson) {
            this.revision = revision;
            this.origin = origin;
            this.expires = expires;
            this.clientThreshold = clientThreshold;
            this.clientKeys = Collections.unmodifiableList(new ArrayList<>(clientKeys));
            this.innerJson = innerJson;
            this.rawEnvelopeJson = rawEnvelopeJson;
        }
    }

    public static final class VerifiedRelease {
        public final long revision;
        public final String version;
        public final String origin;
        public final Instant expires;
        public final int minJava;
        public final String sha256;
        public final long size;
        public final URI url;

        VerifiedRelease(long revision, String version, String origin, Instant expires,
                        int minJava, String sha256, long size, URI url) {
            this.revision = revision;
            this.version = version;
            this.origin = origin;
            this.expires = expires;
            this.minJava = minJava;
            this.sha256 = sha256;
            this.size = size;
            this.url = url;
        }
    }

    public record VerifiedEnvelope(byte[] payloadBytes, List<String> verifiedKeyIds) {}

    private BootCrypto() {}

    public static String canonicalOrigin(URI uri) throws BootSecurityException {
        if (uri == null || uri.getScheme() == null || uri.getHost() == null || uri.getHost().isBlank()) {
            throw new BootSecurityException("Invalid URL (missing scheme/host): " + uri);
        }
        String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
        String host = uri.getHost().toLowerCase(Locale.ROOT);
        int port = uri.getPort();
        boolean defaultPort = port < 0 || ("https".equals(scheme) && port == 443) || ("http".equals(scheme) && port == 80);
        return scheme + "://" + host + (defaultPort ? "" : ":" + port);
    }

    public static VerifiedEnvelope verifyEnvelopeThreshold(
            String rawEnvelopeJson,
            String expectedCtx,
            List<BootKey> allowedKeys,
            int threshold
    ) throws BootSecurityException {
        if (threshold < 1) {
            throw new BootSecurityException("Invalid signature threshold: " + threshold);
        }
        if (allowedKeys == null || allowedKeys.isEmpty()) {
            throw new BootSecurityException("No allowed keys configured for " + expectedCtx);
        }
        Map<String, Object> env;
        try {
            env = BootJson.parseObjectStrict(rawEnvelopeJson);
        } catch (IllegalArgumentException e) {
            throw new BootSecurityException("Signed envelope is not valid JSON: " + e.getMessage(), e);
        }
        if (!ENVELOPE_FORMAT.equals(env.get("format"))) {
            throw new BootSecurityException("Unsupported envelope format (expected " + ENVELOPE_FORMAT + ")");
        }
        String payloadB64 = str(env.get("payload_b64"));
        if (payloadB64 == null) {
            throw new BootSecurityException("Signed envelope missing payload_b64");
        }
        byte[] rawPayload = decodeBase64(payloadB64, "payload_b64");

        Object sigsObj = env.get("signatures");
        if (!(sigsObj instanceof List<?> sigList) || sigList.isEmpty()) {
            throw new BootSecurityException("Signed envelope has no signatures");
        }
        if (sigList.size() > MAX_SIGNATURES_PER_ENVELOPE) {
            throw new BootSecurityException("Signed envelope has too many signatures (" + sigList.size() + ")");
        }

        byte[] ctxBytes = expectedCtx.getBytes(StandardCharsets.UTF_8);
        if (ctxBytes.length > 255) {
            throw new BootSecurityException("Domain context too long");
        }

        Set<String> seenKeyIds = new HashSet<>();
        List<String> verifiedKeyIds = new ArrayList<>();
        String lastFailure = "no signature matched allowed keys";

        for (Object item : sigList) {
            if (!(item instanceof Map<?, ?> sm)) {
                throw new BootSecurityException("Malformed signature entry");
            }
            String kid = str(sm.get("key_id"));
            String alg = str(sm.get("alg"));
            if (kid == null) {
                throw new BootSecurityException("Signature entry missing key_id");
            }
            if (!seenKeyIds.add(kid.toLowerCase(Locale.ROOT))) {
                throw new BootSecurityException("Duplicate signature key_id '" + kid + "' in envelope");
            }
            if (!HYBRID_ALG.equals(alg)) continue;

            BootKey key = null;
            for (BootKey k : allowedKeys) {
                if (k.keyId.equals(kid)) {
                    key = k;
                    break;
                }
            }
            if (key == null) continue;

            String edB64 = str(sm.get("ed25519"));
            String mlB64 = str(sm.get("ml_dsa_87"));
            if (edB64 == null || mlB64 == null) {
                lastFailure = "incomplete hybrid signature for key " + kid;
                continue;
            }
            byte[] edSig;
            byte[] mlSig;
            try {
                edSig = decodeBase64(edB64, "ed25519 signature");
                mlSig = decodeBase64(mlB64, "ml_dsa_87 signature");
            } catch (BootSecurityException ex) {
                lastFailure = ex.getMessage();
                continue;
            }
            if (edSig.length != ED25519_SIG_LEN || mlSig.length != MLDSA87_SIG_LEN) {
                lastFailure = "invalid signature length for key " + kid;
                continue;
            }
            boolean edOk = verifyEd25519(key.ed25519Pub, ctxBytes, rawPayload, edSig);
            boolean mlOk = verifyMlDsa87(key.mlDsa87Pub, ctxBytes, rawPayload, mlSig);
            if (edOk && mlOk) {
                verifiedKeyIds.add(key.keyId);
            } else {
                lastFailure = "hybrid signature failed for key " + kid + " (ed25519=" + edOk + ", ml-dsa-87=" + mlOk + ")";
            }
        }

        if (verifiedKeyIds.size() < threshold) {
            throw new BootSecurityException(
                    "Threshold verification failed for " + expectedCtx + ": got " + verifiedKeyIds.size()
                            + ", need " + threshold + " (" + lastFailure + ")");
        }
        return new VerifiedEnvelope(rawPayload, verifiedKeyIds);
    }

    /** Parses a pinned root resource (either signed {@code packsync-signed-v1} envelope or raw RootPayload JSON). */
    public static VerifiedRoot parsePinnedRoot(String rawJson, String source) throws BootSecurityException {
        Map<String, Object> top;
        try {
            top = BootJson.parseObjectStrict(rawJson);
        } catch (IllegalArgumentException e) {
            throw new BootSecurityException("Malformed pinned root (" + source + "): " + e.getMessage(), e);
        }
        if (ENVELOPE_FORMAT.equals(top.get("format"))) {
            String payloadB64 = str(top.get("payload_b64"));
            if (payloadB64 == null) throw new BootSecurityException("Pinned root envelope missing payload_b64");
            String innerStr = new String(decodeBase64(payloadB64, "root payload_b64"), StandardCharsets.UTF_8);
            VerifiedRoot parsed = parseRootPayload(innerStr, null, rawJson);
            // Verify pinned root self-signatures against its own keys & threshold
            verifyEnvelopeThreshold(rawJson, CTX_ROOT, parsed.keys, parsed.threshold);
            return parsed;
        }
        return parseRootPayload(rawJson, null, rawJson);
    }

    public static VerifiedRoot verifyRootTransition(
            VerifiedRoot current,
            String nextEnvelopeJson,
            String expectedOrigin
    ) throws BootSecurityException {
        // 1. Authorized handoff from current root
        VerifiedEnvelope env = verifyEnvelopeThreshold(nextEnvelopeJson, CTX_ROOT, current.keys, current.threshold);
        String innerStr = new String(env.payloadBytes(), StandardCharsets.UTF_8);
        String originCheck = expectedOrigin != null ? expectedOrigin : current.origin;
        VerifiedRoot next = parseRootPayload(innerStr, originCheck, nextEnvelopeJson);
        if (next.version != current.version + 1) {
            throw new BootSecurityException(
                    "Non-sequential root version: got v" + next.version + ", expected v" + (current.version + 1));
        }
        // 2. Proof of possession of new root keys
        verifyEnvelopeThreshold(nextEnvelopeJson, CTX_ROOT, next.keys, next.threshold);
        return next;
    }

    private static VerifiedRoot parseRootPayload(String innerJson, String expectedOrigin, String rawSourceJson)
            throws BootSecurityException {
        Map<String, Object> m;
        try {
            m = BootJson.parseObjectStrict(innerJson);
        } catch (IllegalArgumentException e) {
            throw new BootSecurityException("Invalid root payload JSON: " + e.getMessage(), e);
        }
        if (!(m.get("schema") instanceof Long s) || s != 1L) {
            throw new BootSecurityException("Unsupported root schema: " + m.get("schema"));
        }
        if (!(m.get("version") instanceof Long v) || v < 1L) {
            throw new BootSecurityException("Invalid root version: " + m.get("version"));
        }
        String origin = validateOrigin(str(m.get("origin")), expectedOrigin);
        parseTimestamp(str(m.get("generated")), "root.generated");
        if (!(m.get("threshold") instanceof Long thrL) || thrL < 1L || thrL > Integer.MAX_VALUE) {
            throw new BootSecurityException("Invalid root threshold: " + m.get("threshold"));
        }
        int threshold = (int) thrL.longValue();
        Object rawKeys = m.get("keys");
        if (!(rawKeys instanceof List<?> list) || list.size() < threshold) {
            throw new BootSecurityException("Root key count is below threshold " + threshold);
        }
        List<BootKey> keys = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (Object item : list) {
            BootKey k = parseKey(item, Set.of("root"));
            if (!seen.add(k.keyId)) {
                throw new BootSecurityException("Duplicate key_id '" + k.keyId + "' in root metadata");
            }
            keys.add(k);
        }
        return new VerifiedRoot(v, origin, threshold, keys, rawSourceJson);
    }

    public static VerifiedKeyset verifyKeyset(
            String envelopeJson,
            VerifiedRoot currentRoot,
            String expectedOrigin,
            long minRevision,
            boolean checkExpiry
    ) throws BootSecurityException {
        VerifiedEnvelope env = verifyEnvelopeThreshold(envelopeJson, CTX_KEYS, currentRoot.keys, currentRoot.threshold);
        String innerStr = new String(env.payloadBytes(), StandardCharsets.UTF_8);
        Map<String, Object> m;
        try {
            m = BootJson.parseObjectStrict(innerStr);
        } catch (IllegalArgumentException e) {
            throw new BootSecurityException("Invalid keys.json payload: " + e.getMessage(), e);
        }
        if (!(m.get("schema") instanceof Long s) || s != 1L) {
            throw new BootSecurityException("Unsupported keys.json schema: " + m.get("schema"));
        }
        if (!(m.get("revision") instanceof Long rev) || rev < 1L) {
            throw new BootSecurityException("Invalid keys.json revision: " + m.get("revision"));
        }
        if (rev < minRevision) {
            throw new BootSecurityException(
                    "Rollback detected for /client/keys.json: server offered revision " + rev
                            + ", local verified revision is " + minRevision);
        }
        String originCheck = expectedOrigin != null ? expectedOrigin : currentRoot.origin;
        String origin = validateOrigin(str(m.get("origin")), originCheck);
        parseTimestamp(str(m.get("generated")), "keys.generated");
        Instant expires = parseTimestamp(str(m.get("expires")), "keys.expires");
        if (checkExpiry && Instant.now().isAfter(expires)) {
            throw new BootSecurityException(
                    "Operational keyset (/client/keys.json) expired at " + m.get("expires")
                            + " (refusing stale/frozen keys)");
        }

        if (!(m.get("thresholds") instanceof Map<?, ?> thr)) {
            throw new BootSecurityException("keys.json missing thresholds");
        }
        int clientThr = requirePosInt(thr.get("client"), "thresholds.client");
        int packThr = requirePosInt(thr.get("pack"), "thresholds.pack");
        int indexThr = requirePosInt(thr.get("index"), "thresholds.index");

        if (!(m.get("keys") instanceof List<?> list) || list.isEmpty()) {
            throw new BootSecurityException("keys.json contains no keys");
        }
        List<BootKey> clientKeys = new ArrayList<>();
        int packCount = 0;
        int indexCount = 0;
        Set<String> seen = new HashSet<>();
        for (Object item : list) {
            if (!(item instanceof Map<?, ?> km)) {
                throw new BootSecurityException("Malformed key entry in keys.json");
            }
            if (!(km.get("roles") instanceof List<?> rList) || rList.isEmpty()) {
                throw new BootSecurityException("Operational key missing roles in keys.json");
            }
            Set<String> roles = new LinkedHashSet<>();
            for (Object r : rList) {
                if (!(r instanceof String rs) || !VALID_ROLES.contains(rs)) {
                    throw new BootSecurityException("Invalid role '" + r + "' in keys.json");
                }
                roles.add(rs);
            }
            BootKey k = parseKey(item, roles);
            if (!seen.add(k.keyId)) {
                throw new BootSecurityException("Duplicate key_id '" + k.keyId + "' in keys.json");
            }
            if (roles.contains("client")) clientKeys.add(k);
            if (roles.contains("pack")) packCount++;
            if (roles.contains("index")) indexCount++;
        }
        if (clientKeys.size() < clientThr) {
            throw new BootSecurityException("keys.json has fewer 'client' keys than threshold " + clientThr);
        }
        if (packCount < packThr) {
            throw new BootSecurityException("keys.json has fewer 'pack' keys than threshold " + packThr);
        }
        if (indexCount < indexThr) {
            throw new BootSecurityException("keys.json has fewer 'index' keys than threshold " + indexThr);
        }
        return new VerifiedKeyset(rev, origin, expires, clientThr, clientKeys, innerStr, envelopeJson);
    }

    public static VerifiedRelease verifyClientRelease(
            String envelopeJson,
            VerifiedKeyset keyset,
            String expectedOrigin,
            long minRevision,
            boolean checkExpiry
    ) throws BootSecurityException {
        VerifiedEnvelope env = verifyEnvelopeThreshold(envelopeJson, CTX_CLIENT, keyset.clientKeys, keyset.clientThreshold);
        String innerStr = new String(env.payloadBytes(), StandardCharsets.UTF_8);
        Map<String, Object> m;
        try {
            m = BootJson.parseObjectStrict(innerStr);
        } catch (IllegalArgumentException e) {
            throw new BootSecurityException("Invalid release.json payload: " + e.getMessage(), e);
        }
        if (!(m.get("schema") instanceof Long s) || s != 1L) {
            throw new BootSecurityException("Unsupported release.json schema: " + m.get("schema"));
        }
        if (!(m.get("revision") instanceof Long rev) || rev < 1L) {
            throw new BootSecurityException("Invalid release.json revision: " + m.get("revision"));
        }
        if (rev < minRevision) {
            throw new BootSecurityException(
                    "Rollback detected for /client/release.json: server offered revision " + rev
                            + ", local verified revision is " + minRevision);
        }
        String version = str(m.get("version"));
        if (version == null || version.length() > 64) {
            throw new BootSecurityException("Invalid release.json version");
        }
        String originCheck = expectedOrigin != null ? expectedOrigin : keyset.origin;
        String origin = validateOrigin(str(m.get("origin")), originCheck);
        parseTimestamp(str(m.get("generated")), "release.generated");
        Instant expires = parseTimestamp(str(m.get("expires")), "release.expires");
        if (checkExpiry && Instant.now().isAfter(expires)) {
            throw new BootSecurityException(
                    "Client release (/client/release.json) expired at " + m.get("expires")
                            + " (refusing stale/frozen release)");
        }
        int minJava = requirePosInt(m.get("min_java"), "release.min_java");
        if (minJava < 17) {
            throw new BootSecurityException("Invalid release.min_java: " + minJava);
        }
        String sha = str(m.get("sha256"));
        if (sha == null || !sha.matches("[0-9a-f]{64}")) {
            throw new BootSecurityException("Invalid release.sha256: " + sha);
        }
        if (!(m.get("size") instanceof Long sz) || sz < 1L || sz > MAX_CORE_JAR_BYTES) {
            throw new BootSecurityException("Invalid release.size: " + m.get("size"));
        }
        String urlStr = str(m.get("url"));
        if (urlStr == null) throw new BootSecurityException("release.json missing url");
        URI url;
        try {
            url = URI.create(urlStr);
        } catch (IllegalArgumentException e) {
            throw new BootSecurityException("Malformed release.url: " + urlStr, e);
        }
        BootHttp.checkTransportSecurity(url);
        if (!canonicalOrigin(url).equals(origin)) {
            throw new BootSecurityException(
                    "release.url origin '" + canonicalOrigin(url) + "' does not match origin '" + origin + "'");
        }
        String expectedUrl = origin + "/files/" + sha;
        if (!urlStr.equals(expectedUrl)) {
            throw new BootSecurityException(
                    "release.url '" + urlStr + "' must equal canonical blob URL '" + expectedUrl + "'");
        }
        return new VerifiedRelease(rev, version, origin, expires, minJava, sha, sz, url);
    }

    private static String validateOrigin(String origin, String expectedOrigin) throws BootSecurityException {
        if (origin == null) throw new BootSecurityException("Missing origin field");
        URI u;
        try {
            u = URI.create(origin);
        } catch (IllegalArgumentException e) {
            throw new BootSecurityException("Malformed origin: " + origin, e);
        }
        BootHttp.checkTransportSecurity(u);
        String canon = canonicalOrigin(u);
        if (!origin.equals(canon)) {
            throw new BootSecurityException("Origin must be canonical scheme://host[:port]: " + origin);
        }
        if (expectedOrigin != null && !canon.equals(expectedOrigin)) {
            throw new BootSecurityException("Origin mismatch: got '" + canon + "', expected '" + expectedOrigin + "'");
        }
        return canon;
    }

    private static Instant parseTimestamp(String ts, String field) throws BootSecurityException {
        if (ts == null) throw new BootSecurityException("Missing required timestamp: " + field);
        try {
            return OffsetDateTime.parse(ts).toInstant();
        } catch (DateTimeParseException e) {
            throw new BootSecurityException("Invalid RFC3339 timestamp for " + field + ": " + ts, e);
        }
    }

    private static int requirePosInt(Object o, String field) throws BootSecurityException {
        if (!(o instanceof Long l) || l < 1L || l > Integer.MAX_VALUE) {
            throw new BootSecurityException("Invalid " + field + ": " + o);
        }
        return (int) l.longValue();
    }

    private static BootKey parseKey(Object item, Set<String> roles) throws BootSecurityException {
        if (!(item instanceof Map<?, ?> m)) {
            throw new BootSecurityException("Malformed key object");
        }
        String keyId = str(m.get("key_id"));
        String alg = str(m.get("alg"));
        String label = str(m.get("label"));
        String edB64 = str(m.get("ed25519"));
        String mlB64 = str(m.get("ml_dsa_87"));
        if (keyId == null || !HYBRID_ALG.equals(alg) || edB64 == null || mlB64 == null) {
            throw new BootSecurityException("Invalid or unsupported key entry");
        }
        byte[] edBytes = decodeBase64(edB64, "ed25519 pubkey");
        byte[] mlBytes = decodeBase64(mlB64, "ml_dsa_87 pubkey");
        if (edBytes.length != ED25519_PK_LEN || mlBytes.length != MLDSA87_PK_LEN) {
            throw new BootSecurityException("Invalid public key length for " + keyId);
        }
        String computed = computeKeyId(edBytes, mlBytes);
        if (!computed.equals(keyId)) {
            throw new BootSecurityException("Key ID mismatch: declared " + keyId + ", computed " + computed);
        }
        PublicKey edPub = decodeEd25519PublicKey(edBytes);
        MLDSAPublicKeyParameters mlPub = new MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_87, mlBytes);
        return new BootKey(computed, label, roles, edPub, mlPub);
    }

    private static boolean verifyEd25519(PublicKey pub, byte[] ctx, byte[] payload, byte[] sigBytes) {
        try {
            Signature sig = Signature.getInstance("Ed25519");
            sig.initVerify(pub);
            sig.update((byte) ctx.length);
            sig.update(ctx);
            sig.update(payload);
            return sig.verify(sigBytes);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    private static boolean verifyMlDsa87(MLDSAPublicKeyParameters pub, byte[] ctx, byte[] payload, byte[] sigBytes) {
        try {
            MLDSASigner verifier = new MLDSASigner();
            verifier.init(false, new ParametersWithContext(pub, ctx));
            verifier.update(payload, 0, payload.length);
            return verifier.verifySignature(sigBytes);
        } catch (RuntimeException e) {
            return false;
        }
    }

    private static PublicKey decodeEd25519PublicKey(byte[] raw32) throws BootSecurityException {
        try {
            byte[] spki = new byte[ED25519_SPKI_PREFIX.length + raw32.length];
            System.arraycopy(ED25519_SPKI_PREFIX, 0, spki, 0, ED25519_SPKI_PREFIX.length);
            System.arraycopy(raw32, 0, spki, ED25519_SPKI_PREFIX.length, raw32.length);
            return KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(spki));
        } catch (GeneralSecurityException e) {
            throw new BootSecurityException("Invalid Ed25519 public key: " + e.getMessage(), e);
        }
    }

    public static String computeKeyId(byte[] edPk, byte[] mlPk) throws BootSecurityException {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update("packsync-key-v1\0".getBytes(StandardCharsets.UTF_8));
            md.update(edPk);
            md.update(mlPk);
            byte[] digest = md.digest();
            byte[] first16 = new byte[16];
            System.arraycopy(digest, 0, first16, 0, 16);
            return HexFormat.of().formatHex(first16);
        } catch (GeneralSecurityException e) {
            throw new BootSecurityException("SHA-256 unavailable", e);
        }
    }

    public static String sha256(Path file) throws IOException {
        try (InputStream in = Files.newInputStream(file)) {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[64 * 1024];
            int n;
            while ((n = in.read(buf)) > 0) md.update(buf, 0, n);
            return HexFormat.of().formatHex(md.digest());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public static String sha256(byte[] data) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(data));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] decodeBase64(String s, String what) throws BootSecurityException {
        try {
            return Base64.getDecoder().decode(s);
        } catch (IllegalArgumentException e) {
            throw new BootSecurityException("Invalid base64 for " + what + ": " + e.getMessage(), e);
        }
    }

    private static String str(Object o) {
        return o instanceof String s && !s.isBlank() ? s : null;
    }
}
