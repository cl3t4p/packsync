package com.cl3t4p.packsync;

import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithContext;
import org.bouncycastle.crypto.signers.MLDSASigner;

import java.io.IOException;
import java.io.InputStream;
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
 * Verifies hybrid Ed25519 + ML-DSA-87 (FIPS 204) signed envelopes ({@code packsync-signed-v1})
 * against either a verified dynamic operational keyset ({@code /client/keys.json}) or legacy
 * pinned public keys ({@code /packsync-keys.json} / {@code -Dpacksync.keys=<file>}).
 *
 * Both Ed25519 and ML-DSA-87 must verify (logical AND) over the exact decoded payload bytes,
 * and duplicate {@code key_id} entries within the same envelope are strictly rejected.
 */
public final class SignedPayload {
    public static final String CTX_MANIFEST = "packsync-manifest-v1";
    public static final String CTX_INDEX = "packsync-index-v1";
    public static final String KEYS_RESOURCE = "/packsync-keys.json";
    private static final String ENVELOPE_FORMAT = "packsync-signed-v1";
    private static final String KEYSET_FORMAT = "packsync-keys-v1";
    private static final String HYBRID_ALG = "ed25519+ml-dsa-87";

    private static final int ED25519_PK_LEN = 32;
    private static final int ED25519_SIG_LEN = 64;
    private static final int MLDSA87_PK_LEN = 2592;
    private static final int MLDSA87_SIG_LEN = 4627;
    private static final int MAX_SIGNATURES_PER_ENVELOPE = 16;

    /** ASN.1 X.509 SubjectPublicKeyInfo prefix for a 32-byte raw Ed25519 public key. */
    private static final byte[] ED25519_SPKI_PREFIX = HexFormat.of().parseHex("302a300506032b6570032100");
    private static final Set<String> ALL_ROLES = Set.of("client", "pack", "index");

    public static final class TrustedKey {
        public final String keyId;
        public final String label;
        public final Set<String> roles;
        /** Null means wildcard ("*") — allowed for all packs. */
        public final Set<String> packs;
        final PublicKey ed25519Pub;
        final MLDSAPublicKeyParameters mlDsa87Pub;

        TrustedKey(String keyId, String label, Set<String> roles, Set<String> packs,
                   PublicKey ed25519Pub, MLDSAPublicKeyParameters mlDsa87Pub) {
            this.keyId = keyId;
            this.label = label;
            this.roles = Collections.unmodifiableSet(new LinkedHashSet<>(roles));
            this.packs = packs == null ? null : Collections.unmodifiableSet(new LinkedHashSet<>(packs));
            this.ed25519Pub = ed25519Pub;
            this.mlDsa87Pub = mlDsa87Pub;
        }

        public boolean hasRole(String role) {
            return roles.contains(role);
        }

        public boolean allowsPack(String packName) {
            if (!hasRole("pack")) return false;
            return packs == null || packs.contains("*") || packs.contains(packName);
        }
    }

    public static final class Keyset {
        public final List<TrustedKey> keys;
        public final int clientThreshold;
        public final int packThreshold;
        public final int indexThreshold;

        public Keyset(List<TrustedKey> keys, int clientThreshold, int packThreshold, int indexThreshold) {
            this.keys = Collections.unmodifiableList(new ArrayList<>(keys));
            this.clientThreshold = Math.max(1, clientThreshold);
            this.packThreshold = Math.max(1, packThreshold);
            this.indexThreshold = Math.max(1, indexThreshold);
        }

        public List<TrustedKey> keysForRole(String role) {
            if (role == null) return keys;
            List<TrustedKey> out = new ArrayList<>();
            for (TrustedKey k : keys) {
                if (k.hasRole(role)) out.add(k);
            }
            return out;
        }

        public int thresholdForRole(String role) {
            if ("client".equals(role)) return clientThreshold;
            if ("pack".equals(role)) return packThreshold;
            if ("index".equals(role)) return indexThreshold;
            return 1;
        }

        public TrustedKey findById(String keyId) {
            for (TrustedKey k : keys) {
                if (k.keyId.equals(keyId)) return k;
            }
            return null;
        }
    }

    public static final class Verified {
        public final Map<String, Object> object;
        public final String keyId;
        public final List<String> verifiedKeyIds;
        public final long revision;

        Verified(Map<String, Object> object, List<String> verifiedKeyIds, long revision) {
            this.object = object;
            this.verifiedKeyIds = Collections.unmodifiableList(new ArrayList<>(verifiedKeyIds));
            this.keyId = verifiedKeyIds.get(0);
            this.revision = revision;
        }
    }

    private SignedPayload() {}

    public static Keyset loadDefaultKeyset() throws SecurityViolationException {
        return new Keyset(loadTrustedKeys(), 1, 1, 1);
    }

    /** Loads trusted keys from {@code -Dpacksync.keys=<path>} if set, else embedded {@code /packsync-keys.json}. */
    public static List<TrustedKey> loadTrustedKeys() throws SecurityViolationException {
        String override = System.getProperty("packsync.keys");
        String jsonText;
        String source;
        if (override != null && !override.isBlank()) {
            Path p = Path.of(override.trim());
            source = p.toString();
            try {
                jsonText = Files.readString(p, StandardCharsets.UTF_8);
            } catch (IOException e) {
                throw new SecurityViolationException("Cannot read signing keys from " + p + ": " + e.getMessage(), e);
            }
        } else {
            source = KEYS_RESOURCE;
            try (InputStream in = SignedPayload.class.getResourceAsStream(KEYS_RESOURCE)) {
                if (in == null) {
                    throw new SecurityViolationException(
                            "No trusted signing keys found: neither verified /client/keys.json nor " + KEYS_RESOURCE
                                    + " is available (or pass -Dpacksync.keys=<path>)");
                }
                jsonText = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            } catch (IOException e) {
                throw new SecurityViolationException("Cannot read embedded signing keys: " + e.getMessage(), e);
            }
        }
        return parseKeyBundle(jsonText, source);
    }

    public static List<TrustedKey> parseKeyBundle(String jsonText, String source) throws SecurityViolationException {
        Map<String, Object> root;
        try {
            root = Json.parseObjectStrict(jsonText);
        } catch (IllegalArgumentException e) {
            throw new SecurityViolationException("Malformed key bundle (" + source + "): " + e.getMessage(), e);
        }
        if (!KEYSET_FORMAT.equals(root.get("format"))) {
            throw new SecurityViolationException("Unsupported key bundle format in " + source);
        }
        Object rawKeys = root.get("keys");
        if (!(rawKeys instanceof List<?> list) || list.isEmpty()) {
            throw new SecurityViolationException("Key bundle (" + source + ") contains no keys");
        }
        List<TrustedKey> out = new ArrayList<>();
        for (Object item : list) {
            out.add(parseKeyEntry(item, source, ALL_ROLES, null));
        }
        return out;
    }

    /** Parses the inner JSON payload of a verified dynamic {@code /client/keys.json} operational keyset. */
    public static Keyset parseDynamicKeyset(String jsonText, String source) throws SecurityViolationException {
        Map<String, Object> root;
        try {
            root = Json.parseObjectStrict(jsonText);
        } catch (IllegalArgumentException e) {
            throw new SecurityViolationException("Malformed dynamic keyset (" + source + "): " + e.getMessage(), e);
        }
        Object schemaObj = root.get("schema");
        if (!(schemaObj instanceof Long sn) || sn != 1L) {
            throw new SecurityViolationException("Unsupported dynamic keyset schema in " + source + ": " + schemaObj);
        }
        Object thrObj = root.get("thresholds");
        if (!(thrObj instanceof Map<?, ?> tm)) {
            throw new SecurityViolationException("Dynamic keyset missing thresholds in " + source);
        }
        int clientThr = requirePosInt(tm.get("client"), "thresholds.client", source);
        int packThr = requirePosInt(tm.get("pack"), "thresholds.pack", source);
        int indexThr = requirePosInt(tm.get("index"), "thresholds.index", source);

        Object rawKeys = root.get("keys");
        if (!(rawKeys instanceof List<?> list) || list.isEmpty()) {
            throw new SecurityViolationException("Dynamic keyset (" + source + ") contains no keys");
        }
        List<TrustedKey> out = new ArrayList<>();
        Set<String> seenIds = new HashSet<>();
        for (Object item : list) {
            if (!(item instanceof Map<?, ?> m)) {
                throw new SecurityViolationException("Malformed key entry in " + source);
            }
            Object rolesObj = m.get("roles");
            if (!(rolesObj instanceof List<?> rList) || rList.isEmpty()) {
                throw new SecurityViolationException("Dynamic key missing roles in " + source);
            }
            Set<String> roles = new LinkedHashSet<>();
            for (Object r : rList) {
                if (!(r instanceof String rs) || !ALL_ROLES.contains(rs)) {
                    throw new SecurityViolationException("Invalid role '" + r + "' in " + source);
                }
                roles.add(rs);
            }
            Set<String> packs = null;
            Object packsObj = m.get("packs");
            if (packsObj != null) {
                if (!(packsObj instanceof List<?> pList)) {
                    throw new SecurityViolationException("Invalid packs field in " + source);
                }
                packs = new LinkedHashSet<>();
                for (Object p : pList) {
                    if (!(p instanceof String ps) || ps.isBlank()) {
                        throw new SecurityViolationException("Invalid pack scope entry in " + source);
                    }
                    packs.add(ps);
                }
            }
            TrustedKey tk = parseKeyEntry(item, source, roles, packs);
            if (!seenIds.add(tk.keyId)) {
                throw new SecurityViolationException("Duplicate key_id '" + tk.keyId + "' in " + source);
            }
            out.add(tk);
        }
        return new Keyset(out, clientThr, packThr, indexThr);
    }

    private static int requirePosInt(Object o, String field, String source) throws SecurityViolationException {
        if (!(o instanceof Long l) || l < 1L || l > Integer.MAX_VALUE) {
            throw new SecurityViolationException("Invalid " + field + " in " + source + ": " + o);
        }
        return (int) l.longValue();
    }

    private static TrustedKey parseKeyEntry(Object item, String source, Set<String> roles, Set<String> packs)
            throws SecurityViolationException {
        if (!(item instanceof Map<?, ?> m)) {
            throw new SecurityViolationException("Malformed key entry in " + source);
        }
        String keyId = str(m.get("key_id"));
        String alg = str(m.get("alg"));
        String label = str(m.get("label"));
        String edB64 = str(m.get("ed25519"));
        String mlB64 = str(m.get("ml_dsa_87"));
        if (keyId == null || !HYBRID_ALG.equals(alg) || edB64 == null || mlB64 == null) {
            throw new SecurityViolationException("Invalid or unsupported key entry in " + source);
        }
        byte[] edBytes = decodeBase64(edB64, "ed25519 public key");
        byte[] mlBytes = decodeBase64(mlB64, "ml_dsa_87 public key");
        if (edBytes.length != ED25519_PK_LEN || mlBytes.length != MLDSA87_PK_LEN) {
            throw new SecurityViolationException("Invalid key length in " + source + " for key " + keyId);
        }
        String computed = computeKeyId(edBytes, mlBytes);
        if (!computed.equals(keyId)) {
            throw new SecurityViolationException(
                    "Key ID mismatch in " + source + ": declared " + keyId + ", computed " + computed);
        }
        PublicKey edPub = decodeEd25519PublicKey(edBytes);
        MLDSAPublicKeyParameters mlPub = new MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_87, mlBytes);
        return new TrustedKey(computed, label, roles, packs, edPub, mlPub);
    }

    public static Verified verifyAndParseObject(String rawEnvelopeJson, String expectedCtx, List<TrustedKey> trustedKeys)
            throws SecurityViolationException {
        return verifyAndParseObject(rawEnvelopeJson, expectedCtx, new Keyset(trustedKeys, 1, 1, 1), null);
    }

    public static Verified verifyAndParseObject(
            String rawEnvelopeJson,
            String expectedCtx,
            Keyset keyset,
            String requiredRole
    ) throws SecurityViolationException {
        if (keyset == null) {
            throw new SecurityViolationException("No trusted signing keys configured");
        }
        List<TrustedKey> allowedKeys = keyset.keysForRole(requiredRole);
        int threshold = keyset.thresholdForRole(requiredRole);
        if (allowedKeys.isEmpty()) {
            throw new SecurityViolationException(
                    "No trusted signing keys configured for role '" + requiredRole + "'");
        }
        Map<String, Object> env;
        try {
            env = Json.parseObjectStrict(rawEnvelopeJson);
        } catch (IllegalArgumentException e) {
            throw new SecurityViolationException("Signed envelope is not valid JSON: " + e.getMessage(), e);
        }
        if (!ENVELOPE_FORMAT.equals(env.get("format"))) {
            throw new SecurityViolationException(
                    "Manifest/index is not signed with " + ENVELOPE_FORMAT + " (unsigned payloads are rejected)");
        }
        String payloadB64 = str(env.get("payload_b64"));
        if (payloadB64 == null) {
            throw new SecurityViolationException("Signed envelope missing payload_b64");
        }
        byte[] rawPayload = decodeBase64(payloadB64, "payload_b64");

        Object sigsObj = env.get("signatures");
        if (!(sigsObj instanceof List<?> sigList) || sigList.isEmpty()) {
            throw new SecurityViolationException("Signed envelope has no signatures");
        }
        if (sigList.size() > MAX_SIGNATURES_PER_ENVELOPE) {
            throw new SecurityViolationException(
                    "Signed envelope has too many signatures (" + sigList.size()
                            + " > " + MAX_SIGNATURES_PER_ENVELOPE + ")");
        }

        byte[] ctxBytes = expectedCtx.getBytes(StandardCharsets.UTF_8);
        if (ctxBytes.length > 255) {
            throw new SecurityViolationException("Context string too long");
        }

        Set<String> seenKeyIds = new HashSet<>();
        List<String> verifiedKeyIds = new ArrayList<>();
        String lastFailure = "no signature matched any trusted key";

        for (Object item : sigList) {
            if (!(item instanceof Map<?, ?> sm)) {
                throw new SecurityViolationException("Malformed signature entry in signed envelope");
            }
            String kid = str(sm.get("key_id"));
            String alg = str(sm.get("alg"));
            if (kid == null) {
                throw new SecurityViolationException("Signature entry missing key_id");
            }
            if (!seenKeyIds.add(kid.toLowerCase(Locale.ROOT))) {
                throw new SecurityViolationException(
                        "Duplicate signature key_id '" + kid + "' in signed envelope");
            }
            if (!HYBRID_ALG.equals(alg)) continue;

            TrustedKey key = null;
            for (TrustedKey tk : allowedKeys) {
                if (tk.keyId.equals(kid)) {
                    key = tk;
                    break;
                }
            }
            if (key == null) continue;

            String edSigB64 = str(sm.get("ed25519"));
            String mlSigB64 = str(sm.get("ml_dsa_87"));
            if (edSigB64 == null || mlSigB64 == null) {
                lastFailure = "incomplete hybrid signature for key " + kid;
                continue;
            }

            byte[] edSig;
            byte[] mlSig;
            try {
                edSig = decodeBase64(edSigB64, "ed25519 signature");
                mlSig = decodeBase64(mlSigB64, "ml_dsa_87 signature");
            } catch (SecurityViolationException ex) {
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
                lastFailure = "hybrid signature verification failed for key " + kid
                        + " (ed25519=" + edOk + ", ml-dsa-87=" + mlOk + ")";
            }
        }

        if (verifiedKeyIds.size() < threshold) {
            throw new SecurityViolationException(
                    "Signature verification failed: got " + verifiedKeyIds.size()
                            + " valid signature(s), require " + threshold + " (" + lastFailure + ")");
        }

        Map<String, Object> inner;
        try {
            inner = Json.parseObjectStrict(new String(rawPayload, StandardCharsets.UTF_8));
        } catch (IllegalArgumentException e) {
            throw new SecurityViolationException("Verified payload is not valid JSON: " + e.getMessage(), e);
        }

        Object schemaObj = inner.get("schema");
        if (!(schemaObj instanceof Long n) || n != 2L) {
            throw new SecurityViolationException("Unsupported signed payload schema: " + schemaObj);
        }

        Object revObj = inner.get("revision");
        if (!(revObj instanceof Long rn) || rn < 1L) {
            throw new SecurityViolationException("Signed payload missing valid positive revision");
        }
        long revision = rn;

        Object expObj = inner.get("expires");
        if (expObj != null) {
            if (!(expObj instanceof String expStr) || expStr.isBlank()) {
                throw new SecurityViolationException("Signed payload has malformed expires field");
            }
            try {
                Instant expires = OffsetDateTime.parse(expStr).toInstant();
                if (Instant.now().isAfter(expires)) {
                    throw new SecurityViolationException(
                            "Signed payload expired at " + expStr + " (refusing stale/frozen data)");
                }
            } catch (DateTimeParseException e) {
                throw new SecurityViolationException("Invalid expires timestamp: " + expStr, e);
            }
        }

        return new Verified(inner, verifiedKeyIds, revision);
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

    private static PublicKey decodeEd25519PublicKey(byte[] raw32) throws SecurityViolationException {
        try {
            byte[] spki = new byte[ED25519_SPKI_PREFIX.length + raw32.length];
            System.arraycopy(ED25519_SPKI_PREFIX, 0, spki, 0, ED25519_SPKI_PREFIX.length);
            System.arraycopy(raw32, 0, spki, ED25519_SPKI_PREFIX.length, raw32.length);
            return KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(spki));
        } catch (GeneralSecurityException e) {
            throw new SecurityViolationException("Invalid Ed25519 public key: " + e.getMessage(), e);
        }
    }

    public static String computeKeyId(byte[] edPk, byte[] mlPk) throws SecurityViolationException {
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
            throw new SecurityViolationException("SHA-256 unavailable", e);
        }
    }

    private static byte[] decodeBase64(String s, String what) throws SecurityViolationException {
        try {
            return Base64.getDecoder().decode(s);
        } catch (IllegalArgumentException e) {
            throw new SecurityViolationException("Invalid base64 for " + what + ": " + e.getMessage(), e);
        }
    }

    private static String str(Object o) {
        return o instanceof String s && !s.isBlank() ? s : null;
    }
}
