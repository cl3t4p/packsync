package com.cl3t4p.packsync;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Properties;
import javax.crypto.Cipher;
import javax.crypto.CipherInputStream;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Sealed manifests: signed with Ed25519, then encrypted with AES-256-GCM.
 * <pre>
 * { "packsync": "sealed-1", "nonce": "base64", "data": "base64" }     what the server hands out
 * { "signature": "base64", "manifest": "the manifest, as a string" }  what "data" decrypts to
 * </pre>
 * The pack owner keeps the private signing key. Players get the public key and the encryption key inside the jar
 * ({@code publicKey} and {@code encryptionKey} in installer.properties), so the encryption only hides the manifest from
 * people without the jar. The signature is what proves who wrote it.
 */
final class Sealed {
    private static final String FORMAT = "sealed-1";
    /** Signed in front of the manifest and authenticated by the cipher, so neither can be reused for something else. */
    private static final byte[] CONTEXT = "packsync-sealed-1\n".getBytes(StandardCharsets.UTF_8);
    private static final int NONCE_BYTES = 12, TAG_BITS = 128;

    private Sealed() {}

    /** True if this jar has keys: it then only accepts sealed manifests. One key without the other is an error. */
    static boolean required() throws IOException {
        boolean pub = Settings.get("publicKey") != null, enc = Settings.get("encryptionKey") != null;
        if (pub != enc)
            throw new IOException("This packsync.jar was built with only one of publicKey and encryptionKey");
        return pub;
    }

    /** Parses a downloaded manifest, first decrypting it and checking its signature if this jar has keys. */
    static Map<String, Object> read(byte[] body) throws IOException {
        String text;
        try {
            // unlike new String(), this fails on malformed input instead of replacing it
            text = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(body)).toString();
        } catch (CharacterCodingException e) {
            throw new IOException("Invalid manifest: it is not valid UTF-8 text", e);
        }
        try {
            if (required()) return Json.parseObject(open(text, Settings.get("publicKey"), Settings.get("encryptionKey")));
            Map<String, Object> m = Json.parseObject(text);
            if (m.containsKey("packsync"))
                throw new IOException("The manifest is encrypted, but this packsync.jar has no keys. "
                        + "Use the packsync.jar from the pack's owner");
            return m;
        } catch (IllegalArgumentException e) {
            throw new IOException("Invalid manifest: " + e.getMessage(), e);
        }
    }

    static String open(String envelope, String publicKey, String encryptionKey) throws IOException {
        Map<String, Object> outer = Json.parseObject(envelope);
        if (!FORMAT.equals(outer.get("packsync")))
            throw new IOException("The manifest is not signed and encrypted, refusing it");
        String inner;
        try {
            Cipher c = cipher(Cipher.DECRYPT_MODE, encryptionKey, decode(outer, "nonce"));
            inner = new String(c.doFinal(decode(outer, "data")), StandardCharsets.UTF_8);
        } catch (GeneralSecurityException e) {
            throw new IOException("Could not decrypt the manifest: it was changed, or sealed with another key", e);
        }
        Map<String, Object> signed = Json.parseObject(inner);
        if (!(signed.get("manifest") instanceof String manifest)) throw new IOException("The manifest is not signed");
        boolean ok;
        try {
            Signature s = Signature.getInstance("Ed25519");
            s.initVerify(KeyFactory.getInstance("Ed25519")
                    .generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(publicKey))));
            s.update(CONTEXT);
            s.update(manifest.getBytes(StandardCharsets.UTF_8));
            ok = s.verify(decode(signed, "signature"));
        } catch (GeneralSecurityException e) {
            throw new IOException("Could not check the manifest's signature: " + e.getMessage(), e);
        }
        if (!ok) throw new IOException("The manifest's signature is wrong: it was not made by the pack's owner");
        return manifest;
    }

    static String seal(String manifest, Properties keys) throws IOException {
        try {
            Signature s = Signature.getInstance("Ed25519");
            s.initSign(KeyFactory.getInstance("Ed25519")
                    .generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(key(keys, "privateKey")))));
            s.update(CONTEXT);
            s.update(manifest.getBytes(StandardCharsets.UTF_8));
            Map<String, Object> signed = new LinkedHashMap<>();
            signed.put("signature", Base64.getEncoder().encodeToString(s.sign()));
            signed.put("manifest", manifest);

            byte[] nonce = random(NONCE_BYTES);
            Cipher c = cipher(Cipher.ENCRYPT_MODE, key(keys, "encryptionKey"), nonce);
            Map<String, Object> outer = new LinkedHashMap<>();
            outer.put("packsync", FORMAT);
            outer.put("nonce", Base64.getEncoder().encodeToString(nonce));
            outer.put("data", Base64.getEncoder().encodeToString(
                    c.doFinal(Json.write(signed).getBytes(StandardCharsets.UTF_8))));
            String envelope = Json.write(outer);
            // catches a key file whose public and private keys don't belong together
            open(envelope, key(keys, "publicKey"), key(keys, "encryptionKey"));
            return envelope;
        } catch (GeneralSecurityException e) {
            throw new IOException("Could not seal the manifest: " + e.getMessage(), e);
        }
    }

    /** Writes a new key file, readable only by its owner. Never replaces one: players' jars depend on it. */
    static Properties generateKeys(Path file) throws IOException {
        KeyPair pair;
        try {
            pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IOException(e);
        }
        Properties p = new Properties();
        p.setProperty("privateKey", Base64.getEncoder().encodeToString(pair.getPrivate().getEncoded()));
        p.setProperty("publicKey", Base64.getEncoder().encodeToString(pair.getPublic().getEncoded()));
        p.setProperty("encryptionKey", Base64.getEncoder().encodeToString(random(32)));
        try {
            if (file.getFileSystem().supportedFileAttributeViews().contains("posix"))
                Files.createFile(file, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
            else Files.createFile(file);
        } catch (FileAlreadyExistsException e) {
            throw new IOException(file + " already exists. Installed players need its keys, so it is not replaced", e);
        }
        Files.writeString(file, "# packsync keys. Keep this file secret and backed up: whoever has privateKey can publish"
                + " mods to your players.\n"
                + "privateKey=" + p.getProperty("privateKey") + "\n"
                + "publicKey=" + p.getProperty("publicKey") + "\n"
                + "encryptionKey=" + p.getProperty("encryptionKey") + "\n", StandardOpenOption.WRITE);
        return p;
    }

    /** When a sealed manifest was sealed. Signed with it, so an old one can be recognised. */
    static Instant sealedAt(Map<String, Object> manifest) throws IOException {
        try {
            return Instant.parse(String.valueOf(manifest.get("generated")));
        } catch (DateTimeParseException e) {
            throw new IOException("Invalid manifest: \"generated\" must be a timestamp", e);
        }
    }

    // ------------------------------------------------------------------ encrypted files

    /**
     * Decrypts or encrypts a file (AES-256-CTR does the same for both). There is no tag: the caller must check the
     * SHA-256 from the signed manifest. The IV can be zero because every key is only used for one content.
     */
    static InputStream fileStream(InputStream in, String key) throws IOException {
        try {
            Cipher c = Cipher.getInstance("AES/CTR/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(fileKey(key), "AES"), new IvParameterSpec(new byte[16]));
            return new CipherInputStream(in, c);
        } catch (GeneralSecurityException e) {
            throw new IOException("Could not decrypt the file: " + e.getMessage(), e);
        }
    }

    /** Throws IllegalArgumentException unless it is 32 bytes in base64. */
    static byte[] fileKey(String key) {
        byte[] k = Base64.getDecoder().decode(key);
        if (k.length != 32) throw new IllegalArgumentException("a file key must be 32 bytes");
        return k;
    }

    /**
     * Encrypts a file into {@code dir} and returns { key, file name }. Both are derived from the pack's key and the
     * content, so an unchanged mod gives the same encrypted file, and the name tells nothing about the mod.
     */
    static String[] encryptFile(Path file, String sha256, Path dir, Properties keys) throws IOException {
        String key = Base64.getEncoder().encodeToString(derive(keys, "packsync-file-key-1\n" + sha256));
        String name = HexFormat.of().formatHex(derive(keys, "packsync-file-name-1\n" + sha256));
        Files.createDirectories(dir);
        try (InputStream in = fileStream(Files.newInputStream(file), key);
             OutputStream out = Files.newOutputStream(dir.resolve(name))) {
            in.transferTo(out);
        }
        return new String[] {key, name};
    }

    private static byte[] derive(Properties keys, String what) throws IOException {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(fileKey(key(keys, "encryptionKey")), "HmacSHA256"));
            return mac.doFinal(what.getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException e) {
            throw new IOException(e);
        }
    }

    // ------------------------------------------------------------------ helpers

    private static Cipher cipher(int mode, String key, byte[] nonce) throws GeneralSecurityException, IOException {
        byte[] k = Base64.getDecoder().decode(key);
        if (k.length != 32) throw new IOException("encryptionKey must be 32 bytes in base64");
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(mode, new SecretKeySpec(k, "AES"), new GCMParameterSpec(TAG_BITS, nonce));
        c.updateAAD(CONTEXT);
        return c;
    }

    private static byte[] decode(Map<String, Object> m, String name) throws IOException {
        if (!(m.get(name) instanceof String s)) throw new IOException("Invalid sealed manifest: missing \"" + name + "\"");
        return Base64.getDecoder().decode(s);
    }

    private static String key(Properties keys, String name) throws IOException {
        String v = keys.getProperty(name);
        if (v == null || v.isBlank()) throw new IOException("The key file has no " + name);
        return v.trim();
    }

    private static byte[] random(int n) {
        byte[] b = new byte[n];
        new SecureRandom().nextBytes(b);
        return b;
    }
}
