package com.cl3t4p.packsync.migrator;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.zip.ZipFile;

/**
 * Shared local-only file verification & symlink-containment utilities (zero networking).
 */
final class PathSafety {
    static final String ROOT_ENTRY = "packsync-root.json";

    private PathSafety() {}

    /**
     * Verifies {@code target} stays strictly inside {@code root} and contains no symlinks or
     * reparse points anywhere along the relative path.
     */
    static boolean isSafeUnderRoot(Path root, Path target) {
        if (root == null || target == null) return false;
        Path normBase = root.toAbsolutePath().normalize();
        Path normTarget = target.toAbsolutePath().normalize();
        if (!normTarget.startsWith(normBase) || normTarget.equals(normBase)) return false;
        try {
            if (!Files.isDirectory(normBase, LinkOption.NOFOLLOW_LINKS)) return false;
            Path realBase = normBase.toRealPath();
            Path rel = normBase.relativize(normTarget);
            Path cur = normBase;
            for (Path part : rel) {
                if (part.toString().isEmpty()) continue;
                cur = cur.resolve(part);
                if (Files.exists(cur, LinkOption.NOFOLLOW_LINKS)) {
                    BasicFileAttributes attrs = Files.readAttributes(
                            cur, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                    if (attrs.isSymbolicLink() || attrs.isOther()) return false;
                    if (!cur.toRealPath().startsWith(realBase)) return false;
                }
            }
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    static boolean isRegularNonSymlinkUnderRoot(Path root, Path target) {
        if (!isSafeUnderRoot(root, target)) return false;
        try {
            if (!Files.exists(target, LinkOption.NOFOLLOW_LINKS)) return false;
            BasicFileAttributes attrs = Files.readAttributes(
                    target, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            return attrs.isRegularFile() && !attrs.isSymbolicLink() && !attrs.isOther();
        } catch (IOException e) {
            return false;
        }
    }

    static boolean jarContainsRootMetadata(Path jarFile) {
        try (ZipFile zf = new ZipFile(jarFile.toFile())) {
            return zf.getEntry(ROOT_ENTRY) != null;
        } catch (IOException e) {
            return false;
        }
    }

    static String sha256(Path file) throws IOException {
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

    static void copyAndFsync(Path src, Path dst) throws IOException {
        try (InputStream in = Files.newInputStream(src);
             FileChannel out = FileChannel.open(dst,
                     StandardOpenOption.CREATE, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
            byte[] buf = new byte[64 * 1024];
            int n;
            while ((n = in.read(buf)) > 0) {
                ByteBuffer bb = ByteBuffer.wrap(buf, 0, n);
                while (bb.hasRemaining()) out.write(bb);
            }
            out.force(true);
        }
    }
}
