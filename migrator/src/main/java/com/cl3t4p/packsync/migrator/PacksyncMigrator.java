package com.cl3t4p.packsync.migrator;

import net.minecraftforge.fml.common.Mod;

import java.io.IOException;
import java.io.InputStream;
import java.lang.management.ManagementFactory;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.util.Locale;
import java.util.zip.ZipFile;

/**
 * Temporary 0-click Forge 1.20.1 client-only migration mod (Section 6.1 of SELF_UPDATE_SPEC.md).
 * Contains zero networking code and never crashes Minecraft or edits Prism's {@code instance.cfg}.
 */
@Mod("packsync_migrator")
public final class PacksyncMigrator {
    static final String EXPECTED_SHA_RESOURCE = "/packsync-next.sha256";
    static final String NEXT_JAR_NAME = "packsync-next.jar";
    static final String DEFAULT_AGENT_JAR_NAME = "packsync.jar";

    public PacksyncMigrator() {
        try {
            Path gameDir = resolveGameDir();
            Path dst = resolveActiveAgentJar(gameDir);
            Path src = gameDir.resolve(NEXT_JAR_NAME);
            String expectedSha = readBakedSha256();
            boolean isWindows = System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
            migrate(gameDir, dst, src, expectedSha, isWindows);
        } catch (Throwable t) {
            // Fail-soft invariant: migration MUST NEVER crash Minecraft
            System.err.println("[packsync-migrator] Suppressed unexpected error: " + t.getMessage());
        }
    }

    /**
     * Executes idempotency check, defense-in-depth verification, and OS-specific atomic swap.
     * Package-private so automated acceptance tests can invoke both POSIX and Windows paths directly.
     */
    static Result migrate(Path gameDir, Path dst, Path src, String expectedSha, boolean isWindows) {
        if (gameDir == null || dst == null || src == null) return Result.SKIPPED;
        Path normGame = gameDir.toAbsolutePath().normalize();
        Path normDst = dst.toAbsolutePath().normalize();
        Path normSrc = src.toAbsolutePath().normalize();

        // 1. Path & symlink containment check (<1 ms)
        if (!PathSafety.isRegularNonSymlinkUnderRoot(normGame, normDst)) {
            return Result.UNSAFE_OR_MISSING;
        }

        // 2. Idempotency check: if packsync.jar already contains /packsync-root.json, clean up and return immediately
        if (PathSafety.jarContainsRootMetadata(normDst)) {
            cleanupTempArtifacts(normGame, normDst);
            return Result.ALREADY_MIGRATED;
        }

        // 3. Defense-in-depth verification of packsync-next.jar
        if (expectedSha == null || !expectedSha.matches("[0-9a-f]{64}")) {
            return Result.SKIPPED;
        }
        if (!PathSafety.isRegularNonSymlinkUnderRoot(normGame, normSrc)) {
            return Result.UNSAFE_OR_MISSING;
        }
        try {
            String actualSha = PathSafety.sha256(normSrc);
            if (!expectedSha.equals(actualSha)) {
                System.err.println("[packsync-migrator] Refusing packsync-next.jar: SHA-256 mismatch");
                return Result.VERIFICATION_FAILED;
            }
            if (!PathSafety.jarContainsRootMetadata(normSrc)) {
                System.err.println("[packsync-migrator] Refusing packsync-next.jar: missing " + PathSafety.ROOT_ENTRY);
                return Result.VERIFICATION_FAILED;
            }
        } catch (IOException e) {
            return Result.VERIFICATION_FAILED;
        }

        // 4. OS-specific atomic replacement
        if (!isWindows) {
            boolean ok = ReplaceHelper.performAtomicReplace(normGame, normSrc, normDst, expectedSha, null);
            return ok ? Result.REPLACED_IMMEDIATELY : Result.FAILED_RETRY_NEXT_LAUNCH;
        } else {
            registerWindowsShutdownHook(normGame, normSrc, normDst, expectedSha);
            return Result.SCHEDULED_ON_EXIT;
        }
    }

    enum Result {
        ALREADY_MIGRATED,
        REPLACED_IMMEDIATELY,
        SCHEDULED_ON_EXIT,
        UNSAFE_OR_MISSING,
        VERIFICATION_FAILED,
        SKIPPED,
        FAILED_RETRY_NEXT_LAUNCH
    }

    static String resolveJavaBinary(boolean isWindows) {
        String fromHandle = ProcessHandle.current().info().command().orElse(null);
        if (fromHandle != null && !fromHandle.isBlank()) {
            return fromHandle;
        }
        String javaHome = System.getProperty("java.home");
        if (javaHome == null || javaHome.isBlank()) {
            return null;
        }
        Path binDir = Path.of(javaHome).resolve("bin");
        String[] candidates = isWindows ? new String[]{"javaw.exe", "java.exe"} : new String[]{"java"};
        for (String name : candidates) {
            Path p = binDir.resolve(name).toAbsolutePath().normalize();
            if (Files.isRegularFile(p)) {
                return p.toString();
            }
        }
        return null;
    }

    private static void registerWindowsShutdownHook(Path gameDir, Path src, Path dst, String expectedSha) {
        Path selfModJar = resolveSelfModJar(gameDir);
        String javaBin = resolveJavaBinary(true);
        if (selfModJar == null || javaBin == null || javaBin.isBlank()) {
            return;
        }
        long currentPid = ProcessHandle.current().pid();
        Path logFile = gameDir.resolve(".packsync").resolve("migrate").resolve("migrate.log");
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            try {
                if (!PathSafety.isSafeUnderRoot(gameDir, logFile)) return;
                List<String> cmd = new ArrayList<>();
                cmd.add(javaBin);
                cmd.add("-cp");
                cmd.add(selfModJar.toString());
                cmd.add(ReplaceHelper.class.getName());
                cmd.add("--wait-pid");
                cmd.add(Long.toString(currentPid));
                cmd.add("--game-dir");
                cmd.add(gameDir.toString());
                cmd.add("--src");
                cmd.add(src.toString());
                cmd.add("--dst");
                cmd.add(dst.toString());
                cmd.add("--sha256");
                cmd.add(expectedSha);
                cmd.add("--log");
                cmd.add(logFile.toString());

                // Detach all streams so Prism Launcher's QProcess never hangs waiting on inherited pipes
                ProcessBuilder pb = new ProcessBuilder(cmd);
                pb.directory(gameDir.toFile());
                pb.redirectInput(ProcessBuilder.Redirect.DISCARD);
                pb.redirectOutput(ProcessBuilder.Redirect.DISCARD);
                pb.redirectError(ProcessBuilder.Redirect.DISCARD);
                pb.start();
            } catch (Throwable ignored) {
                // Fail-soft: legacy packsync.jar stays 100% intact and retries next launch
            }
        }, "packsync-migrator-hook"));
    }

    static void cleanupTempArtifacts(Path gameDir, Path dst) {
        try {
            Path staged = dst.resolveSibling(dst.getFileName() + ".new");
            if (PathSafety.isSafeUnderRoot(gameDir, staged)) {
                Files.deleteIfExists(staged);
            }
            Path dstParent = dst.getParent();
            if (dstParent != null && Files.isDirectory(dstParent, LinkOption.NOFOLLOW_LINKS)) {
                String prefix = "." + dst.getFileName() + ".";
                try (DirectoryStream<Path> ds = Files.newDirectoryStream(dstParent, prefix + "*.new")) {
                    for (Path entry : ds) {
                        if (PathSafety.isSafeUnderRoot(gameDir, entry)
                                && Files.isRegularFile(entry, LinkOption.NOFOLLOW_LINKS)) {
                            Files.deleteIfExists(entry);
                        }
                    }
                }
            }
            Path migrateDir = gameDir.resolve(".packsync").resolve("migrate");
            if (PathSafety.isSafeUnderRoot(gameDir, migrateDir)
                    && Files.isDirectory(migrateDir, LinkOption.NOFOLLOW_LINKS)) {
                try (DirectoryStream<Path> ds = Files.newDirectoryStream(migrateDir)) {
                    for (Path entry : ds) {
                        if (PathSafety.isSafeUnderRoot(gameDir, entry)
                                && Files.isRegularFile(entry, LinkOption.NOFOLLOW_LINKS)) {
                            Files.deleteIfExists(entry);
                        }
                    }
                }
                Files.deleteIfExists(migrateDir);
            }
        } catch (IOException ignored) {
        }
    }

    static Path resolveActiveAgentJar(Path gameDir) {
        try {
            for (String arg : ManagementFactory.getRuntimeMXBean().getInputArguments()) {
                if (!arg.startsWith("-javaagent:")) continue;
                String rest = arg.substring("-javaagent:".length());
                int eq = rest.indexOf('=');
                String jarPart = eq >= 0 ? rest.substring(0, eq) : rest;
                if (jarPart.isBlank()) continue;
                Path candidate = Path.of(jarPart);
                if (!candidate.isAbsolute()) candidate = gameDir.resolve(candidate);
                candidate = candidate.toAbsolutePath().normalize();
                if (candidate.getFileName() != null
                        && candidate.getFileName().toString().equalsIgnoreCase(DEFAULT_AGENT_JAR_NAME)) {
                    return candidate;
                }
            }
        } catch (Throwable ignored) {
        }
        return gameDir.resolve(DEFAULT_AGENT_JAR_NAME).toAbsolutePath().normalize();
    }

    static Path resolveGameDir() {
        String override = System.getProperty("packsync.gameDir");
        if (override != null && !override.isBlank()) return Path.of(override).toAbsolutePath().normalize();
        String[] args = ProcessHandle.current().info().arguments().orElse(new String[0]);
        for (int i = 0; i + 1 < args.length; i++) {
            if ("--gameDir".equals(args[i])) return Path.of(args[i + 1]).toAbsolutePath().normalize();
        }
        // Windows JDK 17+ returns Optional.empty() for ProcessHandle.info().arguments(); fall back to sun.java.command
        String fromCmd = gameDirFromCommand(System.getProperty("sun.java.command", ""));
        if (fromCmd != null) return Path.of(fromCmd).toAbsolutePath().normalize();
        return Path.of("").toAbsolutePath().normalize();
    }

    static String gameDirFromCommand(String cmd) {
        if (cmd == null) return null;
        int i = cmd.indexOf(" --gameDir ");
        if (i < 0) return null;
        String rest = cmd.substring(i + " --gameDir ".length());
        int end = rest.indexOf(" --");
        String dir = (end < 0 ? rest : rest.substring(0, end)).trim();
        if (dir.length() >= 2 && dir.startsWith("\"") && dir.endsWith("\"")) {
            dir = dir.substring(1, dir.length() - 1);
        }
        return dir.isEmpty() ? null : dir;
    }

    private static String readBakedSha256() {
        try (InputStream in = PacksyncMigrator.class.getResourceAsStream(EXPECTED_SHA_RESOURCE)) {
            if (in == null) return null;
            String s = new String(in.readAllBytes(), StandardCharsets.UTF_8).trim().toLowerCase(Locale.ROOT);
            return s.matches("[0-9a-f]{64}") ? s : null;
        } catch (IOException e) {
            return null;
        }
    }

    /**
     * Resolves the physical JAR file path for {@code packsync-migrator.jar}, handling Forge 1.20.1
     * {@code ModLauncher} / {@code SecureJarHandler} {@code union:} URIs, {@code jar:file:} URIs,
     * standard {@code file:} URIs, and falling back to scanning {@code <gameDir>/mods/} if needed.
     */
    static Path resolveSelfModJar(Path gameDir) {
        try {
            var cs = PacksyncMigrator.class.getProtectionDomain().getCodeSource();
            if (cs != null && cs.getLocation() != null) {
                Path parsed = parseCodeSourceUri(cs.getLocation().toURI());
                if (parsed != null && Files.isRegularFile(parsed, LinkOption.NOFOLLOW_LINKS)) {
                    return parsed.toAbsolutePath().normalize();
                }
            }
        } catch (Throwable ignored) {
        }
        // Fallback: locate the migrator JAR directly inside <gameDir>/mods/
        if (gameDir != null) {
            Path modsDir = gameDir.toAbsolutePath().normalize().resolve("mods");
            if (PathSafety.isSafeUnderRoot(gameDir, modsDir)
                    && Files.isDirectory(modsDir, LinkOption.NOFOLLOW_LINKS)) {
                Path direct = modsDir.resolve("packsync-migrator.jar");
                if (PathSafety.isRegularNonSymlinkUnderRoot(gameDir, direct) && isMigratorJar(direct)) {
                    return direct.toAbsolutePath().normalize();
                }
                try (DirectoryStream<Path> ds = Files.newDirectoryStream(modsDir, "*.jar")) {
                    for (Path cand : ds) {
                        if (PathSafety.isRegularNonSymlinkUnderRoot(gameDir, cand) && isMigratorJar(cand)) {
                            return cand.toAbsolutePath().normalize();
                        }
                    }
                } catch (IOException ignored) {
                }
            }
        }
        return null;
    }

    static Path parseCodeSourceUri(URI uri) {
        if (uri == null) return null;
        String scheme = uri.getScheme();
        if (scheme == null) return null;
        if ("file".equalsIgnoreCase(scheme)) {
            try {
                Path p = Path.of(uri);
                return Files.isRegularFile(p) ? p.toAbsolutePath().normalize() : null;
            } catch (Exception ignored) {
                return null;
            }
        }
        // Forge 1.20.1 ModLauncher uses union:/C:/.../mods/packsync-migrator.jar%23165!/
        // or union:///home/.../mods/packsync-migrator.jar%23165!/ (or jar:file:/...!/).
        String raw = uri.toString();
        String pathPart = null;
        if ("union".equalsIgnoreCase(scheme)) {
            pathPart = raw.substring("union:".length());
        } else if ("jar".equalsIgnoreCase(scheme) && raw.regionMatches(true, 0, "jar:file:", 0, 9)) {
            pathPart = raw.substring("jar:file:".length());
        }
        if (pathPart == null) return null;
        int bang = pathPart.indexOf("!/");
        if (bang >= 0) pathPart = pathPart.substring(0, bang);
        // Strip ModLauncher's %23<id> (URL-encoded '#<id>') or raw '#<id>' suffix
        int encHash = pathPart.lastIndexOf("%23");
        if (encHash >= 0) {
            String suffix = pathPart.substring(encHash + 3);
            if (!suffix.isEmpty() && suffix.chars().allMatch(Character::isDigit)) {
                pathPart = pathPart.substring(0, encHash);
            }
        }
        int rawHash = pathPart.lastIndexOf('#');
        if (rawHash >= 0) {
            String suffix = pathPart.substring(rawHash + 1);
            if (!suffix.isEmpty() && suffix.chars().allMatch(Character::isDigit)) {
                pathPart = pathPart.substring(0, rawHash);
            }
        }
        // Strip leading '//' from union:///path or file:///path
        while (pathPart.startsWith("//")) {
            pathPart = pathPart.substring(1);
        }
        String decoded = percentDecodeUtf8(pathPart);
        // On Windows, URIs have a leading slash before drive letter: /C:/Users/... -> C:/Users/...
        if (decoded.length() >= 3 && decoded.charAt(0) == '/'
                && Character.isLetter(decoded.charAt(1)) && decoded.charAt(2) == ':') {
            decoded = decoded.substring(1);
        }
        try {
            return Path.of(decoded).toAbsolutePath().normalize();
        } catch (Exception ignored) {
            return null;
        }
    }

    /** RFC 3986 percent-decoder for URI paths (preserves literal '+' characters, unlike URLDecoder). */
    static String percentDecodeUtf8(String s) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '%' && i + 2 < s.length()) {
                int hi = Character.digit(s.charAt(i + 1), 16);
                int lo = Character.digit(s.charAt(i + 2), 16);
                if (hi >= 0 && lo >= 0) {
                    out.write((hi << 4) | lo);
                    i += 2;
                    continue;
                }
            }
            int cp = s.codePointAt(i);
            byte[] utf8 = new String(Character.toChars(cp)).getBytes(StandardCharsets.UTF_8);
            out.write(utf8, 0, utf8.length);
            if (Character.isSupplementaryCodePoint(cp)) i++;
        }
        return out.toString(StandardCharsets.UTF_8);
    }

    private static boolean isMigratorJar(Path jar) {
        try (ZipFile zf = new ZipFile(jar.toFile())) {
            return zf.getEntry("com/cl3t4p/packsync/migrator/ReplaceHelper.class") != null
                    && zf.getEntry("packsync-next.sha256") != null;
        } catch (IOException e) {
            return false;
        }
    }
}
