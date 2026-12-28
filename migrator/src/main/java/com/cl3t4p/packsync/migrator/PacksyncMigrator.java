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
import java.util.Locale;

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

    private static void registerWindowsShutdownHook(Path gameDir, Path src, Path dst, String expectedSha) {
        Path selfModJar = selfJar();
        String javaBin = ProcessHandle.current().info().command().orElse(null);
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
        return Path.of("").toAbsolutePath().normalize();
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

    private static Path selfJar() {
        try {
            Path p = Path.of(PacksyncMigrator.class.getProtectionDomain().getCodeSource().getLocation().toURI());
            return Files.isRegularFile(p) ? p.toAbsolutePath().normalize() : null;
        } catch (Exception e) {
            return null;
        }
    }
}
