package com.cl3t4p.packsync.migrator;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Locale;
import java.util.concurrent.TimeUnit;

/**
 * Detached Windows replacement helper spawned from the exact same JVM binary running Minecraft
 * (never cmd.exe, .bat, or powershell.exe; zero networking code).
 *
 * Waits for the game PID to exit via {@link ProcessHandle#onExit()}, re-verifies SHA-256 and
 * symlink containment, copies to a same-directory {@code .new} file with {@code fsync}, and
 * atomically moves onto {@code packsync.jar} with bounded retry/backoff to tolerate Windows Defender locks.
 */
public final class ReplaceHelper {
    private static final int WAIT_EXIT_SECONDS = 30;
    private static final int MOVE_MAX_ATTEMPTS = 30;
    private static final long MOVE_RETRY_DELAY_MS = 500L;
    private static final DateTimeFormatter TS = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private ReplaceHelper() {}

    public static void main(String[] args) {
        long waitPid = -1L;
        Path gameDir = null;
        Path src = null;
        Path dst = null;
        String expectedSha = null;
        Path logFile = null;

        for (int i = 0; i + 1 < args.length; i += 2) {
            switch (args[i]) {
                case "--wait-pid" -> {
                    try { waitPid = Long.parseLong(args[i + 1]); } catch (NumberFormatException ignored) {}
                }
                case "--game-dir" -> gameDir = Path.of(args[i + 1]);
                case "--src" -> src = Path.of(args[i + 1]);
                case "--dst" -> dst = Path.of(args[i + 1]);
                case "--sha256" -> expectedSha = args[i + 1].trim().toLowerCase(Locale.ROOT);
                case "--log" -> logFile = Path.of(args[i + 1]);
                default -> {}
            }
        }

        if (gameDir == null && dst != null) {
            gameDir = dst.toAbsolutePath().normalize().getParent();
        }
        if (logFile != null && (gameDir == null || !PathSafety.isSafeUnderRoot(gameDir, logFile))) {
            logFile = null;
        }
        if (src == null || dst == null || expectedSha == null || !expectedSha.matches("[0-9a-f]{64}")) {
            log(logFile, "ERROR: invalid helper arguments");
            return;
        }

        try {
            if (waitPid > 0) {
                ProcessHandle.of(waitPid).ifPresent(ph -> {
                    try {
                        ph.onExit().orTimeout(WAIT_EXIT_SECONDS, TimeUnit.SECONDS).join();
                    } catch (Throwable ignored) {
                    }
                });
            }
            boolean ok = performAtomicReplace(gameDir, src, dst, expectedSha, logFile);
            log(logFile, ok ? "INFO: migration succeeded" : "WARN: migration did not complete; legacy packsync.jar kept intact");
        } catch (Throwable t) {
            log(logFile, "ERROR: helper failed: " + t);
        }
    }

    static boolean performAtomicReplace(Path gameDir, Path src, Path dst, String expectedSha, Path logFile) {
        Path normGame = gameDir.toAbsolutePath().normalize();
        Path normSrc = src.toAbsolutePath().normalize();
        Path normDst = dst.toAbsolutePath().normalize();

        if (!PathSafety.isRegularNonSymlinkUnderRoot(normGame, normSrc)) {
            log(logFile, "WARN: unsafe or missing source " + normSrc);
            return false;
        }
        if (!PathSafety.isSafeUnderRoot(normGame, normDst)) {
            log(logFile, "WARN: unsafe destination " + normDst);
            return false;
        }
        if (Files.exists(normDst, LinkOption.NOFOLLOW_LINKS)
                && !PathSafety.isRegularNonSymlinkUnderRoot(normGame, normDst)) {
            log(logFile, "WARN: destination is not a regular non-symlink file " + normDst);
            return false;
        }

        try {
            if (Files.exists(normDst, LinkOption.NOFOLLOW_LINKS)
                    && PathSafety.jarContainsRootMetadata(normDst)) {
                log(logFile, "INFO: destination already contains " + PathSafety.ROOT_ENTRY + "; skipping duplicate replace");
                return true;
            }
            String srcSha = PathSafety.sha256(normSrc);
            if (!expectedSha.equals(srcSha)) {
                log(logFile, "WARN: source SHA-256 mismatch (got " + srcSha + ", expected " + expectedSha + ")");
                return false;
            }
            if (!PathSafety.jarContainsRootMetadata(normSrc)) {
                log(logFile, "WARN: source JAR missing " + PathSafety.ROOT_ENTRY);
                return false;
            }

            Path staged = Files.createTempFile(normDst.getParent(), "." + normDst.getFileName() + ".", ".new");
            if (!PathSafety.isSafeUnderRoot(normGame, staged)) {
                try { Files.deleteIfExists(staged); } catch (IOException ignored) {}
                log(logFile, "WARN: unsafe staged path " + staged);
                return false;
            }

            try {
                PathSafety.copyAndFsync(normSrc, staged);
            } catch (IOException e) {
                try { Files.deleteIfExists(staged); } catch (IOException ignored) {}
                throw e;
            }
            String stagedSha = PathSafety.sha256(staged);
            if (!expectedSha.equals(stagedSha)) {
                try { Files.deleteIfExists(staged); } catch (IOException ignored) {}
                log(logFile, "WARN: staged copy SHA-256 mismatch");
                return false;
            }

            IOException lastMoveErr = null;
            boolean moved = false;
            for (int attempt = 1; attempt <= MOVE_MAX_ATTEMPTS; attempt++) {
                try {
                    try {
                        Files.move(staged, normDst, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
                    } catch (AtomicMoveNotSupportedException ex) {
                        Files.move(staged, normDst, StandardCopyOption.REPLACE_EXISTING);
                    }
                    moved = true;
                    break;
                } catch (FileSystemException ex) {
                    lastMoveErr = ex;
                    if (attempt == MOVE_MAX_ATTEMPTS) break;
                    try {
                        Thread.sleep(MOVE_RETRY_DELAY_MS);
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                }
            }

            if (!moved) {
                try { Files.deleteIfExists(staged); } catch (IOException ignored) {}
                log(logFile, "WARN: failed to move staged JAR onto destination after retries: " + lastMoveErr);
                return false;
            }

            String finalSha = PathSafety.sha256(normDst);
            if (!expectedSha.equals(finalSha)) {
                log(logFile, "WARN: final destination SHA-256 mismatch after move");
                return false;
            }
            try { Files.deleteIfExists(staged); } catch (IOException ignored) {}
            return true;
        } catch (IOException e) {
            log(logFile, "ERROR: I/O error during replace: " + e);
            return false;
        }
    }

    private static void log(Path logFile, String msg) {
        if (logFile == null) return;
        try {
            if (logFile.getParent() != null) Files.createDirectories(logFile.getParent());
            String line = "[" + LocalDateTime.now().format(TS) + "] [packsync-migrator] " + msg + System.lineSeparator();
            Files.writeString(logFile, line, StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        } catch (IOException ignored) {
        }
    }
}
