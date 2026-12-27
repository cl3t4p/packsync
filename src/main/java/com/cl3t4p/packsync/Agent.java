package com.cl3t4p.packsync;

import java.lang.instrument.Instrumentation;
import java.net.ConnectException;
import java.net.URI;
import java.net.UnknownHostException;
import java.net.http.HttpTimeoutException;
import java.nio.channels.UnresolvedAddressException;
import java.nio.file.FileSystemException;
import java.nio.file.Path;

/**
 * Java agent: add to the launcher installation's JVM arguments
 * <pre>  -javaagent:packsync.jar=https://example.com/packs/mypack/full/manifest.json</pre>
 * Runs before the game's main class, verifies the hybrid Ed25519 + ML-DSA-87 manifest signature,
 * syncs the game directory atomically, then lets the game start.
 *
 * Security violations (bad signature, rollback, scope mismatch, expired manifest, non-HTTPS,
 * symlink traversal) ALWAYS abort launch.
 */
public final class Agent {
    private Agent() {}

    public static void premain(String agentArgs, Instrumentation inst) {
        boolean required = Boolean.getBoolean("packsync.required");
        try {
            run(agentArgs, required);
        } catch (Throwable t) {
            Log.error("Unexpected error", t);
            if (required || t instanceof SecurityViolationException) System.exit(1);
        }
    }

    private static void run(String agentArgs, boolean required) {
        Path gameDir = gameDir();
        Path logFile = gameDir.resolve(".packsync").resolve("packsync.log");
        try {
            Sync.assertNoSymlinkUnderRoot(gameDir, logFile);
            Log.toFile(logFile);
        } catch (SecurityViolationException e) {
            Log.error("SECURITY FAILURE", e);
            System.exit(1);
        } catch (java.io.IOException ignored) {
        }
        String url = agentArgs != null && !agentArgs.isBlank() ? agentArgs.trim() : System.getProperty("packsync.url");
        if (url == null || url.isBlank()) {
            String problem = "No manifest URL: use -javaagent:packsync.jar=https://your.server/packs/<pack>/<variant>/manifest.json";
            Log.warn(problem);
            if (!required) return;
            try (ProgressUi ui = new ProgressUi("Updating mods")) {
                ui.showError(problem + "\n\nThis pack requires an up-to-date sync to start.");
            }
            Log.warn("Launch cancelled (packsync.required=true)");
            System.exit(1);
        }
        Log.info("packsync " + Main.VERSION + ", game dir " + gameDir);

        try (ProgressUi ui = new ProgressUi("Updating mods")) {
            String problem;
            boolean securityFailure = false;
            try {
                Sync.Result r = new Sync(URI.create(url), gameDir, ui).run();
                if (r.failures.isEmpty()) return;
                problem = url + "\nfailed because " + r.failures.size() + " file(s) could not be downloaded or installed.";
            } catch (SecurityViolationException e) {
                Log.error("SECURITY FAILURE", e);
                securityFailure = true;
                problem = "SECURITY CHECK FAILED — launch aborted:\n\n" + e.getMessage();
            } catch (Exception e) {
                Log.error("Sync failed", e);
                problem = url + "\nfailed because " + reason(e) + ".";
            }
            if (securityFailure) {
                ui.showError(problem);
                Log.warn("Launch aborted due to security violation");
                System.exit(1);
            }
            if (required) {
                ui.showError(problem + "\n\nThis pack requires an up-to-date sync to start.");
                Log.warn("Launch cancelled (packsync.required=true)");
                System.exit(1);
            }
            if (!ui.askContinue(problem)) {
                Log.warn("Launch cancelled by user");
                System.exit(1);
            }
        }
    }

    /** One of a few fixed texts: the exception's own message can quote what the server sent, so it only goes to the log. */
    static String reason(Throwable e) {
        for (Throwable t = e; t != null; t = t.getCause()) {
            if (t instanceof SecurityViolationException) {
                return "a security check failed (" + t.getMessage() + ")";
            }
        }
        String m = String.valueOf(e.getMessage());
        if (m.matches("(?s)HTTP \\d{3} .*")) return "the server answered with error " + m.substring(5, 8);
        for (Throwable t = e; t != null; t = t.getCause()) {
            if (t instanceof ConnectException || t instanceof HttpTimeoutException || t instanceof UnknownHostException
                    || t instanceof UnresolvedAddressException) return "the server can't be reached";
            if (t instanceof FileSystemException) return "a file could not be read or written";
        }
        return "the pack's file list could not be downloaded or is not valid";
    }

    /** --gameDir from the game's command line; the launcher also uses it as the working directory. */
    private static Path gameDir() {
        String override = System.getProperty("packsync.gameDir");
        if (override != null && !override.isBlank()) return Path.of(override).toAbsolutePath().normalize();
        String[] args = ProcessHandle.current().info().arguments().orElse(new String[0]);
        for (int i = 0; i + 1 < args.length; i++) {
            if (args[i].equals("--gameDir")) return Path.of(args[i + 1]).toAbsolutePath().normalize();
        }
        String fromCmd = gameDirFromCommand(System.getProperty("sun.java.command", ""));
        if (fromCmd != null) return Path.of(fromCmd).toAbsolutePath().normalize();
        return Path.of("").toAbsolutePath().normalize();
    }

    /** Takes the text after "--gameDir " up to the next " --option", so paths with spaces survive. */
    static String gameDirFromCommand(String cmd) {
        int i = cmd.indexOf(" --gameDir ");
        if (i < 0) return null;
        String rest = cmd.substring(i + " --gameDir ".length());
        int end = rest.indexOf(" --");
        String dir = (end < 0 ? rest : rest.substring(0, end)).trim();
        if (dir.length() >= 2 && dir.startsWith("\"") && dir.endsWith("\"")) dir = dir.substring(1, dir.length() - 1);
        return dir.isEmpty() ? null : dir;
    }
}
