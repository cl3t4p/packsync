package com.cl3t4p.packsync.boot;

import com.cl3t4p.packsync.bootapi.CoreLaunchCancelled;
import com.cl3t4p.packsync.bootapi.CoreSecurityAbort;

import java.lang.instrument.Instrumentation;
import java.nio.file.Path;

/**
 * Immutable {@code -javaagent:packsync.jar=<manifest-url>} entrypoint.
 * Performs TUF-lite self-update verification and launches {@code packsync-core.jar} in an
 * isolated child-first {@link CoreClassLoader} before Minecraft's {@code main()} begins.
 */
public final class Agent {
    private Agent() {}

    public static void premain(String agentArgs, Instrumentation inst) {
        boolean required = Boolean.getBoolean("packsync.required");
        try {
            Bootstrapper.runAgent(gameDir(), Bootstrapper.selfJar(), agentArgs);
        } catch (CoreLaunchCancelled cancel) {
            BootLog.warn("Launch cancelled: " + cancel.getMessage());
            System.exit(1);
        } catch (BootSecurityException | CoreSecurityAbort sec) {
            BootLog.error("SECURITY CHECK FAILED — launch aborted", sec);
            BootUi.showError("SECURITY CHECK FAILED — launch aborted:\n\n" + sec.getMessage());
            System.exit(1);
        } catch (Throwable t) {
            BootLog.error("Unexpected bootstrapper error", t);
            if (required) {
                BootUi.showError("packsync failed to start:\n\n" + t.getMessage());
                System.exit(1);
            }
        }
    }

    static Path gameDir() {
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

    static String gameDirFromCommand(String cmd) {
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
}
