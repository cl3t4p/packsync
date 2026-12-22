package com.cl3t4p.packsync;

import java.lang.instrument.Instrumentation;
import java.net.URI;
import java.nio.file.Path;

/**
 * Java agent: add to the launcher installation's JVM arguments
 * <pre>  -javaagent:packsync.jar=https://example.com/pack/manifest.json</pre>
 * It runs before the game's main class (vanilla, Fabric, Quilt, Forge, NeoForge), syncs the game directory,
 * then lets the game start normally.
 *
 * Optional JVM properties:
 * <ul>
 *   <li>{@code -Dpacksync.required=true} do not start the game if the sync fails</li>
 *   <li>{@code -Dpacksync.ui=false} no progress window</li>
 * </ul>
 */
public final class Agent {
    private Agent() {}

    public static void premain(String agentArgs, Instrumentation inst) {
        boolean required = Boolean.getBoolean("packsync.required");
        try {
            run(agentArgs, required);
        } catch (Throwable t) {
            // never let a bug in the sync crash the game, unless the pack demands it
            Log.error("Unexpected error", t);
            if (required) System.exit(1);
        }
    }

    private static void run(String agentArgs, boolean required) {
        Path gameDir = gameDir();
        Log.toFile(gameDir.resolve(".packsync").resolve("packsync.log"));
        String url = agentArgs != null && !agentArgs.isBlank() ? agentArgs.trim() : System.getProperty("packsync.url");
        if (url == null || url.isBlank()) {
            Log.warn("No manifest URL: use -javaagent:packsync.jar=https://your.server/manifest.json");
            return;
        }
        Log.info("packsync " + Main.VERSION + ", game dir " + gameDir);

        try (ProgressUi ui = new ProgressUi("Updating mods")) {
            String problem;
            try {
                Sync.Result r = new Sync(URI.create(url), gameDir, ui).run();
                if (r.failures.isEmpty()) return;
                StringBuilder b = new StringBuilder(r.failures.size() + " file(s) could not be downloaded:");
                r.failures.stream().limit(8).forEach(f -> b.append("\n- ").append(f));
                if (r.failures.size() > 8) b.append("\n...");
                problem = b.toString();
            } catch (Exception e) {
                Log.error("Sync failed", e);
                problem = "Could not sync mods: " + e.getMessage();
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

    /** --gameDir from the game's command line; the launcher also uses it as the working directory. */
    private static Path gameDir() {
        String override = System.getProperty("packsync.gameDir");
        if (override != null && !override.isBlank()) return Path.of(override).toAbsolutePath().normalize();
        // Linux/macOS: exact argv
        String[] args = ProcessHandle.current().info().arguments().orElse(new String[0]);
        for (int i = 0; i + 1 < args.length; i++) {
            if (args[i].equals("--gameDir")) return Path.of(args[i + 1]).toAbsolutePath().normalize();
        }
        // Windows (no argv from ProcessHandle): "<mainClass> arg arg ..." joined with spaces
        String fromCmd = gameDirFromCommand(System.getProperty("sun.java.command", ""));
        if (fromCmd != null) return Path.of(fromCmd).toAbsolutePath().normalize();
        // the vanilla launcher also starts the game in the game directory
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
