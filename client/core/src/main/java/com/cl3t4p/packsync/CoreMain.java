package com.cl3t4p.packsync;

import com.cl3t4p.packsync.bootapi.CoreContext;
import com.cl3t4p.packsync.bootapi.CoreEntry;
import com.cl3t4p.packsync.bootapi.CoreLaunchCancelled;
import com.cl3t4p.packsync.bootapi.CoreSecurityAbort;

import java.net.URI;
import java.nio.file.Path;

/**
 * {@link CoreEntry} implementation loaded inside an isolated child-first {@code CoreClassLoader}
 * by the immutable {@code packsync.jar} bootstrapper.
 */
public final class CoreMain implements CoreEntry {
    private static volatile CoreContext activeContext;
    private static volatile SignedPayload.Keyset activeKeyset;

    public CoreMain() {}

    static CoreContext activeContext() {
        return activeContext;
    }

    static Path activeSelfJar() {
        CoreContext ctx = activeContext;
        return ctx != null ? ctx.selfJar() : null;
    }

    static SignedPayload.Keyset activeKeyset() throws SecurityViolationException {
        SignedPayload.Keyset ks = activeKeyset;
        if (ks != null) return ks;
        throw new SecurityViolationException(
                "No verified operational keyset available: packsync requires a pinned packsync-root.json and verified /client/keys.json");
    }

    private static void installContext(CoreContext ctx) throws CoreSecurityAbort {
        activeContext = ctx;
        if (ctx != null && ctx.verifiedKeysJson() != null && !ctx.verifiedKeysJson().isBlank()) {
            try {
                activeKeyset = SignedPayload.parseDynamicKeyset(ctx.verifiedKeysJson(), "verified /client/keys.json");
            } catch (SecurityViolationException e) {
                throw new CoreSecurityAbort("Invalid verified operational keyset passed by bootstrapper: " + e.getMessage(), e);
            }
        } else {
            activeKeyset = null;
        }
    }

    private static void clearContext() {
        activeContext = null;
        activeKeyset = null;
        Http.shutdown();
    }

    @Override
    public void runAgent(CoreContext ctx) throws CoreSecurityAbort, CoreLaunchCancelled {
        installContext(ctx);
        try {
            boolean required = Boolean.getBoolean("packsync.required");
            Path gameDir = ctx != null && ctx.gameDir() != null ? ctx.gameDir() : Agent.gameDir();
            Path logFile = gameDir.resolve(".packsync").resolve("packsync.log");
            try {
                Sync.assertNoSymlinkUnderRoot(gameDir, logFile);
                Log.toFile(logFile);
            } catch (SecurityViolationException e) {
                Log.error("SECURITY FAILURE", e);
                throw new CoreSecurityAbort(e.getMessage(), e);
            } catch (java.io.IOException ignored) {
            }

            String agentArgs = ctx != null ? ctx.agentArgs() : null;
            String url = agentArgs != null && !agentArgs.isBlank() ? agentArgs.trim() : System.getProperty("packsync.url");
            if (url == null || url.isBlank()) {
                String problem = "No manifest URL: use -javaagent:packsync.jar=https://your.server/packs/<pack>/<variant>/manifest.json";
                Log.warn(problem);
                if (!required) return;
                try (ProgressUi ui = new ProgressUi("Updating mods")) {
                    ui.showError(problem + "\n\nThis pack requires an up-to-date sync to start.");
                }
                Log.warn("Launch cancelled (packsync.required=true)");
                throw new CoreSecurityAbort(problem);
            }

            long keysRev = ctx != null ? ctx.verifiedKeysRevision() : 0L;
            long clientRev = ctx != null ? ctx.verifiedClientRevision() : 0L;
            Log.info("packsync-core " + Main.VERSION
                    + " (keysRev=" + keysRev + ", clientRev=" + clientRev + "), game dir " + gameDir);

            SignedPayload.Keyset keyset;
            try {
                keyset = activeKeyset();
            } catch (SecurityViolationException e) {
                Log.error("SECURITY FAILURE", e);
                throw new CoreSecurityAbort(e.getMessage(), e);
            }

            try (ProgressUi ui = new ProgressUi("Updating mods")) {
                String problem;
                try {
                    Sync sync = new Sync(URI.create(url), gameDir, ui, keyset, keysRev, clientRev);
                    Sync.Result r = sync.run();
                    if (r.failures.isEmpty()) return;
                    problem = url + "\nfailed because " + r.failures.size() + " file(s) could not be downloaded or installed.";
                } catch (SecurityViolationException e) {
                    Log.error("SECURITY FAILURE", e);
                    throw new CoreSecurityAbort(e.getMessage(), e);
                } catch (Exception e) {
                    Log.error("Sync failed", e);
                    problem = url + "\nfailed because " + Agent.reason(e) + ".";
                }

                if (required) {
                    ui.showError(problem + "\n\nThis pack requires an up-to-date sync to start.");
                    Log.warn("Launch cancelled (packsync.required=true)");
                    throw new CoreLaunchCancelled("packsync.required=true and sync did not complete");
                }
                if (!ui.askContinue(problem)) {
                    Log.warn("Launch cancelled by user");
                    throw new CoreLaunchCancelled("Launch cancelled by user");
                }
            }
        } finally {
            clearContext();
        }
    }

    @Override
    public int runMain(String[] args, CoreContext ctx) throws Exception {
        installContext(ctx);
        try {
            return Main.runCli(args);
        } catch (SecurityViolationException sec) {
            Log.error("SECURITY FAILURE", sec);
            throw new CoreSecurityAbort(sec.getMessage(), sec);
        } catch (Exception e) {
            for (Throwable t = e.getCause(); t != null; t = t.getCause()) {
                if (t instanceof SecurityViolationException sec) {
                    Log.error("SECURITY FAILURE", sec);
                    throw new CoreSecurityAbort(sec.getMessage(), sec);
                }
            }
            throw e;
        } finally {
            clearContext();
        }
    }
}
