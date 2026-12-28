package com.cl3t4p.packsync.boot;

import com.cl3t4p.packsync.bootapi.CoreLaunchCancelled;
import com.cl3t4p.packsync.bootapi.CoreSecurityAbort;

/**
 * Double-click / CLI entrypoint ({@code java -jar packsync.jar ...}).
 * Bootstraps the latest verified {@code packsync-core.jar} using the user cache directory and
 * delegates execution while preserving {@code packsync.jar} as {@code CoreContext.selfJar()}.
 */
public final class Main {
    private Main() {}

    public static void main(String[] args) {
        try {
            String serverHint = extractServerHint(args);
            int code = Bootstrapper.runMain(args, Bootstrapper.selfJar(), Bootstrapper.userCacheDir(), serverHint);
            if (code != 0) System.exit(code);
        } catch (CoreLaunchCancelled cancel) {
            System.err.println(cancel.getMessage());
            System.exit(1);
        } catch (BootSecurityException | CoreSecurityAbort sec) {
            BootLog.error("SECURITY CHECK FAILED", sec);
            boolean guiMode = args == null || args.length == 0 || "gui".equals(args[0]);
            if (guiMode) {
                BootUi.showError("SECURITY CHECK FAILED:\n\n" + sec.getMessage());
            } else {
                System.err.println("SECURITY CHECK FAILED: " + sec.getMessage());
            }
            System.exit(1);
        } catch (Throwable t) {
            BootLog.error("Fatal error", t);
            System.err.println(t.getMessage());
            System.exit(1);
        }
    }

    private static String extractServerHint(String[] args) {
        if (args != null && args.length >= 2) {
            if (("install".equals(args[0]) || "sync".equals(args[0])) && !args[1].startsWith("-")) {
                return args[1];
            }
        }
        return Bootstrapper.embeddedServerUrl();
    }
}
