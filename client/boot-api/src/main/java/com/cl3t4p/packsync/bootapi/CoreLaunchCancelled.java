package com.cl3t4p.packsync.bootapi;

/**
 * Clean non-security launch cancellation raised by {@link CoreEntry#runAgent} (for example,
 * user clicked Cancel after a transient network failure or {@code packsync.required=true} aborted
 * on an offline server).
 *
 * The bootstrapper clears {@code trying.json} WITHOUT blacklisting the core SHA-256 and exits cleanly.
 */
public final class CoreLaunchCancelled extends Exception {
    public CoreLaunchCancelled(String message) {
        super(message);
    }

    public CoreLaunchCancelled(String message, Throwable cause) {
        super(message, cause);
    }
}
