package com.cl3t4p.packsync.bootapi;

/**
 * Fail-closed security abort raised by {@link CoreEntry}.
 * The bootstrapper MUST abort launch immediately on this exception and NEVER fall back to an older core.
 */
public final class CoreSecurityAbort extends Exception {
    public CoreSecurityAbort(String message) {
        super(message);
    }

    public CoreSecurityAbort(String message, Throwable cause) {
        super(message, cause);
    }
}
