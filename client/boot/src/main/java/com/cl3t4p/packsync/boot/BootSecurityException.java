package com.cl3t4p.packsync.boot;

/**
 * Fail-closed security violation raised during bootstrapper verification (bad signature,
 * duplicate signer, rollback, expiry, origin mismatch, symlink traversal, or insecure transport).
 * Never triggers fallback to an older core.
 */
public final class BootSecurityException extends Exception {
    public BootSecurityException(String message) {
        super(message);
    }

    public BootSecurityException(String message, Throwable cause) {
        super(message, cause);
    }
}
