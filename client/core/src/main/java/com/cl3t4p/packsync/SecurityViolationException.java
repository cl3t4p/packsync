package com.cl3t4p.packsync;

import java.io.IOException;

/**
 * Thrown when a cryptographic, scope, rollback, expiry, or transport-security check fails.
 * Unlike transient network errors, the agent always fails closed on this exception.
 */
public final class SecurityViolationException extends IOException {
    public SecurityViolationException(String message) {
        super(message);
    }

    public SecurityViolationException(String message, Throwable cause) {
        super(message, cause);
    }
}
