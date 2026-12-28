package com.cl3t4p.packsync.bootapi;

/**
 * Frozen ABI entrypoint implemented by {@code packsync-core.jar} and invoked by the immutable
 * {@code packsync.jar} bootstrapper across a child-first {@code URLClassLoader}.
 */
public interface CoreEntry {
    int BOOT_ABI_VERSION = 1;

    /**
     * Runs pre-launch sync. Must throw {@link CoreSecurityAbort} for fail-closed
     * security violations (which MUST NOT trigger bootstrapper fallback).
     */
    void runAgent(CoreContext ctx) throws CoreSecurityAbort, CoreLaunchCancelled;

    /** Runs CLI/GUI mode when invoked via {@code java -jar packsync.jar ...}. */
    int runMain(String[] args, CoreContext ctx) throws Exception;
}
