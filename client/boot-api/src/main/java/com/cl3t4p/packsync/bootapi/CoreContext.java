package com.cl3t4p.packsync.bootapi;

import java.nio.file.Path;
import java.util.Map;

/**
 * Immutable context passed from the {@code packsync.jar} bootstrapper into {@link CoreEntry}.
 * Strictly JDK-typed so the ABI remains frozen across future Bouncy Castle and core upgrades.
 */
public record CoreContext(
        Path gameDir,
        Path selfJar,
        String agentArgs,              // raw -javaagent argument (manifest URL)
        String clientOrigin,           // derived https://host[:port] (or null if unknown/offline)
        String verifiedKeysJson,       // exact verified UTF-8 JSON of active operational keys.json (or null if offline baseline)
        long verifiedKeysRevision,
        long verifiedClientRevision,
        String coreSha256,
        int bootAbiVersion,
        Map<String, String> extras     // forward-compatible key/value bag
) {}
