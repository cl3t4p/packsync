package com.cl3t4p.packsync;

import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Properties;

/**
 * Installer defaults baked into the jar at build time from {@code installer.properties} (see build.gradle.kts), plus the
 * pack icon. Every key is optional: a jar built without them behaves like a generic installer.
 */
final class Settings {
    static final String RESOURCE = "/packsync-installer.properties";
    static final String ICON = "/packsync-icon.png";
    private static final Properties P = load();
    private static byte[] icon;
    private static boolean iconLoaded;

    private Settings() {}

    private static Properties load() {
        Properties p = new Properties();
        try (InputStream in = Settings.class.getResourceAsStream(RESOURCE)) {
            if (in != null) p.load(new InputStreamReader(in, StandardCharsets.UTF_8));
        } catch (IOException ignored) {
        }
        return p;
    }

    /** The value, trimmed, or null if missing or blank. */
    static String get(String key) {
        String v = P.getProperty(key);
        return v == null || v.isBlank() ? null : v.trim();
    }

    static boolean flag(String key) {
        String v = get(key);
        return v != null && (v.equalsIgnoreCase("true") || v.equalsIgnoreCase("yes") || v.equals("1"));
    }

    static int memoryGb(int fallback) {
        try {
            String v = get("memory");
            return v == null ? fallback : Math.max(1, Integer.parseInt(v.replaceAll("(?i)\\s*g[b]?$", "")));
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    /** {@code launcher=prism} or {@code launcher=vanilla}, else null (auto-detect). */
    static Installer.Target target() {
        String v = get("launcher");
        if (v == null) return null;
        v = v.toLowerCase(Locale.ROOT);
        if (v.startsWith("prism")) return Installer.Target.PRISM;
        if (v.equals("vanilla") || v.startsWith("minecraft") || v.equals("official")) return Installer.Target.VANILLA;
        return null;
    }

    /** The PNG baked into the jar, or null. */
    static synchronized byte[] icon() {
        if (!iconLoaded) {
            iconLoaded = true;
            try (InputStream in = Settings.class.getResourceAsStream(ICON)) {
                if (in != null) icon = in.readAllBytes();
            } catch (IOException ignored) {
            }
        }
        return icon;
    }
}
