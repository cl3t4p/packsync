package com.cl3t4p.packsync;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Sets up a pack for the vanilla Minecraft Launcher: installs the mod loader (Forge, NeoForge, Fabric, Quilt),
 * copies packsync.jar into the pack's game directory, adds a launcher installation (profile) with the
 * {@code -javaagent:packsync.jar=<manifest>} JVM argument, and optionally downloads the mods right away.
 */
public final class Installer {
    /** A jar may carry the server URL in this resource, so players don't have to type it. */
    public static final String EMBEDDED_SERVER = "/packsync-server.txt";
    private static final String DEFAULT_JVM_ARGS = "-XX:+UnlockExperimentalVMOptions -XX:+UseG1GC "
            + "-XX:G1NewSizePercent=20 -XX:G1ReservePercent=20 -XX:MaxGCPauseMillis=50 -XX:G1HeapRegionSize=32M";

    public interface Listener extends Sync.Listener {
        default void log(String line) {}
    }

    public static final class Variant {
        public String name, url;
        public long files, bytes;

        @Override public String toString() {
            return files > 0 ? name + "  (" + files + " files, " + (bytes / 1_000_000) + " MB)" : name;
        }
    }

    public static final class Pack {
        public String name, minecraft, loader, description;
        public final List<Variant> variants = new ArrayList<>();

        @Override public String toString() {
            StringBuilder b = new StringBuilder(name);
            if (minecraft != null) b.append("  (Minecraft ").append(minecraft);
            if (loader != null) b.append(minecraft != null ? ", " : "  (").append(loader);
            if (minecraft != null || loader != null) b.append(')');
            return b.toString();
        }
    }

    public enum Target {
        VANILLA("Minecraft Launcher", "Minecraft folder", "Game folder"),
        PRISM("Prism Launcher", "Prism folder", "Instance folder");

        public final String title, dirLabel, gameDirLabel;

        Target(String title, String dirLabel, String gameDirLabel) {
            this.title = title;
            this.dirLabel = dirLabel;
            this.gameDirLabel = gameDirLabel;
        }

        @Override public String toString() { return title; }
    }

    /** What to install. */
    public static final class Options {
        public Target target = Target.VANILLA;
        public Pack pack;
        public Variant variant;
        /** Vanilla: the .minecraft folder. Prism: Prism's data folder (the one with prismlauncher.cfg). */
        public Path minecraftDir;
        /** Vanilla: the installation's game directory. Prism: the instance folder (the game runs in its minecraft/). */
        public Path gameDir;
        public int memoryGb = Settings.memoryGb(defaultMemoryGb());
        public boolean syncNow = true;
        /** Offline builds: the mods zip to unpack into the game folder (default: {@link #offlineZip()}). */
        public Path zip;
    }

    private static final java.util.Set<String> FABRIC_HOSTS = java.util.Set.of("meta.fabricmc.net");
    private static final java.util.Set<String> QUILT_HOSTS = java.util.Set.of("meta.quiltmc.org");
    private static final java.util.Set<String> FORGE_HOSTS = java.util.Set.of("maven.minecraftforge.net", "files.minecraftforge.net");
    private static final java.util.Set<String> NEOFORGE_HOSTS = java.util.Set.of("maven.neoforged.net");
    private Installer() {}

    // ------------------------------------------------------------------ server index

    public static String embeddedServer() {
        // the server writes packsync-server.txt into the jar it hands out: it knows its own public address best
        try (InputStream in = Installer.class.getResourceAsStream(EMBEDDED_SERVER)) {
            if (in != null) {
                String s = new String(in.readAllBytes(), StandardCharsets.UTF_8).trim();
                if (!s.isEmpty()) return s;
            }
        } catch (IOException ignored) {
        }
        String fromSettings = Settings.get("server");
        if (fromSettings != null && !fromSettings.isBlank()) return fromSettings;
        com.cl3t4p.packsync.bootapi.CoreContext ctx = CoreMain.activeContext();
        return ctx != null && ctx.clientOrigin() != null && !ctx.clientOrigin().isBlank() ? ctx.clientOrigin() : null;
    }

    /** {@code https://packs.example.com} or a full {@code .../packs/index.json} URL. */
    public static URI indexUri(String server) {
        String s = server.trim();
        if (!s.contains("://")) s = "https://" + s;
        if (!s.endsWith(".json")) s = s.replaceAll("/+$", "") + "/packs/index.json";
        return URI.create(s);
    }

    @SuppressWarnings("unchecked")
    public static List<Pack> loadIndex(String server) throws IOException, InterruptedException {
        URI uri = indexUri(server);
        checkSecure(uri);
        Http.Document doc = Http.fetch(uri, Http.MAX_JSON, 120, false, null);
        checkSecure(doc.uri());
        String raw = new String(doc.body(), StandardCharsets.UTF_8);
        SignedPayload.Verified verified = SignedPayload.verifyAndParseObject(
                raw, SignedPayload.CTX_INDEX, CoreMain.activeKeyset(), "index");
        checkIndexRevisionAntiRollback(uri, verified.revision);
        Map<String, Object> index = verified.object;
        List<Pack> packs = new ArrayList<>();
        for (Object o : (List<Object>) index.getOrDefault("packs", List.of())) {
            Map<String, Object> p = (Map<String, Object>) o;
            Pack pack = new Pack();
            pack.name = (String) p.get("name");
            pack.minecraft = (String) p.get("minecraft");
            pack.loader = (String) p.get("loader");
            pack.description = (String) p.get("description");
            checkName("pack name", pack.name);
            checkVersions(pack);
            Map<String, Object> vs = (Map<String, Object>) p.getOrDefault("variants", Map.of());
            for (Map.Entry<String, Object> ve : vs.entrySet()) {
                Map<String, Object> v = (Map<String, Object>) ve.getValue();
                Variant var = new Variant();
                var.name = ve.getKey();
                checkName("variant name", var.name);
                URI resolved = uri.resolve((String) v.get("url"));
                checkSecure(resolved);
                Sync.verifyUrlScope(resolved, pack.name, var.name);
                var.url = resolved.toString();
                if (v.get("files") instanceof Number n) var.files = n.longValue();
                if (v.get("bytes") instanceof Number n) var.bytes = n.longValue();
                pack.variants.add(var);
            }
            if (pack.name != null && !pack.variants.isEmpty()) packs.add(pack);
        }
        return packs;
    }

    private static String canonicalIndexKey(URI uri) {
        URI n = uri.normalize();
        String scheme = n.getScheme() == null ? "" : n.getScheme().toLowerCase(Locale.ROOT);
        String host = n.getHost() == null ? "" : n.getHost().toLowerCase(Locale.ROOT);
        int port = n.getPort();
        boolean defaultPort = (scheme.equals("https") && port == 443) || (scheme.equals("http") && port == 80);
        String portPart = (port > 0 && !defaultPort) ? (":" + port) : "";
        String path = n.getRawPath() == null ? "" : n.getRawPath();
        return scheme + "://" + host + portPart + path;
    }

    @SuppressWarnings("unchecked")
    private static void checkIndexRevisionAntiRollback(URI indexUri, long revision) throws SecurityViolationException {
        String key = canonicalIndexKey(indexUri);
        Path stateFile = Path.of(System.getProperty("user.home"), ".packsync", "index-revisions.json");
        Map<String, Object> revs = new LinkedHashMap<>();
        try {
            if (Files.isRegularFile(stateFile)) {
                Map<String, Object> loaded = Json.parseObject(Files.readString(stateFile, StandardCharsets.UTF_8));
                revs.putAll(loaded);
            }
        } catch (IOException | IllegalArgumentException ignored) {
        }
        Object prevObj = revs.get(key);
        if (prevObj instanceof Number n && revision < n.longValue()) {
            throw new SecurityViolationException(
                    "Index rollback detected for " + key + ": server offered revision " + revision
                            + ", but this installation already verified revision " + n.longValue());
        }
        long best = prevObj instanceof Number n ? Math.max(n.longValue(), revision) : revision;
        revs.put(key, best);
        try {
            Files.createDirectories(stateFile.getParent());
            Path tmp = stateFile.resolveSibling("index-revisions.json.tmp");
            Files.writeString(tmp, Json.write(revs), StandardCharsets.UTF_8);
            Sync.moveWithRetry(tmp, stateFile);
        } catch (IOException e) {
            Log.warn("Could not persist index anti-rollback state to " + stateFile + ": " + e.getMessage());
        }
    }

    /** Names from the server become folder names and launcher settings: no separators, "..", spaces or line breaks. */
    private static void checkName(String what, String name) throws IOException {
        if (name == null || name.length() > 64
                || !name.matches("[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9_-])?")
                || Sync.isWindowsReservedName(name))
            throw new IOException("The server sent an invalid " + what + ": " + printable(name));
    }

    /** Versions from the server end up in download URLs and launcher files. */
    private static void checkVersions(Pack pack) throws IOException {
        String version = "[A-Za-z0-9][A-Za-z0-9._+-]*";
        if (pack.minecraft != null && !pack.minecraft.trim().matches("(" + version + ")?"))
            throw new IOException("The server sent an invalid Minecraft version: " + printable(pack.minecraft));
        if (pack.loader != null && !pack.loader.trim().matches("(" + version + "( +" + version + ")?)?"))
            throw new IOException("The server sent an invalid loader: " + printable(pack.loader));
    }

    private static String printable(String s) {
        return s == null ? "(missing)" : "'" + s.replaceAll("\\p{Cntrl}", "?") + "'";
    }

    /** {@code parent/name}, refusing a name that would point anywhere but directly inside {@code parent}. */
    private static Path child(Path parent, String name) {
        Path base = parent.toAbsolutePath().normalize();
        Path p = base.resolve(name).normalize();
        if (!base.equals(p.getParent())) throw new IllegalArgumentException("Unsafe pack name: " + printable(name));
        return p;
    }

    // ------------------------------------------------------------------ offline (no server yet)

    /** True if this build installs from a mods zip instead of a server (installer.properties {@code offline=}). */
    public static boolean offline() {
        return Settings.get("offline") != null;
    }

    /** The pack described by installer.properties alone: {@code pack}, {@code minecraft}, {@code loader}, one variant. */
    public static Pack offlinePack() {
        Pack pack = new Pack();
        pack.name = defaultPackName() != null ? defaultPackName() : "pack";
        pack.minecraft = Settings.get("minecraft");
        pack.loader = Settings.get("loader");
        Variant v = new Variant();
        v.name = Settings.get("variant") != null ? Settings.get("variant") : "offline";
        pack.variants.add(v); // url stays null: nothing to sync from
        return pack;
    }

    /** {@code offline=} resolved next to this jar (then the current folder); may not exist. */
    public static Path offlineZip() {
        String name = Settings.get("offline");
        if (name == null) return null;
        Path p = Path.of(name);
        if (p.isAbsolute()) return p;
        Path self = selfJar();
        if (self != null && self.getParent() != null && Files.isRegularFile(self.getParent().resolve(p)))
            return self.getParent().resolve(p);
        Path cwd = p.toAbsolutePath();
        return Files.isRegularFile(cwd) || self == null || self.getParent() == null ? cwd : self.getParent().resolve(p);
    }

    /** Where the list of files an offline install unpacked is kept, to remove them when a newer zip drops them. */
    private static final String OFFLINE_LIST = ".packsync/offline-files.txt";

    /**
     * Unpacks {@code zip} into {@code game}. Entries keep their paths (mods/x.jar, config/...); a .jar at the top
     * level goes into mods/. Files a previous offline install put there that the new zip no longer has are deleted;
     * other files (the player's own mods, worlds, options) are left alone.
     */
    private static final int MAX_OFFLINE_ENTRIES = 20_000;
    private static final long MAX_OFFLINE_ENTRY_BYTES = 512L * 1024 * 1024;
    private static final long MAX_OFFLINE_TOTAL_BYTES = 4L * 1024 * 1024 * 1024;

    static int unpackZip(Path zip, Path game, Listener l) throws IOException {
        Path root = game.toAbsolutePath().normalize();
        List<String> written = new ArrayList<>();
        long totalExtracted = 0L;
        try (ZipFile z = new ZipFile(zip.toFile())) {
            List<ZipEntry> entries = z.stream().filter(e -> !e.isDirectory()).map(e -> (ZipEntry) e).toList();
            if (entries.size() > MAX_OFFLINE_ENTRIES) {
                throw new IOException("Too many entries in " + zip.getFileName() + " (max " + MAX_OFFLINE_ENTRIES + ")");
            }
            int done = 0;
            l.progress(0, entries.size());
            byte[] buf = new byte[64 * 1024];
            for (ZipEntry e : entries) {
                String name = e.getName().replace('\\', '/');
                if (!name.contains("/") && name.toLowerCase(Locale.ROOT).endsWith(".jar")) name = "mods/" + name;
                Path out;
                try {
                    out = Sync.resolveSafeUnder(root, name);
                } catch (IllegalArgumentException ex) {
                    throw new IOException("Unsafe path in " + zip.getFileName() + ": " + e.getName() + " (" + ex.getMessage() + ")");
                }
                String relPosix = root.relativize(out).toString().replace('\\', '/');
                Sync.assertNoSymlinkUnderRoot(root, out);
                Files.createDirectories(out.getParent());
                Sync.assertNoSymlinkUnderRoot(root, out);
                Path tmp = out.resolveSibling(out.getFileName() + ".packsync-tmp");
                Sync.assertNoSymlinkUnderRoot(root, tmp);
                Files.deleteIfExists(tmp);
                long entryBytes = 0L;
                try (InputStream in = z.getInputStream(e);
                     var fos = Files.newOutputStream(tmp,
                             java.nio.file.StandardOpenOption.CREATE_NEW,
                             java.nio.file.StandardOpenOption.WRITE)) {
                    int n;
                    while ((n = in.read(buf)) > 0) {
                        entryBytes += n;
                        totalExtracted += n;
                        if (entryBytes > MAX_OFFLINE_ENTRY_BYTES || totalExtracted > MAX_OFFLINE_TOTAL_BYTES) {
                            throw new IOException("Zip entry exceeds maximum extraction size: " + e.getName());
                        }
                        fos.write(buf, 0, n);
                    }
                } catch (IOException ex) {
                    try { Files.deleteIfExists(tmp); } catch (IOException ignored) { }
                    throw ex;
                }
                Sync.moveWithRetry(tmp, out);
                written.add(relPosix);
                l.progress(++done, entries.size());
            }
        }
        Path list = root.resolve(OFFLINE_LIST);
        if (Files.isRegularFile(list)) {
            java.util.Set<String> now = new java.util.HashSet<>(written);
            for (String old : Files.readAllLines(list, StandardCharsets.UTF_8)) {
                if (old.isBlank() || now.contains(old)) continue;
                try {
                    Path f = Sync.resolveSafeUnder(root, old);
                    Sync.assertNoSymlinkUnderRoot(root, f);
                    if (Files.deleteIfExists(f)) l.log("Removed " + old + " (no longer in the pack)");
                } catch (SecurityViolationException ex) {
                    throw ex;
                } catch (IllegalArgumentException | IOException ignored) { }
            }
        }
        Sync.assertNoSymlinkUnderRoot(root, list);
        Files.createDirectories(list.getParent());
        Sync.assertNoSymlinkUnderRoot(root, list);
        Files.write(list, written, StandardCharsets.UTF_8);
        return written.size();
    }

    private static Path requireZip(Options o) throws IOException {
        Path zip = o.zip != null ? o.zip : offlineZip();
        if (zip == null || !Files.isRegularFile(zip))
            throw new IOException("Can't find the mods zip" + (zip != null ? " (" + zip + ")" : "")
                    + ". Put " + Settings.get("offline") + " in the same folder as this installer.");
        return zip;
    }

    private static void installOfflineMods(Path zip, Path game, Listener l) throws IOException {
        l.status("Copying mods from " + zip.getFileName() + "...");
        l.log("Unpacking " + zip);
        int n = unpackZip(zip, game, l);
        l.log("Mods: " + n + " file(s) installed from " + zip.getFileName());
    }

    /** Mods run with full access to the PC: plain http is only allowed for loopback or -Dpacksync.insecureDev=true. */
    static void checkSecure(URI uri) throws IOException {
        Sync.checkTransportSecurity(uri, false);
    }

    // ------------------------------------------------------------------ defaults

    /** The vanilla launcher's folder (the one with launcher_profiles.json). */
    public static Path defaultMinecraftDir() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        Path home = Path.of(System.getProperty("user.home"));
        if (os.contains("win")) {
            String appData = System.getenv("APPDATA");
            return (appData != null ? Path.of(appData) : home.resolve("AppData").resolve("Roaming")).resolve(".minecraft");
        }
        if (os.contains("mac")) return home.resolve("Library").resolve("Application Support").resolve("minecraft");
        Path normal = home.resolve(".minecraft");
        Path flatpak = home.resolve(".var/app/com.mojang.Minecraft/.minecraft");
        if (!Files.exists(normal.resolve("launcher_profiles.json")) && Files.exists(flatpak.resolve("launcher_profiles.json")))
            return flatpak;
        return normal;
    }

    /** The name shown in the launcher: {@code name} from installer.properties ({variant} is replaced), else "pack (variant)". */
    public static String displayName(Pack pack, Variant variant) {
        String n = Settings.get("name");
        return n != null ? n.replace("{variant}", variant.name).replace("{pack}", pack.name) : pack.name + " (" + variant.name + ")";
    }

    /** The pack this installer is built for (installer.properties {@code pack=}), or null. */
    public static String defaultPackName() {
        return Settings.get("pack");
    }

    /** True if the build locks the installer to its server and pack (installer.properties {@code lock=true}). */
    public static boolean locked() {
        return Settings.flag("lock") && Settings.get("pack") != null;
    }

    /** The variant from installer.properties if the pack has it, else one that fits this PC. */
    public static Variant defaultVariant(Pack pack) {
        String want = Settings.get("variant");
        if (want != null && pack.name.equals(defaultPackName()))
            for (Variant v : pack.variants) if (v.name.equalsIgnoreCase(want)) return v;
        return suggestedVariant(pack);
    }

    public static Path defaultGameDir(Path minecraftDir, Pack pack) {
        return child(minecraftDir.resolve("packsync"), pack.name);
    }

    /** Prism's data folder: the one with prismlauncher.cfg and instances/. */
    public static Path defaultPrismDir() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        Path home = Path.of(System.getProperty("user.home"));
        List<Path> candidates = new ArrayList<>();
        if (os.contains("win")) {
            String appData = System.getenv("APPDATA");
            candidates.add((appData != null ? Path.of(appData) : home.resolve("AppData").resolve("Roaming")).resolve("PrismLauncher"));
        } else if (os.contains("mac")) {
            candidates.add(home.resolve("Library").resolve("Application Support").resolve("PrismLauncher"));
        } else {
            String xdg = System.getenv("XDG_DATA_HOME");
            candidates.add((xdg != null && !xdg.isBlank() ? Path.of(xdg) : home.resolve(".local").resolve("share")).resolve("PrismLauncher"));
            candidates.add(home.resolve(".var/app/org.prismlauncher.PrismLauncher/data/PrismLauncher"));
        }
        for (Path c : candidates) if (Files.exists(c.resolve("prismlauncher.cfg"))) return c;
        return candidates.get(0);
    }

    /** Which launcher to preselect: Prism only if it's set up here and the vanilla launcher isn't. */
    public static Target defaultTarget() {
        Target fixed = Settings.target();
        if (fixed != null) return fixed;
        boolean vanilla = Files.exists(defaultMinecraftDir().resolve("launcher_profiles.json"));
        boolean prism = Files.exists(defaultPrismDir().resolve("prismlauncher.cfg"));
        return prism && !vanilla ? Target.PRISM : Target.VANILLA;
    }

    public static Path defaultLauncherDir(Target t) {
        return t == Target.PRISM ? defaultPrismDir() : defaultMinecraftDir();
    }

    public static Path defaultGameDir(Target t, Path launcherDir, Pack pack) {
        return t == Target.PRISM ? child(prismInstancesDir(launcherDir), pack.name) : defaultGameDir(launcherDir, pack);
    }

    /** InstanceDir from prismlauncher.cfg (relative to the data folder, or absolute), default instances/. */
    static Path prismInstancesDir(Path prismDir) {
        String dir = iniGet(prismDir.resolve("prismlauncher.cfg"), "InstanceDir");
        if (dir == null || dir.isBlank()) return prismDir.resolve("instances");
        Path p = Path.of(dir);
        return p.isAbsolute() ? p : prismDir.resolve(p);
    }

    // ------------------------------------------------------------------ existing installations

    /** An installation of a pack that is already on this PC, so the installer can update it in place. */
    public static final class Existing {
        public Path gameDir;
        /** The variant it uses now, or null if unknown. */
        public Variant variant;
        /** Its memory setting, or 0 if unknown. */
        public int memoryGb;
    }

    /** Finds the pack in the given launcher, even if the player chose another folder. Null if it isn't installed. */
    public static Existing findExisting(Target t, Path launcherDir, Pack pack) {
        try {
            return t == Target.PRISM ? findPrism(launcherDir, pack) : findVanilla(launcherDir, pack);
        } catch (IOException | RuntimeException e) {
            return null; // unreadable launcher files: treat it as a new installation
        }
    }

    private static Existing findVanilla(Path mc, Pack pack) throws IOException {
        for (String fn : new String[] {"launcher_profiles.json", "launcher_profiles_microsoft_store.json"}) {
            Path f = mc.resolve(fn);
            if (!Files.isRegularFile(f)) continue;
            Map<String, Object> root = Json.parseObject(Files.readString(f, StandardCharsets.UTF_8));
            if (!(root.get("profiles") instanceof Map<?, ?> profiles)) continue;
            if (!(profiles.get("packsync-" + pack.name) instanceof Map<?, ?> p)) continue;
            if (!(p.get("gameDir") instanceof String dir) || !Files.isDirectory(Path.of(dir))) continue;
            String args = p.get("javaArgs") instanceof String s ? s : "";
            Existing e = new Existing();
            e.gameDir = Path.of(dir);
            e.variant = variantOf(args, pack);
            var m = java.util.regex.Pattern.compile("(?:^|\\s)-Xmx(\\d{1,6})([GgMm])").matcher(args);
            if (m.find()) {
                int n = Integer.parseInt(m.group(1));
                e.memoryGb = m.group(2).equalsIgnoreCase("g") ? n : mbToGb(n);
            }
            return e;
        }
        return null;
    }

    private static Existing findPrism(Path prismDir, Pack pack) throws IOException {
        Path instances = prismInstancesDir(prismDir);
        Path usual = child(instances, pack.name);
        if (Files.isRegularFile(usual.resolve("instance.cfg")) && Files.isDirectory(prismGameDir(usual).resolve(".packsync")))
            return prismExisting(usual, pack);
        if (!Files.isDirectory(instances)) return null;
        // another folder, e.g. an imported Prism zip: recognised by the manifest it syncs from
        List<Path> dirs;
        try (var s = Files.list(instances)) {
            dirs = s.filter(d -> Files.isRegularFile(d.resolve("instance.cfg"))).sorted().toList();
        }
        for (Path d : dirs) {
            Existing e = prismExisting(d, pack);
            if (e.variant != null) return e;
        }
        return null;
    }

    private static Existing prismExisting(Path instance, Pack pack) {
        Path cfg = instance.resolve("instance.cfg");
        Existing e = new Existing();
        e.gameDir = instance;
        e.variant = variantOf(iniGet(cfg, "JvmArgs"), pack);
        String mem = iniGet(cfg, "MaxMemAlloc");
        if ("true".equalsIgnoreCase(iniGet(cfg, "OverrideMemory")) && mem != null && mem.matches("\\d{1,9}"))
            e.memoryGb = mbToGb(Integer.parseInt(mem));
        return e;
    }

    private static int mbToGb(int mb) {
        return Math.max(1, Math.round(mb / 1024f));
    }

    /** The variant whose manifest the packsync agent in these JVM arguments syncs from, or null. */
    private static Variant variantOf(String jvmArgs, Pack pack) {
        if (jvmArgs == null) return null;
        for (String a : jvmArgs.trim().split("\\s+")) {
            int i = a.indexOf("packsync.jar=");
            if (!a.startsWith("-javaagent:") || i < 0) continue;
            String url = a.substring(i + "packsync.jar=".length());
            for (Variant v : pack.variants) if (url.equals(v.url)) return v;
        }
        return null;
    }

    /** The folder Prism runs the game in: it prefers an existing .minecraft over minecraft. */
    static Path prismGameDir(Path instance) {
        Path dot = instance.resolve(".minecraft");
        return Files.isDirectory(dot) ? dot : instance.resolve("minecraft");
    }

    /** Physical RAM in GB (rounded), or 0 if unknown. */
    public static int totalRamGb() {
        try {
            java.lang.management.OperatingSystemMXBean os = java.lang.management.ManagementFactory.getOperatingSystemMXBean();
            if (os instanceof com.sun.management.OperatingSystemMXBean sun)
                return (int) Math.round(sun.getTotalMemorySize() / (double) (1L << 30));
        } catch (Throwable ignored) {
        }
        return 0;
    }

    /** Memory for the game: enough for a big modded pack, leaving the rest for the system. */
    public static int defaultMemoryGb() {
        int gb = totalRamGb();
        if (gb == 0) return 4;
        if (gb >= 30) return 10;
        if (gb >= 24) return 8;
        if (gb >= 15) return 6;
        if (gb >= 11) return 5;
        if (gb >= 7) return 4;
        return Math.max(2, gb / 2);
    }

    /**
     * A variant that fits this PC. Known names are matched by RAM (heavy/full ≥ 16 GB, normal ≥ 12, light/lite ≥ 8,
     * else potato); otherwise the variants are assumed to go from heaviest to lightest in index order.
     */
    public static Variant suggestedVariant(Pack pack) {
        int gb = totalRamGb();
        String[][] tiers = {
                {"heavy", "full", "ultra", "high"},
                {"normal", "medium", "default", "standard"},
                {"light", "lite", "low"},
                {"potato", "minimal", "min"}};
        int want = gb == 0 ? 1 : gb >= 16 ? 0 : gb >= 12 ? 1 : gb >= 8 ? 2 : 3;
        // closest available tier, preferring lighter when the exact one is missing
        for (int d = 0; d < tiers.length; d++) {
            for (int t : new int[] {want + d, want - d}) {
                if (t < 0 || t >= tiers.length) continue;
                for (String n : tiers[t])
                    for (Variant v : pack.variants) if (v.name.equalsIgnoreCase(n)) return v;
            }
        }
        int n = pack.variants.size();
        return pack.variants.get(Math.min(n - 1, Math.round(want * (n - 1) / 3f)));
    }

    /** Best effort: the launcher rewrites its profiles/instance settings while open, which can undo ours. */
    public static boolean launcherRunning(Target t) {
        try {
            return ProcessHandle.allProcesses().anyMatch(p -> {
                String cmd = p.info().command().orElse("").toLowerCase(Locale.ROOT).replace('\\', '/');
                String exe = cmd.substring(cmd.lastIndexOf('/') + 1);
                if (t == Target.PRISM) return exe.equals("prismlauncher") || exe.equals("prismlauncher.exe");
                return exe.equals("minecraftlauncher.exe") || exe.equals("minecraft-launcher")
                        || exe.equals("minecraft.exe") && cmd.contains("minecraft launcher")
                        || cmd.contains("microsoft.4297127d64ec6") && exe.equals("minecraft.exe");
            });
        } catch (Exception e) {
            return false;
        }
    }

    // ------------------------------------------------------------------ install

    public static void install(Options o, Listener l) throws Exception {
        Path zip = o.variant.url == null ? requireZip(o) : null; // offline: check before touching anything
        URI manifest = zip == null ? URI.create(o.variant.url) : null;
        if (manifest != null) checkSecure(manifest);
        if (o.target == Target.PRISM) {
            installPrism(o, manifest, zip, l);
            return;
        }
        Path mc = o.minecraftDir.toAbsolutePath().normalize();
        Path game = o.gameDir.toAbsolutePath().normalize();
        Files.createDirectories(mc);
        Files.createDirectories(game);
        ensureProfilesFile(mc, l);

        l.status("Installing " + (o.pack.loader != null ? o.pack.loader : "Minecraft " + o.pack.minecraft) + "...");
        String versionId = installLoader(o.pack, mc, l);
        l.log("Launcher version: " + versionId);

        if (manifest != null) {
            l.status("Copying packsync.jar...");
            Path self = selfJar();
            Path target = game.resolve("packsync.jar");
            if (self != null && !self.equals(target.toAbsolutePath())) {
                Sync.assertNoSymlinkUnderRoot(game, target);
                copyAtomicUnderRoot(game, self, target);
                l.log("Copied packsync.jar to " + target);
                preseedCoreCache(game, l);
            } else if (self == null) {
                throw new IOException("Can't find my own jar file: run the installer with java -jar packsync.jar");
            }
        }

        l.status("Adding the launcher installation...");
        String javaArgs = writeProfile(mc, o, versionId, l);
        l.log("JVM arguments: " + javaArgs);

        if (zip != null) {
            installOfflineMods(zip, game, l);
        } else if (o.syncNow) {
            l.status("Downloading mods...");
            Sync.Result r = new Sync(manifest, game, l).run();
            l.log("Mods: " + r);
            if (!r.failures.isEmpty()) {
                l.log(r.failures.size() + " file(s) failed. They will be retried when you press Play.");
                r.failures.stream().limit(10).forEach(f -> l.log("  " + f));
            }
        }
        l.status("Done");
    }

    private static void ensureProfilesFile(Path mc, Listener l) throws IOException {
        if (Files.exists(mc.resolve("launcher_profiles.json"))
                || Files.exists(mc.resolve("launcher_profiles_microsoft_store.json"))) return;
        // Forge's installer refuses to run without it; the launcher fills in the rest on its next start
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("profiles", new LinkedHashMap<>());
        m.put("settings", new LinkedHashMap<>());
        m.put("version", 3);
        Files.writeString(mc.resolve("launcher_profiles.json"), Json.write(m), StandardCharsets.UTF_8);
        l.log("Created launcher_profiles.json (the Minecraft Launcher was never started here?)");
    }

    /** Returns the launcher version id to put in the profile. */
    static String installLoader(Pack pack, Path mc, Listener l) throws Exception {
        if (pack.minecraft == null || pack.minecraft.isBlank())
            throw new IOException(offline() ? "installer.properties has no minecraft= (e.g. minecraft=1.20.1)"
                    : "The server doesn't say which Minecraft version this pack uses (\"minecraft\" in pack.json)");
        String mcv = pack.minecraft.trim();
        if (!isSafeVersionSegment(mcv)) {
            throw new SecurityViolationException("Unsafe Minecraft version string: " + mcv);
        }
        String[] parts = pack.loader == null ? new String[0] : pack.loader.trim().split("\\s+");
        String kind = parts.length == 0 ? "vanilla" : parts[0].toLowerCase(Locale.ROOT);
        if (kind.equals("vanilla") || kind.equals("none")) return mcv;
        if (parts.length != 2) throw new IOException("Unknown loader '" + pack.loader + "' (expected e.g. 'forge 47.4.28')");
        String ver = parts[1];
        if (!isSafeVersionSegment(ver)) {
            throw new SecurityViolationException("Unsafe loader version string: " + ver);
        }
        switch (kind) {
            case "fabric":
                return installProfileJson(mc, "https://meta.fabricmc.net/v2/versions/loader/" + mcv + "/" + ver + "/profile/json", FABRIC_HOSTS, l);
            case "quilt":
                return installProfileJson(mc, "https://meta.quiltmc.org/v3/versions/loader/" + mcv + "/" + ver + "/profile/json", QUILT_HOSTS, l);
            case "forge": {
                String full = ver.startsWith(mcv + "-") ? ver : mcv + "-" + ver;
                return runForgeInstaller(mc, "https://maven.minecraftforge.net/net/minecraftforge/forge/"
                        + full + "/forge-" + full + "-installer.jar", FORGE_HOSTS, l);
            }
            case "neoforge": {
                // NeoForge for 1.20.1 was still published as "forge"
                if (mcv.equals("1.20.1")) {
                    String full = ver.startsWith("1.20.1-") ? ver : "1.20.1-" + ver;
                    return runForgeInstaller(mc, "https://maven.neoforged.net/releases/net/neoforged/forge/"
                            + full + "/forge-" + full + "-installer.jar", NEOFORGE_HOSTS, l);
                }
                return runForgeInstaller(mc, "https://maven.neoforged.net/releases/net/neoforged/neoforge/"
                        + ver + "/neoforge-" + ver + "-installer.jar", NEOFORGE_HOSTS, l);
            }
            default:
                throw new IOException("Unsupported loader '" + kind + "' (forge, neoforge, fabric, quilt or vanilla)");
        }
    }

    /** Validates a Minecraft or mod-loader version token before interpolating into upstream metadata/Maven URLs. */
    static boolean isSafeVersionSegment(String s) {
        if (s == null || s.isEmpty() || s.length() > 64) return false;
        if (s.contains("..")) return false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean ok = (c >= 'A' && c <= 'Z')
                    || (c >= 'a' && c <= 'z')
                    || (c >= '0' && c <= '9')
                    || c == '.' || c == '_' || c == '+' || c == '-';
            if (!ok) return false;
        }
        return true;
    }

    /** Validates a loader profile/version ID that becomes a directory and filename under versions/. */
    static boolean isSafeVersionId(String s) {
        if (s == null || s.isBlank() || s.length() > 128) return false;
        if (s.equals(".") || s.equals("..") || s.contains("/") || s.contains("\\")
                || s.contains("..") || s.contains(":")) return false;
        if (s.endsWith(".") || s.endsWith(" ")) return false;
        if (Sync.isWindowsReservedName(s)) return false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean bidi = c == '\u061C' || c == '\u200E' || c == '\u200F'
                    || (c >= '\u202A' && c <= '\u202E')
                    || (c >= '\u2066' && c <= '\u2069');
            if (Character.isISOControl(c) || bidi || "<>\"|?*".indexOf(c) >= 0) return false;
        }
        return true;
    }

    /** Fabric/Quilt: the launcher profile JSON is all that's needed; the launcher downloads the libraries. */
    private static String installProfileJson(Path mc, String url, java.util.Set<String> allowedHosts, Listener l) throws Exception {
        l.log("Downloading " + url);
        String body = new String(Http.get(URI.create(url), Http.MAX_JSON, 120, allowedHosts), StandardCharsets.UTF_8);
        Object id = Json.parseObject(body).get("id");
        if (!(id instanceof String s) || !isSafeVersionId(s))
            throw new IOException("Unexpected profile from " + url);
        Path dir = mc.resolve("versions").resolve(s);
        Files.createDirectories(dir);
        Files.writeString(dir.resolve(s + ".json"), body, StandardCharsets.UTF_8);
        Path jar = dir.resolve(s + ".jar");
        if (!Files.exists(jar)) Files.write(jar, new byte[0]); // like the official installers: the launcher expects one
        return s;
    }

    /** Verifies a downloaded Maven artifact against its sidecar .sha256 or .sha512 digest on the same pinned host. */
    private static void verifyMavenChecksum(String jarUrl, byte[] jarBytes, java.util.Set<String> allowedHosts, Listener l)
            throws IOException, InterruptedException {
        String[][] schemes = {
                {".sha256", "SHA-256", "64"},
                {".sha512", "SHA-512", "128"}
        };
        for (String[] sc : schemes) {
            String ext = sc[0], alg = sc[1];
            int hexLen = Integer.parseInt(sc[2]);
            byte[] raw;
            try {
                raw = get(URI.create(jarUrl + ext), 4096, allowedHosts);
            } catch (SecurityViolationException ex) {
                throw ex;
            } catch (IOException ex) {
                continue;
            }
            String text = new String(raw, StandardCharsets.UTF_8).trim();
            String expected = text.isEmpty() ? "" : text.split("\\s+")[0].toLowerCase(Locale.ROOT);
            if (expected.length() != hexLen || !expected.matches("[0-9a-f]+")) {
                throw new SecurityViolationException("Malformed " + alg + " checksum sidecar at " + jarUrl + ext);
            }
            try {
                java.security.MessageDigest md = java.security.MessageDigest.getInstance(alg);
                String actual = java.util.HexFormat.of().formatHex(md.digest(jarBytes));
                if (!actual.equals(expected)) {
                    throw new SecurityViolationException(
                            "Loader installer " + alg + " mismatch for " + jarUrl + " (expected " + expected + ", got " + actual + ")");
                }
                l.log("Verified loader installer " + alg + " (" + actual.substring(0, 16) + "...)");
                return;
            } catch (java.security.NoSuchAlgorithmException e) {
                throw new IllegalStateException(e);
            }
        }
        throw new SecurityViolationException(
                "Refusing to execute loader installer without verifiable SHA-256/SHA-512 checksum at " + jarUrl);
    }

    /** Forge/NeoForge: run their installer, headless if it supports it, otherwise its own window. */
    private static String runForgeInstaller(Path mc, String url, java.util.Set<String> allowedHosts, Listener l) throws Exception {
        Path tmp = createPrivateTempDirectory("packsync-installer");
        try {
            Path jar = tmp.resolve("installer.jar");
            l.log("Downloading " + url);
            byte[] jarBytes = Http.get(URI.create(url), 128L << 20, 1800, allowedHosts);
            verifyMavenChecksum(url, jarBytes, allowedHosts, l);
            Files.write(jar, jarBytes);
            String id = versionIdOf(jar);
            if (Files.exists(mc.resolve("versions").resolve(id).resolve(id + ".json"))) {
                l.log(id + " is already installed");
                return id;
            }
            String java = Path.of(System.getProperty("java.home"), "bin",
                    System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win") ? "java.exe" : "java").toString();
            l.status("Installing " + id + " (this can take a few minutes)...");
            int code = runLogged(l, tmp, java, "-jar", jar.toString(), "--installClient", mc.toString());
            if (code != 0 || !Files.exists(mc.resolve("versions").resolve(id).resolve(id + ".json"))) {
                l.log("Headless install failed (exit " + code + "), opening the loader's installer window."
                        + " Choose \"Install client\", keep the folder " + mc + " and press OK.");
                l.status("Finish the install in the loader's window...");
                code = runLogged(l, tmp, java, "-jar", jar.toString());
            }
            if (!Files.exists(mc.resolve("versions").resolve(id).resolve(id + ".json")))
                throw new IOException(id + " was not installed (installer exit code " + code + ")");
            return id;
        } finally {
            deleteTree(tmp);
        }
    }

    /** The "id" of version.json inside a Forge/NeoForge installer, e.g. 1.20.1-forge-47.4.28. */
    static String versionIdOf(Path installer) throws IOException {
        try (ZipFile z = new ZipFile(installer.toFile())) {
            ZipEntry e = z.getEntry("version.json");
            if (e == null) throw new IOException("Not a Forge/NeoForge installer (no version.json)");
            try (InputStream in = z.getInputStream(e)) {
                byte[] raw = Sync.readBounded(in, 4 * 1024 * 1024, "version.json");
                Object id = Json.parseObject(new String(raw, StandardCharsets.UTF_8)).get("id");
                if (!(id instanceof String s) || !isSafeVersionId(s))
                    throw new IOException("version.json has invalid id");
                return s;
            }
        }
    }

    private static int runLogged(Listener l, Path cwd, String... cmd) throws IOException, InterruptedException {
        Process p = new ProcessBuilder(cmd).directory(cwd.toFile()).redirectErrorStream(true).start();
        p.getOutputStream().close();
        try (var r = new java.io.BufferedReader(new java.io.InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
            String line;
            while ((line = r.readLine()) != null) l.log("  " + line);
        }
        return p.waitFor();
    }

    // ------------------------------------------------------------------ launcher profile

    @SuppressWarnings("unchecked")
    static String writeProfile(Path mc, Options o, String versionId, Listener l) throws IOException {
        String key = "packsync-" + o.pack.name;
        String javaArgs = null;
        boolean wrote = false;
        for (String fn : new String[] {"launcher_profiles.json", "launcher_profiles_microsoft_store.json"}) {
            Path f = mc.resolve(fn);
            if (!Files.exists(f)) continue;
            Map<String, Object> root = Json.parseObject(Files.readString(f, StandardCharsets.UTF_8));
            Object po = root.get("profiles");
            Map<String, Object> profiles = po instanceof Map ? (Map<String, Object>) po : new LinkedHashMap<>();
            root.put("profiles", profiles);
            Map<String, Object> old = profiles.get(key) instanceof Map ? (Map<String, Object>) profiles.get(key) : Map.of();

            String now = Instant.now().truncatedTo(ChronoUnit.MILLIS).toString();
            Map<String, Object> p = new LinkedHashMap<>(old);
            p.put("name", displayName(o.pack, o.variant));
            p.put("type", "custom");
            p.putIfAbsent("created", now);
            p.put("lastUsed", now); // newest first in the launcher's list
            byte[] icon = Settings.icon();
            if (icon != null) p.put("icon", "data:image/png;base64," + java.util.Base64.getEncoder().encodeToString(icon));
            else p.putIfAbsent("icon", "Furnace");
            p.put("lastVersionId", versionId);
            p.put("gameDir", o.gameDir.toAbsolutePath().normalize().toString());
            javaArgs = javaArgs((String) old.get("javaArgs"), o.memoryGb, o.variant.url);
            p.put("javaArgs", javaArgs);
            profiles.put(key, p);

            Path backup = mc.resolve(fn + ".packsync-backup");
            Files.copy(f, backup, StandardCopyOption.REPLACE_EXISTING);
            Path tmp = mc.resolve(fn + ".packsync-tmp");
            Files.writeString(tmp, Json.write(root), StandardCharsets.UTF_8);
            Sync.moveWithRetry(tmp, f);
            l.log("Added installation \"" + p.get("name") + "\" to " + f + " (backup: " + backup.getFileName() + ")");
            wrote = true;
        }
        if (!wrote) throw new IOException("No launcher_profiles.json in " + mc);
        return javaArgs;
    }

    /** Keeps the player's own extra arguments, replaces memory and the packsync agent. */
    static String javaArgs(String old, int memoryGb, String manifestUrl) {
        List<String> out = new ArrayList<>();
        out.add("-Xmx" + memoryGb + "G");
        String base = old == null || old.isBlank() ? DEFAULT_JVM_ARGS : old;
        for (String a : base.trim().split("\\s+")) {
            if (a.startsWith("-Xmx") || a.startsWith("-javaagent:packsync.jar") || a.contains("packsync.jar=")) continue;
            out.add(a);
        }
        if (manifestUrl != null) out.add("-javaagent:packsync.jar=" + manifestUrl);
        return String.join(" ", out);
    }

    // ------------------------------------------------------------------ Prism Launcher

    private static final Map<String, String> PRISM_UIDS = Map.of(
            "fabric", "net.fabricmc.fabric-loader", "quilt", "org.quiltmc.quilt-loader",
            "forge", "net.minecraftforge", "neoforge", "net.neoforged");

    /** Prism installs Minecraft and the loader itself from mmc-pack.json; we only write the instance. */
    static void installPrism(Options o, URI manifest, Path zip, Listener l) throws Exception {
        Path instance = o.gameDir.toAbsolutePath().normalize();
        Path game = prismGameDir(instance);
        Files.createDirectories(game);

        l.status("Creating the Prism instance...");
        Files.writeString(instance.resolve("mmc-pack.json"), Json.write(prismComponents(o.pack)), StandardCharsets.UTF_8);

        Path cfg = instance.resolve("instance.cfg");
        String oldArgs = iniGet(cfg, "JvmArgs");
        String jvmArgs = prismJvmArgs(oldArgs, o.variant.url);
        Map<String, String> set = new LinkedHashMap<>();
        set.put("InstanceType", "OneSix");
        set.put("name", displayName(o.pack, o.variant));
        String iconKey = installPrismIcon(o, l);
        if (iconKey != null) set.put("iconKey", iconKey);
        set.put("OverrideJavaArgs", "true");
        set.put("JvmArgs", jvmArgs);
        set.put("OverrideMemory", "true");
        set.put("MaxMemAlloc", String.valueOf(o.memoryGb * 1024));
        set.put("notes", manifest != null ? "Mods are kept in sync by packsync from " + o.variant.url
                : "Mods installed from " + zip.getFileName() + " (offline install, no automatic updates)");
        Map<String, String> ifMissing = new LinkedHashMap<>();
        ifMissing.put("ConfigVersion", "1.3");
        ifMissing.put("MinMemAlloc", "512");
        iniUpdate(cfg, set, ifMissing);
        l.log("Prism instance: " + instance);
        l.log("Java arguments: " + jvmArgs + "  (memory: " + o.memoryGb + " GB)");

        if (zip != null) {
            installOfflineMods(zip, game, l);
            l.status("Done");
            return;
        }
        Path self = selfJar();
        if (self == null) throw new IOException("Can't find my own jar file: run the installer with java -jar packsync.jar");
        Path target = game.resolve("packsync.jar");
        if (!self.equals(target.toAbsolutePath())) {
            Sync.assertNoSymlinkUnderRoot(game, target);
            copyAtomicUnderRoot(game, self, target);
        }
        preseedCoreCache(game, l);

        if (o.syncNow) {
            l.status("Downloading mods...");
            Sync.Result r = new Sync(manifest, game, l).run();
            l.log("Mods: " + r);
            if (!r.failures.isEmpty()) {
                l.log(r.failures.size() + " file(s) failed. They will be retried when you press Play.");
                r.failures.stream().limit(10).forEach(f -> l.log("  " + f));
            }
        }
        l.status("Done");
    }

    /** Copies the baked-in icon into Prism's icons folder; returns its key (the file name without .png), or null. */
    static String installPrismIcon(Options o, Listener l) {
        byte[] icon = Settings.icon();
        if (icon == null || o.minecraftDir == null) return null;
        String key = "packsync-" + o.pack.name.replaceAll("[^A-Za-z0-9._-]", "_");
        try {
            Path dir = prismIconsDir(o.minecraftDir.toAbsolutePath().normalize());
            Files.createDirectories(dir);
            Files.write(dir.resolve(key + ".png"), icon);
            l.log("Instance icon: " + dir.resolve(key + ".png"));
            return key;
        } catch (IOException e) {
            l.log("Could not install the icon (" + e.getMessage() + "), keeping Prism's default");
            return null;
        }
    }

    /** IconsDir from prismlauncher.cfg (relative to the data folder, or absolute), default icons/. */
    static Path prismIconsDir(Path prismDir) {
        String dir = iniGet(prismDir.resolve("prismlauncher.cfg"), "IconsDir");
        if (dir == null || dir.isBlank()) return prismDir.resolve("icons");
        Path p = Path.of(dir);
        return p.isAbsolute() ? p : prismDir.resolve(p);
    }

    static Map<String, Object> prismComponents(Pack pack) throws IOException {
        if (pack.minecraft == null || pack.minecraft.isBlank())
            throw new IOException(offline() ? "installer.properties has no minecraft= (e.g. minecraft=1.20.1)"
                    : "The server doesn't say which Minecraft version this pack uses (\"minecraft\" in pack.json)");
        String mcv = pack.minecraft.trim();
        List<Object> comps = new ArrayList<>();
        Map<String, Object> mc = new LinkedHashMap<>();
        mc.put("important", true);
        mc.put("uid", "net.minecraft");
        mc.put("version", mcv);
        comps.add(mc);
        String[] parts = pack.loader == null ? new String[0] : pack.loader.trim().split("\\s+");
        String kind = parts.length == 0 ? "vanilla" : parts[0].toLowerCase(Locale.ROOT);
        if (!kind.equals("vanilla") && !kind.equals("none")) {
            if (parts.length != 2 || !PRISM_UIDS.containsKey(kind))
                throw new IOException("Unsupported loader '" + pack.loader + "' (expected e.g. 'forge 47.4.28')");
            String ver = parts[1];
            if ((kind.equals("forge") || kind.equals("neoforge")) && ver.startsWith(mcv + "-")) ver = ver.substring(mcv.length() + 1);
            if (kind.equals("fabric") || kind.equals("quilt")) {
                Map<String, Object> im = new LinkedHashMap<>();
                im.put("dependencyOnly", true);
                im.put("uid", "net.fabricmc.intermediary");
                im.put("version", mcv);
                comps.add(im);
            }
            Map<String, Object> ld = new LinkedHashMap<>();
            ld.put("uid", PRISM_UIDS.get(kind));
            ld.put("version", ver);
            comps.add(ld);
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("components", comps);
        m.put("formatVersion", 1);
        return m;
    }

    /** Prism sets memory separately and has its own GC defaults: keep the player's extras, set the agent. */
    static String prismJvmArgs(String old, String manifestUrl) {
        List<String> out = new ArrayList<>();
        if (old != null && !old.isBlank()) {
            for (String a : old.trim().split("\\s+")) {
                if (a.startsWith("-javaagent:packsync.jar") || a.contains("packsync.jar=")) continue;
                out.add(a);
            }
        }
        if (manifestUrl != null) out.add("-javaagent:packsync.jar=" + manifestUrl);
        return String.join(" ", out);
    }

    /** A value from a Prism/Qt .cfg file, or null. */
    static String iniGet(Path file, String key) {
        if (!Files.isRegularFile(file)) return null;
        try {
            for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
                int eq = line.indexOf('=');
                if (eq > 0 && line.substring(0, eq).trim().equals(key)) return iniUnquote(line.substring(eq + 1).trim());
            }
        } catch (IOException ignored) {
        }
        return null;
    }

    private static String iniUnquote(String v) {
        if (v.length() >= 2 && v.startsWith("\"") && v.endsWith("\""))
            return v.substring(1, v.length() - 1).replace("\\\"", "\"").replace("\\\\", "\\");
        return v;
    }

    /** Qt writes values containing , or ; or leading/trailing spaces in quotes. */
    private static String iniQuote(String v) {
        v = v.replaceAll("[\\r\\n]+", " "); // a line break would start a new setting
        if (v.contains(",") || v.contains(";") || v.contains("\"") || !v.equals(v.trim()))
            return "\"" + v.replace("\\", "\\\\").replace("\"", "\\\"") + "\"";
        return v;
    }

    /** Updates keys in place within [General] and keeps every other line/section intact. */
    static void iniUpdate(Path file, Map<String, String> set, Map<String, String> ifMissing) throws IOException {
        List<String> lines = Files.isRegularFile(file) ? new ArrayList<>(Files.readAllLines(file, StandardCharsets.UTF_8)) : new ArrayList<>();
        if (lines.isEmpty()) lines.add("[General]");
        java.util.Set<String> seen = new java.util.HashSet<>();
        boolean inGeneral = true;
        boolean sawGeneral = false;
        int insertAt = -1;
        for (int i = 0; i < lines.size(); i++) {
            String trimmed = lines.get(i).trim();
            if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
                if (trimmed.equalsIgnoreCase("[General]")) {
                    inGeneral = true;
                    sawGeneral = true;
                } else {
                    if (inGeneral && insertAt < 0) insertAt = i;
                    inGeneral = false;
                }
                continue;
            }
            if (!inGeneral) continue;
            int eq = lines.get(i).indexOf('=');
            if (eq <= 0) continue;
            String k = lines.get(i).substring(0, eq).trim();
            seen.add(k);
            if (set.containsKey(k)) lines.set(i, k + "=" + iniQuote(set.get(k)));
        }
        List<String> toAdd = new ArrayList<>();
        if (!sawGeneral && insertAt == 0) {
            toAdd.add("[General]");
        }
        for (Map.Entry<String, String> e : set.entrySet()) if (!seen.contains(e.getKey())) toAdd.add(e.getKey() + "=" + iniQuote(e.getValue()));
        for (Map.Entry<String, String> e : ifMissing.entrySet()) if (!seen.contains(e.getKey())) toAdd.add(e.getKey() + "=" + iniQuote(e.getValue()));
        if (!toAdd.isEmpty()) {
            if (insertAt >= 0) lines.addAll(insertAt, toAdd);
            else lines.addAll(toAdd);
        }
        Path tmp = file.resolveSibling(file.getFileName() + ".packsync-tmp");
        Files.write(tmp, lines, StandardCharsets.UTF_8);
        Sync.moveWithRetry(tmp, file);
    }

    // ------------------------------------------------------------------ manual install

    /** Copies this jar to {@code dir/packsync.jar} plus a PACKSYNC-README.txt with {@link #manualInstructions}. */
    public static Path extractJar(Path dir, Pack pack, Variant variant, int memoryGb) throws IOException {
        Path self = selfJar();
        if (self == null) throw new IOException("Can't find my own jar file: run the installer with java -jar packsync.jar");
        Path normDir = dir.toAbsolutePath().normalize();
        Files.createDirectories(normDir);
        Path target = normDir.resolve("packsync.jar").toAbsolutePath().normalize();
        if (!self.equals(target)) {
            Sync.assertNoSymlinkUnderRoot(normDir, target);
            copyAtomicUnderRoot(normDir, self, target);
        }
        Path readme = normDir.resolve("PACKSYNC-README.txt");
        Sync.assertNoSymlinkUnderRoot(normDir, readme);
        Path tmpReadme = Files.createTempFile(normDir, ".PACKSYNC-README.", ".tmp");
        try {
            Sync.assertNoSymlinkUnderRoot(normDir, tmpReadme);
            Files.writeString(tmpReadme, manualInstructions(pack, variant, memoryGb), StandardCharsets.UTF_8);
            Update.move(tmpReadme, readme);
        } catch (Throwable t) {
            try { Files.deleteIfExists(tmpReadme); } catch (IOException ignored) {}
            if (t instanceof IOException io) throw io;
            if (t instanceof RuntimeException re) throw re;
            throw new IOException("failed to write PACKSYNC-README.txt", t);
        }
        return target;
    }

    public static String agentArg(Variant variant) {
        return "-javaagent:packsync.jar=" + variant.url;
    }

    /** Step-by-step setup by hand, for any launcher. */
    public static String manualInstructions(Pack pack, Variant variant, int memoryGb) {
        String nl = System.lineSeparator();
        String loader = pack.loader != null ? pack.loader : "no mod loader (vanilla)";
        return String.join(nl,
                displayName(pack, variant) + ": manual install",
                "",
                "Minecraft " + (pack.minecraft != null ? pack.minecraft : "(see the server page)") + ", " + loader,
                "",
                "Java argument (add it at the END of the existing JVM arguments):",
                "  " + agentArg(variant),
                "",
                "Minecraft Launcher:",
                "  1. Install the mod loader above with its official installer (Fabric/Quilt/Forge/NeoForge).",
                "  2. Installations > New installation: pick that loader version and give it its own Game directory.",
                "  3. Put packsync.jar in that Game directory (next to the mods folder).",
                "  4. More options > JVM arguments: change -Xmx2G to -Xmx" + memoryGb + "G and add the line above at the end.",
                "  5. Save and press Play. An \"Updating mods\" window appears, then the game starts.",
                "",
                "Prism Launcher:",
                "  1. Add Instance > Vanilla: Minecraft " + (pack.minecraft != null ? pack.minecraft : "") + ", then Edit > Version > Install "
                        + (pack.loader != null ? pack.loader.split("\\s+")[0] : "loader") + " (same version as above).",
                "  2. Put packsync.jar in the instance's minecraft/ folder (Edit > Open .minecraft).",
                "  3. Edit > Settings > Java: tick Java arguments and add the line above. Set Maximum memory to "
                        + (memoryGb * 1024) + " MiB.",
                "  4. Press Play.",
                "",
                "Other launchers (Modrinth App, MultiMC, ATLauncher...): same idea. Put packsync.jar in the game folder",
                "and add the Java argument to the instance.",
                "",
                "The path in the argument is relative to the game folder, so packsync.jar must be in that folder.",
                "Mods update by themselves every time you press Play.",
                "");
    }

    // ------------------------------------------------------------------ helpers

    static Path selfJar() {
        Path bootSelf = CoreMain.activeSelfJar();
        if (bootSelf != null && Files.isRegularFile(bootSelf)) return bootSelf.toAbsolutePath();
        try {
            Path p = Path.of(Installer.class.getProtectionDomain().getCodeSource().getLocation().toURI());
            return Files.isRegularFile(p) ? p.toAbsolutePath() : null;
        } catch (Exception e) {
            return null;
        }
    }

    private static void copyAtomicUnderRoot(Path root, Path src, Path dst) throws IOException {
        Sync.assertNoSymlinkUnderRoot(root, dst);
        Path normRoot = root.toAbsolutePath().normalize();
        Path parent = dst.toAbsolutePath().normalize().getParent();
        if (parent != null) {
            if (!parent.equals(normRoot)) {
                Sync.assertNoSymlinkUnderRoot(normRoot, parent);
            }
            Files.createDirectories(parent);
        }
        Path tmp = Files.createTempFile(parent, "." + dst.getFileName() + ".", ".tmp");
        try {
            Sync.assertNoSymlinkUnderRoot(root, tmp);
            Files.copy(src, tmp, StandardCopyOption.REPLACE_EXISTING);
            Update.move(tmp, dst);
        } catch (Throwable t) {
            try { Files.deleteIfExists(tmp); } catch (IOException ignored) {}
            if (t instanceof IOException io) throw io;
            if (t instanceof RuntimeException re) throw re;
            throw new IOException("failed to copy " + dst.getFileName(), t);
        }
    }

    private static long stateLong(Map<String, Object> m, String key) {
        return m != null && m.get(key) instanceof Number n ? Math.max(0L, n.longValue()) : 0L;
    }

    /**
     * Optionally pre-seeds {@code <gameDir>/.packsync/core/} from installer's verified bootstrap cache.
     * Never downgrades an existing installation's {@code root_version}, {@code keys_revision}, or
     * {@code client_revision} anti-rollback floors.
     */
    private static void preseedCoreCache(Path gameDir, Listener l) throws SecurityViolationException {
        com.cl3t4p.packsync.bootapi.CoreContext ctx = CoreMain.activeContext();
        if (ctx == null || ctx.extras() == null) return;
        String cacheDirStr = ctx.extras().get("coreCacheDir");
        if (cacheDirStr == null || cacheDirStr.isBlank()) return;
        Path srcDir = Path.of(cacheDirStr);
        if (!Files.isDirectory(srcDir)) return;
        Path dstDir = gameDir.resolve(".packsync").resolve("core");
        try {
            Sync.assertNoSymlinkUnderRoot(gameDir, dstDir);
            Files.createDirectories(dstDir);

            // Always copy immutable Root chain steps that are missing in dstDir (never overwrite existing steps)
            Path srcRoots = srcDir.resolve("roots");
            if (Files.isDirectory(srcRoots)) {
                Path dstRoots = dstDir.resolve("roots");
                Sync.assertNoSymlinkUnderRoot(gameDir, dstRoots);
                Files.createDirectories(dstRoots);
                try (var ds = Files.newDirectoryStream(srcRoots, "*.json")) {
                    for (Path rf : ds) {
                        if (Files.isRegularFile(rf)) {
                            Path drf = dstRoots.resolve(rf.getFileName());
                            Sync.assertNoSymlinkUnderRoot(gameDir, drf);
                            if (!Files.exists(drf, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                                copyAtomicUnderRoot(gameDir, rf, drf);
                            }
                        }
                    }
                }
            }

            // Determine whether dstDir already has a state.json with equal/higher anti-rollback floors
            Path srcStateFile = srcDir.resolve("state.json");
            Path dstStateFile = dstDir.resolve("state.json");
            Sync.assertNoSymlinkUnderRoot(gameDir, dstStateFile);
            boolean allowTrustOverwrite = !Files.exists(dstStateFile, java.nio.file.LinkOption.NOFOLLOW_LINKS);
            if (!allowTrustOverwrite && Files.isRegularFile(srcStateFile)
                    && Files.isRegularFile(dstStateFile, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                try {
                    Map<String, Object> srcSt = Json.parseObjectStrict(Files.readString(srcStateFile, StandardCharsets.UTF_8));
                    Map<String, Object> dstSt = Json.parseObjectStrict(Files.readString(dstStateFile, StandardCharsets.UTF_8));
                    String srcOrigin = srcSt.get("origin") instanceof String s ? s : null;
                    String dstOrigin = dstSt.get("origin") instanceof String s ? s : null;
                    boolean sameOrigin = dstOrigin == null || (srcOrigin != null && srcOrigin.equals(dstOrigin));
                    long sRoot = stateLong(srcSt, "root_version"), dRoot = stateLong(dstSt, "root_version");
                    long sKeys = stateLong(srcSt, "keys_revision"), dKeys = stateLong(dstSt, "keys_revision");
                    long sClient = stateLong(srcSt, "client_revision"), dClient = stateLong(dstSt, "client_revision");
                    // Only advance existing state when EVERY monotonic floor is >= dst and at least one is strictly newer
                    if (sameOrigin && sRoot >= dRoot && sKeys >= dKeys && sClient >= dClient
                            && (sRoot > dRoot || sKeys > dKeys || sClient > dClient)) {
                        allowTrustOverwrite = true;
                    }
                } catch (Exception ignored) {
                    // Preserve existing dst state on parse ambiguity
                }
            }

            if (allowTrustOverwrite) {
                for (String name : List.of("root.json", "keys.json", "state.json")) {
                    Path sf = srcDir.resolve(name);
                    if (Files.isRegularFile(sf)) {
                        Path df = dstDir.resolve(name);
                        Sync.assertNoSymlinkUnderRoot(gameDir, df);
                        copyAtomicUnderRoot(gameDir, sf, df);
                    }
                }
            }
            String sha = ctx.coreSha256();
            if (sha != null && sha.matches("[0-9a-f]{64}")) {
                Path sj = srcDir.resolve(sha + ".jar");
                if (Files.isRegularFile(sj)) {
                    Path dj = dstDir.resolve(sha + ".jar");
                    Sync.assertNoSymlinkUnderRoot(gameDir, dj);
                    if (!Files.exists(dj, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                        copyAtomicUnderRoot(gameDir, sj, dj);
                    }
                }
            }
            if (l != null) {
                l.log(allowTrustOverwrite
                        ? "Pre-seeded verified core cache in " + dstDir
                        : "Preserved existing up-to-date core trust state in " + dstDir);
            }
        } catch (SecurityViolationException sec) {
            throw sec;
        } catch (Exception ignored) {
        }
    }

    static byte[] get(URI uri) throws IOException {
        return Http.get(uri, Http.MAX_JSON, 120, null);
    }

    static byte[] get(URI uri, int maxBytes) throws IOException {
        return Http.get(uri, maxBytes, 120, null);
    }

    static byte[] get(URI uri, int maxBytes, java.util.Set<String> allowedHosts) throws IOException {
        return Http.get(uri, maxBytes, 120, allowedHosts);
    }

    private static Path createPrivateTempDirectory(String prefix) throws IOException {
        try {
            var perms = java.nio.file.attribute.PosixFilePermissions.fromString("rwx------");
            return Files.createTempDirectory(prefix,
                    java.nio.file.attribute.PosixFilePermissions.asFileAttribute(perms));
        } catch (UnsupportedOperationException ex) {
            return Files.createTempDirectory(prefix);
        }
    }

    private static void deleteTree(Path dir) {
        try (var s = Files.walk(dir)) {
            s.sorted(java.util.Comparator.reverseOrder()).forEach(p -> {
                try { Files.deleteIfExists(p); } catch (IOException ignored) { }
            });
        } catch (IOException ignored) {
        }
    }

    // ------------------------------------------------------------------ command line

    /** Fills in the game folder: the given one, else an existing installation (keeping its memory), else the default. */
    private static Existing cliGameDir(Options o, Path given, boolean memoryGiven) {
        Existing old = given == null ? findExisting(o.target, o.minecraftDir, o.pack) : null;
        if (old == null) {
            o.gameDir = given != null ? given : defaultGameDir(o.target, o.minecraftDir, o.pack);
            return null;
        }
        o.gameDir = old.gameDir;
        if (!memoryGiven && old.memoryGb > 0) o.memoryGb = old.memoryGb;
        System.out.println("Found an existing installation, updating it: " + old.gameDir);
        return old;
    }

    /** {@code install <server> [--prism|--vanilla] [--pack N] [--variant V] [--minecraft-dir D] [--game-dir D] [--memory GB] [--no-sync]} */
    public static int cli(String[] args) throws Exception {
        String server = null, packName = defaultPackName(), variantName = null;
        Path mcDir = null, gameDir = null;
        boolean memoryGiven = false;
        Options o = new Options();
        if (Settings.target() != null) o.target = Settings.target();
        for (int i = 1; i < args.length; i++) {
            String a = args[i];
            if (a.equals("--no-sync")) { o.syncNow = false; continue; }
            if (a.equals("--prism")) { o.target = Target.PRISM; continue; }
            if (a.equals("--vanilla")) { o.target = Target.VANILLA; continue; }
            if (!a.startsWith("--")) { server = a; continue; }
            if (i + 1 >= args.length) throw new IllegalArgumentException("missing value for " + a);
            String v = args[++i];
            switch (a) {
                case "--pack": packName = v; break;
                case "--variant": variantName = v; break;
                case "--minecraft-dir": case "--launcher-dir": case "--prism-dir": mcDir = Path.of(v); break;
                case "--game-dir": gameDir = Path.of(v); break;
                case "--zip": o.zip = Path.of(v); break;
                case "--memory": o.memoryGb = Integer.parseInt(v.replaceAll("(?i)g$", "")); memoryGiven = true; break;
                default: throw new IllegalArgumentException("unknown option " + a);
            }
        }
        if (server == null && offline()) {
            o.pack = offlinePack();
            o.variant = o.pack.variants.get(0);
            o.minecraftDir = mcDir != null ? mcDir : defaultLauncherDir(o.target);
            cliGameDir(o, gameDir, memoryGiven);
            System.out.println("Pack " + o.pack.name + " (offline, from " + requireZip(o) + "), " + o.memoryGb + " GB, game dir " + o.gameDir);
            install(o, new Listener() {
                @Override public void status(String text) { System.out.println("== " + text); }
                @Override public void log(String line) { System.out.println(line); }
            });
            System.out.println("Open " + o.target.title + ", pick \"" + displayName(o.pack, o.variant) + "\" and press Play.");
            return 0;
        }
        if (server == null) server = embeddedServer();
        if (server == null) throw new IllegalArgumentException("usage: install <server-url> [--pack N] [--variant V] ...");
        List<Pack> packs = loadIndex(server);
        if (packs.isEmpty()) throw new IOException("The server has no packs");
        final String pn = packName;
        o.pack = pn == null ? (packs.size() == 1 ? packs.get(0) : null)
                : packs.stream().filter(p -> p.name.equals(pn)).findFirst().orElse(null);
        if (o.pack == null) {
            System.out.println("Choose a pack with --pack:");
            packs.forEach(p -> System.out.println("  " + p));
            return 2;
        }
        o.minecraftDir = mcDir != null ? mcDir : defaultLauncherDir(o.target);
        Existing old = cliGameDir(o, gameDir, memoryGiven);
        final String vn = variantName;
        o.variant = vn == null ? (old != null && old.variant != null ? old.variant : defaultVariant(o.pack))
                : o.pack.variants.stream().filter(v -> v.name.equals(vn)).findFirst().orElse(null);
        if (o.variant == null) {
            System.out.println("Unknown variant. Choose one with --variant:");
            o.pack.variants.forEach(v -> System.out.println("  " + v));
            return 2;
        }
        System.out.println("Pack " + o.pack.name + ", variant " + o.variant.name + ", " + o.memoryGb + " GB, game dir " + o.gameDir);
        if (launcherRunning(o.target)) System.out.println("Warning: " + o.target.title + " seems to be open. Close it, or it may undo the new installation.");
        install(o, new Listener() {
            @Override public void status(String text) { System.out.println("== " + text); }
            @Override public void log(String line) { System.out.println(line); }
        });
        System.out.println("Open " + o.target.title + ", pick \"" + displayName(o.pack, o.variant) + "\" and press Play.");
        return 0;
    }
}
