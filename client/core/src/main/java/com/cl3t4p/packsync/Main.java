package com.cl3t4p.packsync;

import java.io.File;
import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

/** Command line: sync a folder, verify signed envelopes, or generate a manifest. */
public final class Main {
    public static final String VERSION = "2.3.0";

    private Main() {}

    public static void main(String[] args) throws Exception {
        int code = runCli(args);
        if (code != 0) System.exit(code);
    }

    static int runCli(String[] args) throws Exception {
        if (args.length == 0 && !java.awt.GraphicsEnvironment.isHeadless()) {
            InstallerGui.open(); // double-clicked
            return 0;
        }
        if (args.length == 0 || args[0].equals("-h") || args[0].equals("--help")) {
            usage();
            return 0;
        }
        switch (args[0]) {
            case "install": return Installer.cli(args);
            case "gui": InstallerGui.open(); return 0;
            case "sync": return sync(args);
            case "generate": return generate(args);
            case "verify": return verifyFile(args);
            case "hash":
                for (int i = 1; i < args.length; i++) System.out.println(Sync.sha256(Path.of(args[i])) + "  " + args[i]);
                return 0;
            default:
                usage();
                return 2;
        }
    }

    private static void usage() {
        System.out.println(String.join("\n",
                "packsync " + VERSION,
                "",
                "In the Minecraft Launcher (Installations > Edit > More options > JVM arguments) add:",
                "  -javaagent:packsync.jar=https://your.server/packs/<pack>/<variant>/manifest.json",
                "",
                "Double-click packsync.jar (or run it with no arguments) to open the installer.",
                "",
                "Commands:",
                "  install [server-url] [options]      set up a pack in the vanilla Minecraft Launcher (or Prism with --prism)",
                "      --prism  --pack <name>  --variant <name>  --memory <GB>  --minecraft-dir <dir>  --game-dir <dir>  --no-sync",
                "      --zip <file>   (offline builds) the mods zip, default: the one named in installer.properties",
                "  sync <manifest-url> [game-dir]      sync a folder now (default: current dir)",
                "  generate <root> [options]           write <root>/manifest.json from files under <root>",
                "      --include <dir>   folder under root to publish (repeatable, default: mods)",
                "      --clean <dir>     clients delete *.jar in this folder not in the manifest (repeatable)",
                "      --base-url <url>  write absolute download URLs (default: relative to the manifest)",
                "      -o <file>         output file (default: <root>/manifest.json)",
                "      --allow-empty     publish a pack without files: clients delete everything they installed from it",
                "  verify <file> [--index] [--server <url>]  verify a signed manifest (or index) using pinned Root & /client/keys.json",
                "  hash <file>...                      print SHA-256"));
    }

    private static int verifyFile(String[] args) throws Exception {
        if (args.length < 2) { usage(); return 2; }
        boolean isIndex = false;
        Path file = null;
        for (int i = 1; i < args.length; i++) {
            if ("--index".equals(args[i])) isIndex = true;
            else if ("--server".equals(args[i]) && i + 1 < args.length) i++; // consumed by bootstrapper
            else file = Path.of(args[i]);
        }
        if (file == null) { usage(); return 2; }
        String raw = Files.readString(file, StandardCharsets.UTF_8);
        String ctx = isIndex ? SignedPayload.CTX_INDEX : SignedPayload.CTX_MANIFEST;
        SignedPayload.Keyset keyset = CoreMain.activeKeyset();
        SignedPayload.Verified v = SignedPayload.verifyAndParseObject(
                raw, ctx, keyset, isIndex ? "index" : "pack");
        if (!isIndex) {
            Object packObj = v.object.get("pack");
            if (!(packObj instanceof String pack) || !Sync.isValidPackName(pack)) {
                throw new SecurityViolationException("Invalid or missing pack scope in manifest: " + packObj);
            }
            int scopedSigners = 0;
            for (String kid : v.verifiedKeyIds) {
                SignedPayload.TrustedKey tk = keyset.findById(kid);
                if (tk != null && tk.allowsPack(pack)) scopedSigners++;
            }
            if (scopedSigners < keyset.packThreshold) {
                throw new SecurityViolationException(
                        "Manifest for pack '" + pack + "' was not signed by enough keys authorized for this pack ("
                                + scopedSigners + " < " + keyset.packThreshold + ")");
            }
        }
        System.out.println("VERIFIED OK (" + ctx + ", rev " + v.revision + ", key " + v.keyId + ")");
        return 0;
    }

    private static int sync(String[] args) throws Exception {
        if (args.length < 2) { usage(); return 2; }
        Path dir = Path.of(args.length > 2 ? args[2] : ".");
        Sync.Result r = new Sync(URI.create(args[1]), dir, new Sync.Listener() {
            @Override public void status(String text) { }
        }).run();
        return r.failures.isEmpty() ? 0 : 1;
    }

    private static int generate(String[] args) throws IOException, URISyntaxException {
        if (args.length < 2) { usage(); return 2; }
        Path root = Path.of(args[1]).toAbsolutePath().normalize();
        List<String> include = new ArrayList<>();
        List<Object> clean = new ArrayList<>();
        String baseUrl = null;
        boolean allowEmpty = false;
        Path out = root.resolve("manifest.json");
        for (int i = 2; i < args.length; i++) {
            String a = args[i];
            if (a.equals("--allow-empty")) {
                allowEmpty = true;
                continue;
            }
            if (i + 1 >= args.length) throw new IllegalArgumentException("missing value for " + a);
            String v = args[++i];
            switch (a) {
                case "--include": include.add(v); break;
                case "--clean": clean.add(v); break;
                case "--base-url": baseUrl = v.endsWith("/") ? v : v + "/"; break;
                case "-o": out = Path.of(v).toAbsolutePath(); break;
                default: throw new IllegalArgumentException("unknown option " + a);
            }
        }
        if (include.isEmpty()) include.add("mods");

        // check every folder first: a manifest without one would make clients delete its files
        Set<Path> dirs = new LinkedHashSet<>();
        for (String inc : include) {
            Path dir = root.resolve(inc).normalize();
            if (!dir.startsWith(root)) throw new IOException("--include " + inc + " is outside " + root);
            if (!Files.isDirectory(dir)) throw new IOException("--include " + inc + ": there is no folder " + dir);
            dirs.add(dir);
        }
        Set<Path> found = new LinkedHashSet<>(); // folders can overlap
        for (Path dir : dirs) {
            try (Stream<Path> s = Files.walk(dir)) {
                s.filter(Files::isRegularFile)
                        .filter(p -> !p.getFileName().toString().startsWith("."))
                        .filter(p -> !p.getFileName().toString().endsWith(".packsync-part"))
                        .sorted().forEach(found::add);
            }
        }
        if (found.isEmpty() && !allowEmpty)
            throw new IOException("There are no files to publish, and an empty manifest makes clients delete the whole "
                    + "pack. Add --allow-empty if that is what you want");

        List<Object> files = new ArrayList<>();
        for (Path p : found) {
            String rel = root.relativize(p).toString().replace(File.separatorChar, '/');
            Map<String, Object> e = new LinkedHashMap<>();
            e.put("path", rel);
            e.put("sha256", Sync.sha256(p));
            e.put("size", Files.size(p));
            if (baseUrl != null) e.put("url", baseUrl + new URI(null, null, rel, null).getRawPath());
            files.add(e);
            System.out.println(e.get("sha256") + "  " + rel);
        }

        Map<String, Object> m = new LinkedHashMap<>();
        m.put("generated", Instant.now().truncatedTo(ChronoUnit.SECONDS).toString());
        m.put("files", files);
        if (!clean.isEmpty()) m.put("clean", clean);
        String json = Json.write(m);
        Sync.validate(Json.parseObject(json), out.toUri());
        Path tmp = out.resolveSibling(out.getFileName() + ".tmp");
        Files.writeString(tmp, json, StandardCharsets.UTF_8);
        Update.move(tmp, out);
        System.out.println("Wrote " + out + " (" + files.size() + " files)");
        return 0;
    }
}
