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
import java.util.Properties;
import java.util.Set;
import java.util.stream.Stream;

/** Command line: sync a folder by hand, or generate a manifest on the server side. */
public final class Main {
    public static final String VERSION = "1.0.0";

    private Main() {}

    public static void main(String[] args) throws Exception {
        if (args.length == 0 && !java.awt.GraphicsEnvironment.isHeadless()) {
            InstallerGui.open(); // double-clicked
            return;
        }
        if (args.length == 0 || args[0].equals("-h") || args[0].equals("--help")) {
            usage();
            return;
        }
        switch (args[0]) {
            case "install": Installer.cli(args); break;
            case "gui": InstallerGui.open(); break;
            case "sync": sync(args); break;
            case "generate": generate(args); break;
            case "keygen": keygen(args); break;
            case "seal": seal(args); break;
            case "hash":
                for (int i = 1; i < args.length; i++) System.out.println(Sync.sha256(Path.of(args[i])) + "  " + args[i]);
                break;
            default:
                usage();
                System.exit(2);
        }
    }

    private static void usage() {
        System.out.println(String.join("\n",
                "packsync " + VERSION,
                "",
                "In the Minecraft Launcher (Installations > Edit > More options > JVM arguments) add:",
                "  -javaagent:packsync.jar=https://your.server/pack/manifest.json",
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
                "      --name <name>  --minecraft <version>  --loader <\"forge 47.4.28\">   needed by the installer when sealed",
                "  keygen <key-file>                   create the keys for a signed and encrypted pack",
                "  seal <manifest.json> --key <file>   sign and encrypt a manifest",
                "      --base-url <url>  make relative download URLs absolute, from this folder",
                "      --encrypt-to <dir>   also encrypt the files with a relative URL (read from the manifest's folder) into dir,",
                "                        to be uploaded to --base-url",
                "      -o <file>         output file (default: manifest.sealed next to the manifest)",
                "  hash <file>...                      print SHA-256"));
    }

    private static void sync(String[] args) throws Exception {
        if (args.length < 2) { usage(); System.exit(2); }
        Path dir = Path.of(args.length > 2 ? args[2] : ".");
        Sync.Result r = new Sync(URI.create(args[1]), dir, new Sync.Listener() {
            @Override public void status(String text) { }
        }).run();
        System.exit(r.failures.isEmpty() ? 0 : 1);
    }

    private static void keygen(String[] args) throws IOException {
        if (args.length != 2) { usage(); System.exit(2); }
        Properties p = Sealed.generateKeys(Path.of(args[1]));
        System.out.println("Wrote " + args[1] + ". Keep it secret and back it up.");
        System.out.println("Add these lines to installer.properties, then build packsync.jar:");
        System.out.println("publicKey=" + p.getProperty("publicKey"));
        System.out.println("encryptionKey=" + p.getProperty("encryptionKey"));
    }

    private static void seal(String[] args) throws IOException, URISyntaxException {
        if (args.length < 2) { usage(); System.exit(2); }
        Path in = Path.of(args[1]).toAbsolutePath().normalize();
        Path encryptTo = null, keyFile = null, out = in.resolveSibling("manifest.sealed");
        URI base = null;
        for (int i = 2; i < args.length; i++) {
            String a = args[i];
            if (i + 1 >= args.length) throw new IllegalArgumentException("missing value for " + a);
            String v = args[++i];
            switch (a) {
                case "--key": keyFile = Path.of(v); break;
                case "--base-url": base = new URI(v.endsWith("/") ? v : v + "/"); break;
                case "--encrypt-to": encryptTo = Path.of(v); break;
                case "-o": out = Path.of(v).toAbsolutePath(); break;
                default: throw new IllegalArgumentException("unknown option " + a);
            }
        }
        if (keyFile == null) throw new IllegalArgumentException("missing --key <file> (create one with keygen)");
        if (encryptTo != null && base == null) throw new IllegalArgumentException("--encrypt-to needs --base-url");
        if (out.equals(in)) throw new IllegalArgumentException("-o would overwrite the manifest");
        Properties keys = new Properties();
        try (var r = Files.newBufferedReader(keyFile, StandardCharsets.UTF_8)) {
            keys.load(r);
        }

        Map<String, Object> m = Json.parseObject(Files.readString(in, StandardCharsets.UTF_8));
        Sync.validate(m, base != null ? base : URI.create("https://localhost/"));
        int relative = 0;
        for (Object o : (List<?>) m.get("files")) {
            @SuppressWarnings("unchecked") Map<String, Object> f = (Map<String, Object>) o;
            URI url = f.get("url") != null ? new URI((String) f.get("url"))
                    : new URI("./" + new URI(null, null, (String) f.get("path"), null).getRawPath());
            if (url.isAbsolute()) continue;
            relative++;
            if (encryptTo != null) {
                Path file = in.resolveSibling(url.getPath()).normalize();
                String sha = ((String) f.get("sha256")).toLowerCase(java.util.Locale.ROOT);
                if (!file.startsWith(in.getParent())) throw new IOException(url + " is outside the manifest's folder");
                if (!Sync.sha256(file).equals(sha)) throw new IOException(file + " doesn't match its sha256 in the manifest");
                String[] e = Sealed.encryptFile(file, sha, encryptTo, keys);
                f.put("key", e[0]);
                url = new URI(e[1]);
            }
            if (base != null) f.put("url", base.resolve(url).toString());
        }
        if (relative > 0 && base == null)
            System.err.println("Warning: " + relative + " file(s) have no absolute url and will be looked up next to the "
                    + "manifest's address. Use --base-url to set their folder.");
        // clients refuse to go back to an older manifest, so this has to be the time of sealing
        m.put("generated", Instant.now().truncatedTo(ChronoUnit.SECONDS).toString());

        Path tmp = out.resolveSibling(out.getFileName() + ".tmp");
        Files.writeString(tmp, Sealed.seal(Json.write(m), keys), StandardCharsets.UTF_8);
        Files.move(tmp, out, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        System.out.println("Wrote " + out + " (" + ((List<?>) m.get("files")).size() + " files, signed and encrypted)");
    }

    private static void generate(String[] args) throws IOException, URISyntaxException {
        if (args.length < 2) { usage(); System.exit(2); }
        Path root = Path.of(args[1]).toAbsolutePath().normalize();
        List<String> include = new ArrayList<>();
        List<Object> clean = new ArrayList<>();
        String baseUrl = null;
        boolean allowEmpty = false;
        Path out = root.resolve("manifest.json");
        Map<String, Object> m = new LinkedHashMap<>();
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
                case "--name": case "--minecraft": case "--loader": m.put(a.substring(2), v); break;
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

        m.put("generated", Instant.now().truncatedTo(ChronoUnit.SECONDS).toString());
        m.put("files", files);
        if (!clean.isEmpty()) m.put("clean", clean);
        String json = Json.write(m);
        Sync.validate(Json.parseObject(json), out.toUri());
        Path tmp = out.resolveSibling(out.getFileName() + ".tmp");
        Files.writeString(tmp, json, StandardCharsets.UTF_8);
        Update.move(tmp, out);
        System.out.println("Wrote " + out + " (" + files.size() + " files)");
    }
}
