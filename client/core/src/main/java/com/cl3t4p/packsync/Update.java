package com.cl3t4p.packsync;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.DirectoryNotEmptyException;
import java.nio.file.DirectoryStream;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

/**
 * Applies one update to the game directory completely or not at all.
 *
 * {@link #plan} finds everything in the way without changing anything. {@link #apply} then writes journal.json with
 * all it is going to do, moves the old files to .packsync/update and puts the new ones in place. Deleting the journal
 * is what makes the update final: as long as it exists, {@link #recover} brings back the old files and state, also on
 * the next launch if the game was killed halfway.
 */
final class Update {
    /** A verified download and where it goes. */
    record Install(Path target, Path staged, String sha256) {}

    /** Writes the new state file, once the new files are in place. */
    interface StateWriter {
        void write() throws IOException;
    }

    private static final String PART = ".packsync-part";

    private final Path root, dir, journal, stateFile, stateBackup;
    private final List<Install> installs = new ArrayList<>();
    /** Files to move out of the way: replaced, or no longer in the pack. */
    private final Set<Path> moved = new LinkedHashSet<>();
    /** Folders that become a file, deepest first. */
    private final List<Path> removedDirs = new ArrayList<>();
    /** Folders to create, outermost first. */
    private final Set<Path> createdDirs = new LinkedHashSet<>();

    Update(Path root, Path stateFile) {
        this.root = root;
        this.stateFile = stateFile;
        this.dir = stateFile.resolveSibling("update");
        this.journal = dir.resolve("journal.json");
        this.stateBackup = dir.resolve("state.json");
    }

    /**
     * @param remove existing files that the update deletes; only these may be cleared out of a folder that has to go
     * @return what stops the update, empty if it can be applied
     */
    List<String> plan(List<Install> install, Collection<Path> remove) throws IOException {
        List<String> problems = new ArrayList<>();
        for (Path r : remove) {
            Sync.assertNotSelfJar(r);
            Sync.assertNoSymlinkUnderRoot(root, r);
        }
        installs.addAll(install);
        moved.addAll(remove);
        for (Install i : install) {
            Sync.assertNotSelfJar(i.target);
            Sync.assertNoSymlinkUnderRoot(root, i.target);
            Sync.assertNoSymlinkUnderRoot(root, i.staged);

            List<Path> missing = new ArrayList<>();
            for (Path p = i.target.getParent(); !p.equals(root) && !Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS); p = p.getParent()) {
                Sync.assertNoSymlinkUnderRoot(root, p);
                missing.add(p);
                if (Files.exists(p, LinkOption.NOFOLLOW_LINKS) && !remove.contains(p))
                    problems.add(rel(i.target) + ": " + rel(p) + " is a file that doesn't belong to the pack");
            }
            Collections.reverse(missing);
            createdDirs.addAll(missing);

            if (Files.isDirectory(i.target, LinkOption.NOFOLLOW_LINKS)) {
                List<Path> inside;
                try (Stream<Path> s = Files.walk(i.target)) {
                    inside = new ArrayList<>(s.toList());
                }
                Collections.reverse(inside);
                for (Path p : inside) {
                    Sync.assertNoSymlinkUnderRoot(root, p);
                    if (Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS)) removedDirs.add(p);
                    else if (!remove.contains(p)) {
                        problems.add(rel(i.target) + ": there is a folder with that name, and " + rel(p)
                                + " in it doesn't belong to the pack");
                        break;
                    }
                }
            } else if (Files.exists(i.target, LinkOption.NOFOLLOW_LINKS)) {
                moved.add(i.target);
            }
        }
        return problems;
    }

    /** If this fails, everything is back as it was, unless the exception says otherwise. */
    void apply(StateWriter state) throws IOException {
        Sync.assertNoSymlinkUnderRoot(root, dir);
        Files.createDirectories(dir);
        Sync.assertNoSymlinkUnderRoot(root, dir);
        Sync.assertNoSymlinkUnderRoot(root, journal);
        Sync.assertNoSymlinkUnderRoot(root, stateBackup);
        Sync.assertNoSymlinkUnderRoot(root, stateFile);
        empty(); // an old backup must not be taken for one of this update
        boolean hadState = Files.exists(stateFile, LinkOption.NOFOLLOW_LINKS);
        if (hadState) Files.copy(stateFile, stateBackup, StandardCopyOption.REPLACE_EXISTING);
        writeJournal(hadState);
        try {
            int n = 0;
            for (Path p : moved) {
                Sync.assertNotSelfJar(p);
                Sync.assertNoSymlinkUnderRoot(root, p);
                move(p, backup(n++));
            }
            for (Path p : removedDirs) {
                Sync.assertNoSymlinkUnderRoot(root, p);
                Files.delete(p); // fails if something appeared in it
            }
            for (Path p : createdDirs) {
                Sync.assertNoSymlinkUnderRoot(root, p);
                Files.createDirectories(p);
                Sync.assertNoSymlinkUnderRoot(root, p);
            }
            for (Install i : installs) {
                Sync.assertNotSelfJar(i.target);
                Sync.assertNoSymlinkUnderRoot(root, i.target);
                Sync.assertNoSymlinkUnderRoot(root, i.staged);
                move(i.staged, i.target);
            }
            state.write();
            Files.delete(journal);
        } catch (IOException | RuntimeException e) {
            try {
                recover();
            } catch (IOException e2) {
                e2.addSuppressed(e);
                if (e instanceof SecurityViolationException sve) {
                    sve.addSuppressed(e2);
                    throw sve;
                }
                throw e2;
            }
            throw e;
        }
        clear();
    }

    /** Undoes an update that was interrupted. Can itself be interrupted and repeated. */
    void recover() throws IOException {
        Sync.assertNoSymlinkUnderRoot(root, dir);
        if (!Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) return;
        Sync.assertNoSymlinkUnderRoot(root, journal);
        if (Files.exists(journal, LinkOption.NOFOLLOW_LINKS)) {
            try {
                undo(Json.parseObject(Files.readString(journal, StandardCharsets.UTF_8)));
                Files.delete(journal);
            } catch (SecurityViolationException e) {
                throw e;
            } catch (IOException | RuntimeException e) {
                throw new IOException("Could not undo an interrupted update; the old files are in " + dir + ": " + e, e);
            }
            Log.warn("An update was interrupted: put the previous files back");
        }
        clear();
    }

    private void undo(Map<String, Object> j) throws IOException {
        for (Object o : (List<?>) j.get("installed")) {
            Map<?, ?> m = (Map<?, ?>) o;
            Path target = resolve(m.get("path")), staged = resolve(m.get("staged"));
            Sync.assertNotSelfJar(target);
            if (Files.exists(part(target), LinkOption.NOFOLLOW_LINKS)) Files.delete(part(target));
            // a file with other content is not ours: the old one that was never moved, or something newer
            if (Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS) && Sync.sha256(target).equals(m.get("sha256"))) {
                Sync.assertNoSymlinkUnderRoot(root, staged);
                Files.createDirectories(staged.getParent());
                move(target, staged); // the next attempt doesn't have to download it again
            }
        }
        List<?> created = new ArrayList<>((List<?>) j.get("createdFolders"));
        Collections.reverse(created);
        for (Object o : created) {
            Path p = resolve(o);
            try {
                if (Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS)) Files.delete(p);
            } catch (DirectoryNotEmptyException e) {
                Log.warn("Keeping folder " + o + ", it is not empty");
            }
        }
        int n = 0;
        for (Object o : (List<?>) j.get("moved")) {
            Path from = backup(n++), to = resolve(o);
            Sync.assertNotSelfJar(to);
            if (!Files.exists(from, LinkOption.NOFOLLOW_LINKS)) continue;
            Files.createDirectories(to.getParent());
            Sync.assertNoSymlinkUnderRoot(root, to);
            move(from, to);
        }
        for (Object o : (List<?>) j.get("removedFolders")) {
            Path p = resolve(o);
            Files.createDirectories(p);
        }
        Sync.assertNoSymlinkUnderRoot(root, stateFile);
        Sync.assertNoSymlinkUnderRoot(root, stateBackup);
        if (!Boolean.TRUE.equals(j.get("hadState"))) Files.deleteIfExists(stateFile);
        else if (Files.exists(stateBackup, LinkOption.NOFOLLOW_LINKS)) move(stateBackup, stateFile);
    }

    private void writeJournal(boolean hadState) throws IOException {
        List<Object> installed = new ArrayList<>();
        for (Install i : installs) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("path", rel(i.target));
            m.put("staged", rel(i.staged));
            m.put("sha256", i.sha256);
            installed.add(m);
        }
        Map<String, Object> j = new LinkedHashMap<>();
        j.put("hadState", hadState);
        j.put("moved", moved.stream().map(this::rel).toList());
        j.put("removedFolders", removedDirs.stream().map(this::rel).toList());
        j.put("createdFolders", createdDirs.stream().map(this::rel).toList());
        j.put("installed", installed);
        Path tmp = part(journal);
        Sync.assertNoSymlinkUnderRoot(root, tmp);
        Files.writeString(tmp, Json.write(j), StandardCharsets.UTF_8, StandardOpenOption.CREATE,
                StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.WRITE, StandardOpenOption.SYNC);
        move(tmp, journal);
    }

    /** Only called without a journal, when the backups are no longer needed. */
    private void clear() {
        try {
            empty();
            Files.delete(dir);
        } catch (IOException e) {
            Log.warn("Could not delete " + dir + ": " + e.getMessage());
        }
    }

    private void empty() throws IOException {
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(dir)) {
            for (Path p : ds) Files.delete(p);
        }
    }

    private Path backup(int n) {
        return dir.resolve(n + ".old");
    }

    private String rel(Path p) {
        return root.relativize(p).toString().replace(File.separatorChar, '/');
    }

    private Path resolve(Object rel) throws IOException {
        Path p = root.resolve((String) rel).normalize();
        if (!p.startsWith(root) || p.equals(root)) throw new IOException("unsafe path '" + rel + "'");
        Sync.assertNoSymlinkUnderRoot(root, p);
        return p;
    }

    private static Path part(Path p) {
        return p.resolveSibling(p.getFileName() + PART);
    }

    /**
     * Replaces {@code to}. Never half written, even across disks, with bounded retry backoff
     * to survive transient Windows Defender / indexer locks.
     */
    static void move(Path from, Path to) throws IOException {
        IOException last = null;
        for (int attempt = 1; attempt <= 6; attempt++) {
            try {
                try {
                    Files.move(from, to, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
                } catch (AtomicMoveNotSupportedException ex) {
                    Path tmp = part(to);
                    Files.copy(from, tmp, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.COPY_ATTRIBUTES,
                            LinkOption.NOFOLLOW_LINKS);
                    try {
                        Files.move(tmp, to, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
                    } catch (AtomicMoveNotSupportedException ex2) {
                        Files.move(tmp, to, StandardCopyOption.REPLACE_EXISTING);
                    }
                    Files.delete(from);
                }
                return;
            } catch (FileSystemException ex) {
                last = ex;
                if (attempt == 6) throw ex;
                try {
                    Thread.sleep(50L * attempt);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    throw new IOException("interrupted while moving " + to, ie);
                }
            }
        }
        if (last != null) throw last;
    }
}
