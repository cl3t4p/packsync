package com.cl3t4p.packsync;

import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.nio.file.Path;
import java.util.List;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JFileChooser;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JProgressBar;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SpinnerNumberModel;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;

/** Installer window: everything is filled in with a sensible default, so most players only press Install. */
public final class InstallerGui {
    private JFrame frame; // created in show(), so the content can also be built headless
    private final JTextField server = new JTextField(34);
    private final JButton load = new JButton("Load");
    private final JComboBox<Installer.Pack> pack = new JComboBox<>();
    private final JComboBox<Installer.Variant> variant = new JComboBox<>();
    private final JLabel variantHint = hint("");
    private final JSpinner memory;
    private final JLabel memoryHint = hint("");
    private final JComboBox<Installer.Target> launcher = new JComboBox<>(Installer.Target.values());
    private final JLabel launcherHint = hint("");
    private final JTextField mcDir = new JTextField(34);
    private final JLabel mcDirLabel = new JLabel(), mcDirHint = hint(""), gameDirLabel = new JLabel(), gameDirHint = hint("");
    private final JTextField gameDir = new JTextField(34);
    private final JCheckBox syncNow = new JCheckBox("Download the mods now (recommended, otherwise on first Play)", true);
    private final JLabel status = new JLabel(" ");
    private final JProgressBar bar = new JProgressBar();
    private final JTextArea log = new JTextArea(9, 60);
    private final JButton install = new JButton("Install");
    private final JButton extract = new JButton("Extract jar...");
    private final JButton close = new JButton("Close");
    /** The game folder follows the pack until the player edits it by hand. */
    private boolean gameDirEdited, settingGameDir;
    private boolean busy;
    /** The pack's installation found in the selected launcher, or null. */
    private Installer.Existing existing;
    private boolean launcherPicked, switchingLauncher;

    public static void open() {
        if (SwingUtilities.isEventDispatchThread()) {
            try { UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName()); } catch (Exception ignored) { }
            new InstallerGui().show(null);
            return;
        }
        java.util.concurrent.CountDownLatch closed = new java.util.concurrent.CountDownLatch(1);
        SwingUtilities.invokeLater(() -> {
            try {
                try { UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName()); } catch (Exception ignored) { }
                new InstallerGui().show(closed);
            } catch (Throwable t) {
                closed.countDown();
                throw t;
            }
        });
        try {
            closed.await();
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
        }
    }

    InstallerGui() {
        int ram = Installer.totalRamGb();
        int mem = Settings.memoryGb(Installer.defaultMemoryGb());
        memory = new JSpinner(new SpinnerNumberModel(mem, 1, Math.max(Math.max(32, ram), mem), 1));
        memoryHint.setText((Settings.get("memory") != null ? "Default " : "Suggested ") + mem + " GB" + (ram > 0 ? " (this PC has " + ram + " GB)" : ""));
        log.setEditable(false);
        log.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 11));
        bar.setStringPainted(true);
        bar.setString("");
    }

    private void show(java.util.concurrent.CountDownLatch closed) {
        String title = Settings.get("title");
        frame = new JFrame(title != null ? title : Installer.locked() ? Installer.defaultPackName() + " installer" : "packsync installer");
        byte[] icon = Settings.icon();
        if (icon != null) frame.setIconImage(java.awt.Toolkit.getDefaultToolkit().createImage(icon));
        frame.setContentPane(buildContent());
        frame.getRootPane().setDefaultButton(install);
        frame.setDefaultCloseOperation(JFrame.DO_NOTHING_ON_CLOSE);
        frame.addWindowListener(new java.awt.event.WindowAdapter() {
            @Override
            public void windowClosing(java.awt.event.WindowEvent e) {
                if (busy) {
                    status.setText("Please wait for the current operation to finish before closing.");
                    return;
                }
                frame.dispose();
            }

            @Override
            public void windowClosed(java.awt.event.WindowEvent e) {
                if (closed != null) closed.countDown();
            }
        });
        frame.pack();
        frame.setMinimumSize(new Dimension(640, frame.getHeight()));
        frame.setLocationRelativeTo(null);
        frame.setVisible(true);

        String embedded = Installer.embeddedServer();
        if (Installer.offline()) {
            pack.addItem(Installer.offlinePack());
            packChanged();
            switchToExisting();
            Path zip = Installer.offlineZip();
            boolean found = zip != null && java.nio.file.Files.isRegularFile(zip);
            status.setText(found ? "Ready. Mods come from " + zip.getFileName() + ". Check the settings, then press the button below."
                    : "Put " + Settings.get("offline") + " next to this installer (you'll be asked for it on Install).");
            append(found ? "Mods zip: " + zip : "Mods zip not found: " + zip);
        } else if (embedded != null) {
            server.setText(embedded);
            loadIndex();
        } else {
            status.setText("Enter the pack server's address (e.g. https://packs.example.com) and press Load.");
            server.requestFocusInWindow();
        }
    }

    JPanel buildContent() {
        JPanel form = new JPanel(new GridBagLayout());
        int row = 0;
        row = addRow(form, row, new JLabel("Launcher"), launcher, null, launcherHint);
        if (!Installer.locked() && !Installer.offline()) { // a locked build always installs its own pack from its own server
            row = addRow(form, row, "Server", server, load, null);
            row = addRow(form, row, "Pack", pack, null, null);
        }
        row = addRow(form, row, "Variant", variant, null, variantHint);
        JPanel memPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        memPanel.add(memory);
        memPanel.add(new JLabel("  GB of RAM for the game"));
        row = addRow(form, row, "Memory", memPanel, null, memoryHint);
        row = addRow(form, row, mcDirLabel, mcDir, browse(mcDir), mcDirHint);
        row = addRow(form, row, gameDirLabel, gameDir, browse(gameDir), gameDirHint);
        GridBagConstraints c = gbc(1, row);
        c.gridwidth = 2;
        if (!Installer.offline()) form.add(syncNow, c); // offline: the zip is always unpacked

        JPanel progress = new JPanel(new BorderLayout(0, 4));
        progress.add(status, BorderLayout.NORTH);
        progress.add(bar, BorderLayout.CENTER);
        progress.add(new JScrollPane(log), BorderLayout.SOUTH);

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        extract.setToolTipText("Save packsync.jar to a folder and show how to set it up by hand in any launcher");
        if (!Installer.offline()) buttons.add(extract); // no server, so no -javaagent line to set up by hand
        buttons.add(install);
        buttons.add(close);

        JPanel root = new JPanel(new BorderLayout(0, 10));
        root.setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));
        root.add(form, BorderLayout.NORTH);
        root.add(progress, BorderLayout.CENTER);
        root.add(buttons, BorderLayout.SOUTH);

        launcher.setSelectedItem(Installer.defaultTarget());
        launcher.addActionListener(e -> {
            if (!switchingLauncher) launcherPicked = true;
            launcherChanged();
        });
        launcherChanged();
        load.addActionListener(e -> loadIndex());
        server.addActionListener(e -> loadIndex());
        pack.addActionListener(e -> packChanged());
        mcDir.getDocument().addDocumentListener(onChange(this::updateGameDir));
        gameDir.getDocument().addDocumentListener(onChange(() -> {
            if (!settingGameDir) gameDirEdited = true;
            showInstallOrUpdate();
        }));
        install.addActionListener(e -> install());
        extract.addActionListener(e -> extract());
        close.addActionListener(e -> { if (!busy && frame != null) frame.dispose(); });
        install.setEnabled(false);
        extract.setEnabled(false);
        return root;
    }

    void loadIndex(String s) {
        server.setText(s);
        loadIndex();
    }

    private void loadIndex() {
        String s = server.getText().trim();
        if (s.isEmpty() || busy) return;
        setBusy(true);
        status.setText("Loading packs from " + s + "...");
        new Thread(() -> {
            try {
                List<Installer.Pack> packs = Installer.loadIndex(s);
                SwingUtilities.invokeLater(() -> {
                    pack.removeAllItems();
                    String want = Installer.defaultPackName();
                    Installer.Pack mine = packs.stream().filter(p -> p.name.equals(want)).findFirst().orElse(null);
                    if (Installer.locked()) {
                        if (mine != null) pack.addItem(mine);
                    } else {
                        packs.forEach(pack::addItem);
                        if (mine != null) pack.setSelectedItem(mine);
                    }
                    setBusy(false);
                    packChanged();
                    switchToExisting();
                    String press = "Check the settings, then press the button below.";
                    status.setText(pack.getItemCount() == 0
                            ? (Installer.locked() ? "The server doesn't have the pack \"" + want + "\"." : "The server has no packs.")
                            : Installer.locked() ? "Ready. " + press
                            : packs.size() + " pack(s) found. " + press);
                });
            } catch (Exception | Error ex) {
                SwingUtilities.invokeLater(() -> {
                    status.setText(ProgressUi.plain(s + " failed because " + Agent.reason(ex) + "."));
                    append("Could not load " + s + ": " + ex);
                    setBusy(false);
                });
            }
        }, "packsync-index").start();
    }

    private void packChanged() {
        Installer.Pack p = (Installer.Pack) pack.getSelectedItem();
        variant.removeAllItems();
        existing = null;
        if (p == null) {
            install.setEnabled(false);
            extract.setEnabled(false);
            return;
        }
        p.variants.forEach(variant::addItem);
        Installer.Variant v = Installer.defaultVariant(p);
        variant.setSelectedItem(v);
        int ram = Installer.totalRamGb();
        boolean preset = p.name.equals(Installer.defaultPackName()) && v.name.equalsIgnoreCase(String.valueOf(Settings.get("variant")));
        variantHint.setText(preset ? "Default \"" + v.name + "\". Pick a lighter one if the game lags."
                : p.variants.size() > 1
                ? "Suggested \"" + v.name + "\"" + (ram > 0 ? " for " + ram + " GB of RAM" : "") + ". Pick a lighter one if the game lags."
                : "");
        updateGameDir();
        install.setEnabled(!busy);
        extract.setEnabled(!busy);
    }

    private void launcherChanged() {
        Installer.Target t = (Installer.Target) launcher.getSelectedItem();
        boolean prism = t == Installer.Target.PRISM;
        mcDirLabel.setText(t.dirLabel);
        gameDirLabel.setText(t.gameDirLabel);
        launcherHint.setText(prism ? "Creates a Prism instance; Prism installs Minecraft and the mod loader itself"
                : "Adds an installation to the official launcher and installs the mod loader");
        mcDirHint.setText(prism ? "Prism's data folder (with prismlauncher.cfg). For a portable Prism, pick its folder"
                : "Where the vanilla Minecraft Launcher keeps its files");
        gameDirEdited = false;
        existing = null;
        mcDir.setText(Installer.defaultLauncherDir(t).toString()); // also updates the game folder
        showInstallOrUpdate();
    }

    /** If the pack is installed in the other launcher only, select that one (unless the player picked a launcher). */
    private void switchToExisting() {
        Installer.Pack p = (Installer.Pack) pack.getSelectedItem();
        if (p == null || existing != null || launcherPicked || gameDirEdited) return;
        for (Installer.Target t : Installer.Target.values()) {
            if (t == launcher.getSelectedItem()) continue;
            if (Installer.findExisting(t, Installer.defaultLauncherDir(t), p) == null) continue;
            switchingLauncher = true;
            try {
                launcher.setSelectedItem(t);
            } finally {
                switchingLauncher = false;
            }
            return;
        }
    }

    /** True if pressing the button updates the installation that was found, rather than making a new one. */
    private boolean updating() {
        try {
            return existing != null && existing.gameDir.toAbsolutePath().normalize()
                    .equals(Path.of(gameDir.getText().trim()).toAbsolutePath().normalize());
        } catch (Exception e) {
            return false;
        }
    }

    private void showInstallOrUpdate() {
        boolean update = updating(), prism = launcher.getSelectedItem() == Installer.Target.PRISM;
        install.setText(update ? "Update" : "Install");
        gameDirHint.setText(update ? "Already installed here: it will be updated. Your worlds and settings stay"
                : prism ? "The instance; mods, worlds and settings go in its minecraft/ folder"
                : "Where this pack's mods, worlds and settings go");
    }

    private void updateGameDir() {
        Installer.Pack p = (Installer.Pack) pack.getSelectedItem();
        if (gameDirEdited || p == null) return;
        settingGameDir = true;
        try {
            Installer.Target t = (Installer.Target) launcher.getSelectedItem();
            Path dir = Path.of(mcDir.getText().trim());
            Path before = existing != null ? existing.gameDir : null;
            existing = Installer.findExisting(t, dir, p);
            gameDir.setText((existing != null ? existing.gameDir : Installer.defaultGameDir(t, dir, p)).toString());
            if (existing != null && !existing.gameDir.equals(before)) { // start from its current settings
                if (existing.variant != null) {
                    variant.setSelectedItem(existing.variant);
                    variantHint.setText("Installed now: \"" + existing.variant.name + "\". Pick a lighter one if the game lags.");
                }
                if (existing.memoryGb > 0) {
                    SpinnerNumberModel m = (SpinnerNumberModel) memory.getModel();
                    if (existing.memoryGb > (Integer) m.getMaximum()) m.setMaximum(existing.memoryGb);
                    memory.setValue(existing.memoryGb);
                }
            }
        } catch (Exception ignored) {
        } finally {
            settingGameDir = false;
        }
        showInstallOrUpdate();
    }

    private void install() {
        if (busy || pack.getSelectedItem() == null || variant.getSelectedItem() == null) return;
        Installer.Target target = (Installer.Target) launcher.getSelectedItem();
        if (Installer.launcherRunning(target) && JOptionPane.showConfirmDialog(frame,
                target.title + " seems to be open. Close it first, or it may undo the new installation.\n\nContinue anyway?",
                target.title + " is open", JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE) != JOptionPane.YES_OPTION)
            return;
        Installer.Options o = new Installer.Options();
        o.target = target;
        o.pack = (Installer.Pack) pack.getSelectedItem();
        o.variant = (Installer.Variant) variant.getSelectedItem();
        o.memoryGb = (Integer) memory.getValue();
        o.syncNow = syncNow.isSelected();
        if (Installer.offline()) {
            Path zip = Installer.offlineZip();
            if (zip == null || !java.nio.file.Files.isRegularFile(zip)) {
                JFileChooser fc = new JFileChooser();
                fc.setDialogTitle("Where is " + Settings.get("offline") + "?");
                fc.setFileFilter(new javax.swing.filechooser.FileNameExtensionFilter("Zip files", "zip"));
                if (fc.showOpenDialog(frame) != JFileChooser.APPROVE_OPTION) return;
                zip = fc.getSelectedFile().toPath();
            }
            o.zip = zip;
        }
        try {
            o.minecraftDir = Path.of(mcDir.getText().trim());
            o.gameDir = Path.of(gameDir.getText().trim());
        } catch (Exception e) {
            JOptionPane.showMessageDialog(frame, ProgressUi.plain("Invalid folder: " + e.getMessage()));
            return;
        }
        boolean update = updating();
        setBusy(true);
        log.setText("");
        new Thread(() -> {
            try {
                Installer.install(o, new Installer.Listener() {
                    @Override public void status(String text) { SwingUtilities.invokeLater(() -> status.setText(text)); }
                    @Override public void log(String line) { SwingUtilities.invokeLater(() -> append(line)); }
                    @Override public void progress(int done, int total) {
                        SwingUtilities.invokeLater(() -> {
                            bar.setIndeterminate(false);
                            bar.setMaximum(Math.max(total, 1));
                            bar.setValue(done);
                            bar.setString(done + " / " + total);
                        });
                    }
                });
                SwingUtilities.invokeLater(() -> {
                    setBusy(false);
                    bar.setIndeterminate(false);
                    bar.setValue(bar.getMaximum());
                    status.setText(update ? "Updated." : "Installed.");
                    status.setForeground(new Color(0x1a7f37));
                    JOptionPane.showMessageDialog(frame,
                            "Done!\n\nOpen " + o.target.title + ", pick \"" + Installer.displayName(o.pack, o.variant)
                                    + "\"\n" + (o.target == Installer.Target.PRISM ? "in your instances" : "next to the Play button") + " and press Play." + (Installer.offline() ? "" : "\n\nMods update by themselves every time you play."),
                            "packsync", JOptionPane.INFORMATION_MESSAGE);
                    updateGameDir(); // what was just installed can be updated from now on
                });
            } catch (Exception | Error ex) {
                Log.error("Install failed", ex);
                SwingUtilities.invokeLater(() -> {
                    setBusy(false);
                    bar.setIndeterminate(false);
                    status.setText("Install failed. The details are in the log below.");
                    status.setForeground(Color.RED.darker());
                    append("ERROR: " + ex);
                    JOptionPane.showMessageDialog(frame, "The installation failed.\n\nThe details are in the log at the bottom of the installer window.", "packsync", JOptionPane.ERROR_MESSAGE);
                });
            }
        }, "packsync-install").start();
    }

    /** Manual install: save the jar where the player wants it, then show (and copy) the steps. */
    private void extract() {
        Installer.Pack p = (Installer.Pack) pack.getSelectedItem();
        Installer.Variant v = (Installer.Variant) variant.getSelectedItem();
        if (busy || p == null || v == null) return;
        JFileChooser fc = new JFileChooser();
        fc.setDialogTitle("Folder for packsync.jar (the game directory / instance's minecraft folder)");
        fc.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
        fc.setApproveButtonText("Extract here");
        try {
            Path start = Path.of(gameDir.getText().trim());
            while (start != null && !java.nio.file.Files.isDirectory(start)) start = start.getParent();
            if (start != null) fc.setCurrentDirectory(start.toFile());
        } catch (Exception ignored) {
        }
        if (fc.showOpenDialog(frame) != JFileChooser.APPROVE_OPTION) return;
        int mem = (Integer) memory.getValue();
        try {
            Path jar = Installer.extractJar(fc.getSelectedFile().toPath(), p, v, mem);
            append("Extracted " + jar + " (instructions in PACKSYNC-README.txt next to it)");
            java.awt.datatransfer.StringSelection sel = new java.awt.datatransfer.StringSelection(Installer.agentArg(v));
            try { java.awt.Toolkit.getDefaultToolkit().getSystemClipboard().setContents(sel, sel); } catch (Exception ignored) { }
            JTextArea text = new JTextArea("Saved " + jar + "\nThe Java argument is copied to the clipboard.\n\n"
                    + Installer.manualInstructions(p, v, mem));
            text.setEditable(false);
            text.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
            text.setCaretPosition(0);
            JScrollPane sp = new JScrollPane(text);
            sp.setPreferredSize(new Dimension(760, 460));
            JOptionPane.showMessageDialog(frame, sp, "Manual install", JOptionPane.INFORMATION_MESSAGE);
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(frame, ProgressUi.plain("Could not extract: " + ex.getMessage()), "packsync", JOptionPane.ERROR_MESSAGE);
        }
    }

    private void setBusy(boolean b) {
        busy = b;
        for (JComponent c : new JComponent[] {launcher, server, load, pack, variant, memory, mcDir, gameDir, syncNow, close})
            c.setEnabled(!b);
        install.setEnabled(!b && pack.getSelectedItem() != null);
        extract.setEnabled(!b && pack.getSelectedItem() != null);
        status.setForeground(UIManager.getColor("Label.foreground"));
        bar.setIndeterminate(b);
        if (b) {
            bar.setValue(0);
            bar.setString("");
        }
    }

    private void append(String line) {
        log.append(line + "\n");
        log.setCaretPosition(log.getDocument().getLength());
    }

    // ------------------------------------------------------------------ layout helpers

    private static JLabel hint(String text) {
        JLabel l = new JLabel(text);
        l.setFont(l.getFont().deriveFont(l.getFont().getSize2D() - 1f));
        l.setForeground(Color.GRAY);
        return l;
    }

    private static GridBagConstraints gbc(int x, int y) {
        GridBagConstraints c = new GridBagConstraints();
        c.gridx = x;
        c.gridy = y;
        c.insets = new Insets(3, 4, 3, 4);
        c.anchor = GridBagConstraints.WEST;
        return c;
    }

    private static int addRow(JPanel form, int row, String label, JComponent field, JComponent button, JLabel hint) {
        return addRow(form, row, new JLabel(label), field, button, hint);
    }

    private static int addRow(JPanel form, int row, JLabel label, JComponent field, JComponent button, JLabel hint) {
        form.add(label, gbc(0, row));
        GridBagConstraints c = gbc(1, row);
        c.fill = GridBagConstraints.HORIZONTAL;
        c.weightx = 1;
        form.add(field, c);
        if (button != null) form.add(button, gbc(2, row));
        if (hint == null) return row + 1;
        GridBagConstraints h = gbc(1, row + 1);
        h.gridwidth = 2;
        h.insets = new Insets(0, 6, 4, 4);
        form.add(hint, h);
        return row + 2;
    }

    private JButton browse(JTextField target) {
        JButton b = new JButton("Browse...");
        b.addActionListener(e -> {
            JFileChooser fc = new JFileChooser(target.getText());
            fc.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
            if (fc.showOpenDialog(frame) == JFileChooser.APPROVE_OPTION) target.setText(fc.getSelectedFile().getAbsolutePath());
        });
        return b;
    }

    private static DocumentListener onChange(Runnable r) {
        return new DocumentListener() {
            @Override public void insertUpdate(DocumentEvent e) { r.run(); }
            @Override public void removeUpdate(DocumentEvent e) { r.run(); }
            @Override public void changedUpdate(DocumentEvent e) { r.run(); }
        };
    }
}
