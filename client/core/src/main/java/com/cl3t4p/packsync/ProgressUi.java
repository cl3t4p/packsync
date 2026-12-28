package com.cl3t4p.packsync;

import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.GraphicsEnvironment;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.swing.BorderFactory;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JProgressBar;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;

/** Small progress window shown while syncing before the game starts. No-op when no display is available. */
public final class ProgressUi implements Sync.Listener, AutoCloseable {
    private JFrame frame;
    private JLabel label;
    private JProgressBar bar;

    public static boolean available() {
        if (!Boolean.parseBoolean(System.getProperty("packsync.ui", "true"))) return false;
        if (GraphicsEnvironment.isHeadless()) return false;
        // AWT and the game's GLFW window fight over the main thread on macOS
        return !System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("mac");
    }

    public ProgressUi(String title) {
        if (!available()) return;
        try {
            SwingUtilities.invokeAndWait(() -> {
                try { UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName()); } catch (Exception ignored) { }
                frame = new JFrame(title);
                label = new JLabel("Starting...");
                bar = new JProgressBar(0, 100);
                bar.setStringPainted(true);
                JPanel p = new JPanel(new BorderLayout(0, 8));
                p.setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));
                p.add(label, BorderLayout.NORTH);
                p.add(bar, BorderLayout.CENTER);
                frame.setContentPane(p);
                frame.setDefaultCloseOperation(JFrame.DO_NOTHING_ON_CLOSE);
                frame.setPreferredSize(new Dimension(420, 110));
                frame.pack();
                frame.setLocationRelativeTo(null);
                frame.setVisible(true);
            });
        } catch (Exception e) {
            frame = null;
        }
    }

    @Override
    public void status(String text) {
        if (frame != null) SwingUtilities.invokeLater(() -> label.setText(text));
    }

    @Override
    public void progress(int done, int total) {
        if (frame != null) SwingUtilities.invokeLater(() -> {
            bar.setMaximum(Math.max(total, 1));
            bar.setValue(done);
        });
    }

    /** For dialogs: Swing renders a line that starts with this tag as HTML, and errors can quote what a server sent. */
    static String plain(String message) {
        return message.replaceAll("(?i)<html>", "< html>");
    }

    /** Asks whether to start the game anyway. Returns true if there is no UI. */
    public boolean askContinue(String message) {
        if (frame == null) return true;
        AtomicBoolean answer = new AtomicBoolean(true);
        try {
            SwingUtilities.invokeAndWait(() -> answer.set(JOptionPane.showConfirmDialog(frame,
                    plain(message) + "\n\nStart the game anyway?", "Mod sync problem",
                    JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE) == JOptionPane.YES_OPTION));
        } catch (Exception ignored) {
        }
        return answer.get();
    }

    public void showError(String message) {
        if (frame == null) return;
        try {
            SwingUtilities.invokeAndWait(() -> JOptionPane.showMessageDialog(frame, plain(message),
                    "Mod sync failed", JOptionPane.ERROR_MESSAGE));
        } catch (Exception ignored) {
        }
    }

    @Override
    public void close() {
        if (frame == null) return;
        try {
            SwingUtilities.invokeAndWait(() -> frame.dispose());
        } catch (Exception ignored) {
        }
        frame = null;
    }
}
