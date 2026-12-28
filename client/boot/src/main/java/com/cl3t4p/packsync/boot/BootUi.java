package com.cl3t4p.packsync.boot;

import javax.swing.JOptionPane;
import javax.swing.SwingUtilities;
import java.awt.GraphicsEnvironment;

final class BootUi {
    private BootUi() {}

    static void showError(String message) {
        if (GraphicsEnvironment.isHeadless() || Boolean.getBoolean("packsync.headless")) {
            System.err.println("[packsync] SECURITY ERROR: " + message);
            return;
        }
        try {
            Runnable r = () -> JOptionPane.showMessageDialog(
                    null,
                    message,
                    "packsync — Security Check Failed",
                    JOptionPane.ERROR_MESSAGE
            );
            if (SwingUtilities.isEventDispatchThread()) r.run();
            else SwingUtilities.invokeAndWait(r);
        } catch (Throwable ignored) {
            System.err.println("[packsync] SECURITY ERROR: " + message);
        }
    }
}
