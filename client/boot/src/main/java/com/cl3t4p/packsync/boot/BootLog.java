package com.cl3t4p.packsync.boot;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;

final class BootLog {
    private static Path file;
    private static final DateTimeFormatter TS = DateTimeFormatter.ofPattern("HH:mm:ss");

    private BootLog() {}

    static synchronized void toFile(Path f) {
        try {
            if (f.getParent() != null) Files.createDirectories(f.getParent());
            file = f;
        } catch (IOException e) {
            file = null;
        }
    }

    static void info(String msg) { line("INFO", msg); }
    static void warn(String msg) { line("WARN", msg); }

    static void error(String msg, Throwable t) {
        StringWriter sw = new StringWriter();
        if (t != null) t.printStackTrace(new PrintWriter(sw));
        line("ERROR", msg + (t != null ? "\n" + sw : ""));
    }

    private static synchronized void line(String level, String msg) {
        String l = "[" + LocalDateTime.now().format(TS) + "] [packsync-boot/" + level + "] " + msg;
        System.out.println(l);
        if (file != null) {
            try {
                Files.writeString(file, l + System.lineSeparator(), StandardCharsets.UTF_8,
                        StandardOpenOption.CREATE, StandardOpenOption.APPEND);
            } catch (IOException ignored) {
            }
        }
    }
}
