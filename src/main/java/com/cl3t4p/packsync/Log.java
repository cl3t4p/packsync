package com.cl3t4p.packsync;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;

/** Logs to stdout (visible in the launcher's game output) and optionally to a file. */
public final class Log {
    private static Path file;
    private static final DateTimeFormatter TS = DateTimeFormatter.ofPattern("HH:mm:ss");

    private Log() {}

    public static synchronized void toFile(Path f) {
        try {
            Files.createDirectories(f.getParent());
            Files.writeString(f, "", StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING);
            file = f;
        } catch (IOException e) {
            file = null;
        }
    }

    public static void info(String msg) { line("INFO", msg); }
    public static void warn(String msg) { line("WARN", msg); }

    public static void error(String msg, Throwable t) {
        StringWriter sw = new StringWriter();
        if (t != null) t.printStackTrace(new PrintWriter(sw));
        line("ERROR", msg + (t != null ? "\n" + sw : ""));
    }

    private static synchronized void line(String level, String msg) {
        String l = "[" + LocalDateTime.now().format(TS) + "] [packsync/" + level + "] " + msg;
        System.out.println(l);
        if (file != null) {
            try {
                Files.writeString(file, l + System.lineSeparator(), StandardCharsets.UTF_8, StandardOpenOption.APPEND);
            } catch (IOException ignored) {
            }
        }
    }
}
