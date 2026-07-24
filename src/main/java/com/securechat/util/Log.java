package com.securechat.util;

import java.io.PrintStream;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;

/**
 * Minimal timestamped logger.
 *
 * <p>Deliberately dependency free. Adding SLF4J and Logback to a socket
 * exercise buys configuration flexibility nobody uses and two jars that have
 * to be on the Android classpath. When this needs to become real logging,
 * replace the four methods here and nothing else changes.
 */
public final class Log {

    public enum Level { DEBUG, INFO, WARN, ERROR }

    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("HH:mm:ss.SSS");
    private static volatile Level threshold = Level.INFO;

    private Log() {
    }

    public static void setLevel(Level level) {
        threshold = level;
    }

    public static void debug(String format, Object... args) {
        emit(Level.DEBUG, System.out, format, args);
    }

    public static void info(String format, Object... args) {
        emit(Level.INFO, System.out, format, args);
    }

    public static void warn(String format, Object... args) {
        emit(Level.WARN, System.err, format, args);
    }

    public static void error(String format, Object... args) {
        emit(Level.ERROR, System.err, format, args);
    }

    private static void emit(Level level, PrintStream stream, String format, Object... args) {
        if (level.ordinal() < threshold.ordinal()) {
            return;
        }
        String message = args.length == 0 ? format : String.format(format, args);
        stream.printf("%s %-5s [%s] %s%n",
                LocalTime.now().format(TIME),
                level,
                Thread.currentThread().getName(),
                message);
    }
}
