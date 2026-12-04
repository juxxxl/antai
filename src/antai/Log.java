package antai;

public final class Log {
    static boolean quiet;

    public static void note(String s) {
        if (!quiet) System.out.println("[antai] " + s);
    }

    public static void warn(String s) {
        System.err.println("[antai] warn: " + s);
    }

    public static void err(String s) {
        System.err.println("[antai] error: " + s);
    }
}
