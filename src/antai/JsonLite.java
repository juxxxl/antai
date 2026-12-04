package antai;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Minimal JSON reader/writer for fabric.mod.json-style surgery. Objects -> LinkedHashMap, arrays -> ArrayList. */
public final class JsonLite {
    private final String s;
    private int i;

    private JsonLite(String s) { this.s = s; }

    public static Object parse(String text) {
        JsonLite j = new JsonLite(text);
        j.ws();
        Object v = j.value();
        j.ws();
        return v;
    }

    private void ws() { while (i < s.length() && Character.isWhitespace(s.charAt(i))) i++; }

    private Object value() {
        char c = s.charAt(i);
        switch (c) {
            case '{': return obj();
            case '[': return arr();
            case '"': return string();
            case 't': expect("true"); return Boolean.TRUE;
            case 'f': expect("false"); return Boolean.FALSE;
            case 'n': expect("null"); return null;
            default: return number();
        }
    }

    private void expect(String lit) {
        if (!s.startsWith(lit, i)) throw new IllegalArgumentException("bad json at " + i);
        i += lit.length();
    }

    private Object number() {
        int st = i;
        while (i < s.length() && "+-.eE0123456789".indexOf(s.charAt(i)) >= 0) i++;
        String n = s.substring(st, i);
        if (n.contains(".") || n.contains("e") || n.contains("E")) return Double.valueOf(n);
        long v = Long.parseLong(n);
        if (v == (int) v) return (int) v;
        return v;
    }

    private String string() {
        if (s.charAt(i) != '"') throw new IllegalArgumentException("expected string at " + i);
        i++;
        StringBuilder b = new StringBuilder();
        while (s.charAt(i) != '"') {
            char c = s.charAt(i++);
            if (c == '\\') {
                char e = s.charAt(i++);
                switch (e) {
                    case 'n' -> b.append('\n');
                    case 't' -> b.append('\t');
                    case 'r' -> b.append('\r');
                    case 'b' -> b.append('\b');
                    case 'f' -> b.append('\f');
                    case '/' -> b.append('/');
                    case '\\' -> b.append('\\');
                    case '"' -> b.append('"');
                    case 'u' -> { b.append((char) Integer.parseInt(s.substring(i, i + 4), 16)); i += 4; }
                    default -> throw new IllegalArgumentException("bad escape");
                }
            } else b.append(c);
        }
        i++;
        return b.toString();
    }

    private Map<String, Object> obj() {
        Map<String, Object> m = new LinkedHashMap<>();
        i++; // {
        ws();
        if (s.charAt(i) == '}') { i++; return m; }
        for (;;) {
            ws();
            String k = string();
            ws();
            if (s.charAt(i) != ':') throw new IllegalArgumentException("expected : at " + i);
            i++;
            ws();
            m.put(k, value());
            ws();
            char c = s.charAt(i++);
            if (c == '}') return m;
            if (c != ',') throw new IllegalArgumentException("expected , at " + (i - 1));
        }
    }

    private List<Object> arr() {
        List<Object> a = new ArrayList<>();
        i++; // [
        ws();
        if (s.charAt(i) == ']') { i++; return a; }
        for (;;) {
            ws();
            a.add(value());
            ws();
            char c = s.charAt(i++);
            if (c == ']') return a;
            if (c != ',') throw new IllegalArgumentException("expected , at " + (i - 1));
        }
    }

    public static String write(Object v) {
        StringBuilder b = new StringBuilder();
        w(v, b, 1);
        return b.toString();
    }

    private static void w(Object v, StringBuilder b, int ind) {
        if (v == null) b.append("null");
        else if (v instanceof Map<?, ?> m) {
            if (m.isEmpty()) { b.append("{}"); return; }
            b.append("{\n");
            int n = 0;
            for (var e : m.entrySet()) {
                pad(b, ind);
                q(e.getKey().toString(), b);
                b.append(": ");
                w(e.getValue(), b, ind + 1);
                if (++n < m.size()) b.append(',');
                b.append('\n');
            }
            pad(b, ind - 1);
            b.append('}');
        } else if (v instanceof List<?> l) {
            if (l.isEmpty()) { b.append("[]"); return; }
            // short arrays of scalars stay on one line (entrypoints read better)
            boolean scalars = l.stream().allMatch(x -> !(x instanceof Map) && !(x instanceof List));
            if (scalars) {
                b.append('[');
                for (int n = 0; n < l.size(); n++) {
                    if (n > 0) b.append(", ");
                    w(l.get(n), b, ind);
                }
                b.append(']');
                return;
            }
            b.append("[\n");
            for (int n = 0; n < l.size(); n++) {
                pad(b, ind);
                w(l.get(n), b, ind + 1);
                if (n < l.size() - 1) b.append(',');
                b.append('\n');
            }
            pad(b, ind - 1);
            b.append(']');
        } else if (v instanceof String str) q(str, b);
        else if (v instanceof Double d) {
            if (d == Math.floor(d) && !d.isInfinite()) b.append(d.longValue());
            else b.append(d);
        } else b.append(v);
    }

    private static void pad(StringBuilder b, int n) { b.append("  ".repeat(n)); }

    private static void q(String s, StringBuilder b) {
        b.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> b.append("\\\"");
                case '\\' -> b.append("\\\\");
                case '\n' -> b.append("\\n");
                case '\r' -> b.append("\\r");
                case '\t' -> b.append("\\t");
                default -> {
                    if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
                    else b.append(c);
                }
            }
        }
        b.append('"');
    }
}
