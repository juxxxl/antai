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

    /** Encode a Java string as a JSON string literal (the writer half of this class). */
    public static String str(String v) {
        if (v == null) return "null";
        StringBuilder o = new StringBuilder(v.length() + 8).append('"');
        for (int i = 0; i < v.length(); i++) {
            char c = v.charAt(i);
            switch (c) {
                case '"' -> o.append("\\\"");
                case '\\' -> o.append("\\\\");
                case '\n' -> o.append("\\n");
                case '\r' -> o.append("\\r");
                case '\t' -> o.append("\\t");
                default -> {
                    if (c < 0x20 || c == 0x7f) o.append(String.format("\\u%04x", (int) c));
                    else o.append(c);
                }
            }
        }
        return o.append('"').toString();
    }

    public static Object parse(String text) {
        if (text == null) throw new IllegalArgumentException("json: null input");
        JsonLite j = new JsonLite(text);
        j.ws();
        if (j.i >= j.s.length()) throw new IllegalArgumentException("json: empty input");
        Object v = j.value();
        j.ws();
        if (j.i < j.s.length()) throw new IllegalArgumentException("json: trailing garbage at " + j.i);
        return v;
    }

    private void ws() { while (i < s.length() && Character.isWhitespace(s.charAt(i))) i++; }

    private char at() {
        if (i >= s.length()) throw new IllegalArgumentException("json: unexpected end of input");
        return s.charAt(i);
    }

    private Object value() {
        char c = at();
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
        if (n.isEmpty()) throw new IllegalArgumentException("json: unexpected character '" + s.charAt(st) + "' at " + st);
        try {
            if (n.contains(".") || n.contains("e") || n.contains("E")) return Double.valueOf(n);
            long v = Long.parseLong(n);
            if (v == (int) v) return (int) v;
            return v;
        } catch (NumberFormatException bad) {
            throw new IllegalArgumentException("json: bad number '" + n + "' at " + st);
        }
    }

    private String string() {
        if (at() != '"') throw new IllegalArgumentException("expected string at " + i);
        i++;
        StringBuilder b = new StringBuilder();
        for (;;) {
            char c = at();
            if (c == '"') { i++; return b.toString(); }
            i++;
            if (c == '\\') {
                char e = at(); i++;
                switch (e) {
                    case 'n' -> b.append('\n');
                    case 't' -> b.append('\t');
                    case 'r' -> b.append('\r');
                    case 'b' -> b.append('\b');
                    case 'f' -> b.append('\f');
                    case '/' -> b.append('/');
                    case '\\' -> b.append('\\');
                    case '"' -> b.append('"');
                    case 'u' -> {
                        if (i + 4 > s.length()) throw new IllegalArgumentException("json: truncated \\u escape at " + i);
                        String hex = s.substring(i, i + 4);
                        try { b.append((char) Integer.parseInt(hex, 16)); }
                        catch (NumberFormatException bad) { throw new IllegalArgumentException("json: bad \\u escape '" + hex + "' at " + i); }
                        i += 4;
                    }
                    default -> throw new IllegalArgumentException("bad escape \\" + e + " at " + (i - 2));
                }
            } else b.append(c);
        }
    }

    private Map<String, Object> obj() {
        Map<String, Object> m = new LinkedHashMap<>();
        i++; // {
        ws();
        if (at() == '}') { i++; return m; }
        for (;;) {
            ws();
            String k = string();
            ws();
            if (at() != ':') throw new IllegalArgumentException("expected : at " + i);
            i++;
            ws();
            m.put(k, value());
            ws();
            char c = at(); i++;
            if (c == '}') return m;
            if (c != ',') throw new IllegalArgumentException("expected , at " + (i - 1));
            ws();
            if (at() == '}') throw new IllegalArgumentException("json: trailing comma in object at " + (i - 1));
        }
    }

    private List<Object> arr() {
        List<Object> a = new ArrayList<>();
        i++; // [
        ws();
        if (at() == ']') { i++; return a; }
        for (;;) {
            ws();
            a.add(value());
            ws();
            char c = at(); i++;
            if (c == ']') return a;
            if (c != ',') throw new IllegalArgumentException("expected , at " + (i - 1));
            ws();
            if (at() == ']') throw new IllegalArgumentException("json: trailing comma in array at " + (i - 1));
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
            // keep whole-number doubles as "2.0": write(parse(x)) must not silently change
            // the JSON type a downstream parser sees (and NaN/Infinity are not JSON)
            if (d.isNaN() || d.isInfinite()) throw new IllegalArgumentException("json: cannot write " + d);
            b.append(d);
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
