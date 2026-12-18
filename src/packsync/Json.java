package packsync;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Minimal dependency-free JSON reader/writer (objects keep key order). */
public final class Json {
    private static final int MAX_DEPTH = 64;
    private final String s;
    private final boolean rejectDuplicates;
    private int i;
    private int depth;

    private Json(String s, boolean rejectDuplicates) {
        this.s = s;
        this.rejectDuplicates = rejectDuplicates;
    }

    public static Object parse(String text) {
        return parse(text, false);
    }

    private static Object parse(String text, boolean rejectDuplicates) {
        Json p = new Json(text, rejectDuplicates);
        p.ws();
        Object v = p.value();
        p.ws();
        if (p.i != p.s.length()) throw p.err("trailing data");
        return v;
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> parseObject(String text) {
        Object o = parse(text, false);
        if (!(o instanceof Map)) throw new IllegalArgumentException("JSON root is not an object");
        return (Map<String, Object>) o;
    }

    /** Parses a JSON object strictly, rejecting duplicate object keys at any nesting depth. */
    @SuppressWarnings("unchecked")
    public static Map<String, Object> parseObjectStrict(String text) {
        Object o = parse(text, true);
        if (!(o instanceof Map)) throw new IllegalArgumentException("JSON root is not an object");
        return (Map<String, Object>) o;
    }

    private IllegalArgumentException err(String msg) {
        return new IllegalArgumentException("JSON " + msg + " at offset " + i);
    }

    private void ws() {
        while (i < s.length() && Character.isWhitespace(s.charAt(i))) i++;
    }

    private Object value() {
        if (i >= s.length()) throw err("unexpected end");
        char c = s.charAt(i);
        switch (c) {
            case '{': return object();
            case '[': return array();
            case '"': return string();
            case 't': lit("true"); return Boolean.TRUE;
            case 'f': lit("false"); return Boolean.FALSE;
            case 'n': lit("null"); return null;
            default: return number();
        }
    }

    private void lit(String w) {
        if (!s.startsWith(w, i)) throw err("unexpected token");
        i += w.length();
    }

    private Map<String, Object> object() {
        if (++depth > MAX_DEPTH) throw err("nesting too deep");
        try {
            Map<String, Object> m = new LinkedHashMap<>();
            i++;
            ws();
            if (peek() == '}') { i++; return m; }
            while (true) {
                ws();
                if (peek() != '"') throw err("expected key");
                String k = string();
                ws();
                if (peek() != ':') throw err("expected ':'");
                i++;
                ws();
                if (rejectDuplicates && m.containsKey(k)) throw err("duplicate key '" + k + "'");
                m.put(k, value());
                ws();
                char c = peek();
                i++;
                if (c == '}') return m;
                if (c != ',') throw err("expected ',' or '}'");
            }
        } finally {
            depth--;
        }
    }

    private List<Object> array() {
        if (++depth > MAX_DEPTH) throw err("nesting too deep");
        try {
            List<Object> l = new ArrayList<>();
            i++;
            ws();
            if (peek() == ']') { i++; return l; }
            while (true) {
                ws();
                l.add(value());
                ws();
                char c = peek();
                i++;
                if (c == ']') return l;
                if (c != ',') throw err("expected ',' or ']'");
            }
        } finally {
            depth--;
        }
    }

    private char peek() {
        if (i >= s.length()) throw err("unexpected end");
        return s.charAt(i);
    }

    private String string() {
        StringBuilder b = new StringBuilder();
        i++;
        while (true) {
            char c = peek();
            i++;
            if (c == '"') return b.toString();
            if (c != '\\') { b.append(c); continue; }
            char e = peek();
            i++;
            switch (e) {
                case '"': b.append('"'); break;
                case '\\': b.append('\\'); break;
                case '/': b.append('/'); break;
                case 'b': b.append('\b'); break;
                case 'f': b.append('\f'); break;
                case 'n': b.append('\n'); break;
                case 'r': b.append('\r'); break;
                case 't': b.append('\t'); break;
                case 'u':
                    if (i + 4 > s.length()) throw err("bad unicode escape");
                    String hex4 = s.substring(i, i + 4);
                    for (int h = 0; h < 4; h++) {
                        char hc = hex4.charAt(h);
                        if (!((hc >= '0' && hc <= '9') || (hc >= 'a' && hc <= 'f') || (hc >= 'A' && hc <= 'F')))
                            throw err("bad unicode escape");
                    }
                    b.append((char) Integer.parseInt(hex4, 16));
                    i += 4;
                    break;
                default: throw err("bad escape");
            }
        }
    }

    private Object number() {
        int start = i;
        boolean frac = false;
        while (i < s.length()) {
            char c = s.charAt(i);
            if ((c >= '0' && c <= '9') || c == '-' || c == '+') { i++; }
            else if (c == '.' || c == 'e' || c == 'E') { frac = true; i++; }
            else break;
        }
        String n = s.substring(start, i);
        if (n.isEmpty()) throw err("unexpected character");
        try {
            return frac ? (Object) Double.parseDouble(n) : (Object) Long.parseLong(n);
        } catch (NumberFormatException ex) {
            return Double.parseDouble(n);
        }
    }

    // ---------------------------------------------------------------- writer

    public static String write(Object v) {
        StringBuilder b = new StringBuilder();
        write(b, v, 0);
        b.append('\n');
        return b.toString();
    }

    private static void write(StringBuilder b, Object v, int ind) {
        if (v == null) b.append("null");
        else if (v instanceof String) quote(b, (String) v);
        else if (v instanceof Number || v instanceof Boolean) b.append(v);
        else if (v instanceof Map) {
            Map<?, ?> m = (Map<?, ?>) v;
            if (m.isEmpty()) { b.append("{}"); return; }
            b.append("{\n");
            int n = 0;
            for (Map.Entry<?, ?> e : m.entrySet()) {
                pad(b, ind + 1);
                quote(b, String.valueOf(e.getKey()));
                b.append(": ");
                write(b, e.getValue(), ind + 1);
                if (++n < m.size()) b.append(',');
                b.append('\n');
            }
            pad(b, ind);
            b.append('}');
        } else if (v instanceof List) {
            List<?> l = (List<?>) v;
            if (l.isEmpty()) { b.append("[]"); return; }
            b.append("[\n");
            for (int k = 0; k < l.size(); k++) {
                pad(b, ind + 1);
                write(b, l.get(k), ind + 1);
                if (k + 1 < l.size()) b.append(',');
                b.append('\n');
            }
            pad(b, ind);
            b.append(']');
        } else quote(b, v.toString());
    }

    private static void pad(StringBuilder b, int ind) {
        for (int k = 0; k < ind; k++) b.append("  ");
    }

    private static void quote(StringBuilder b, String s) {
        b.append('"');
        for (int k = 0; k < s.length(); k++) {
            char c = s.charAt(k);
            switch (c) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                default:
                    if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
                    else b.append(c);
            }
        }
        b.append('"');
    }
}
