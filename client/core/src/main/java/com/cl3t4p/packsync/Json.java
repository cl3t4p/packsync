package com.cl3t4p.packsync;

import java.io.IOException;
import java.io.StringReader;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import com.cl3t4p.packsync.json.JsonReader;
import com.cl3t4p.packsync.json.JsonToken;
import com.cl3t4p.packsync.json.Strictness;

/** JSON to maps and lists (objects keep key order) with Gson's strict reader, and back. */
public final class Json {
    /** Far more than any real file needs, and too little to overflow the stack. */
    private static final int MAX_DEPTH = 64;

    private Json() {}

    /** Throws IllegalArgumentException if the text isn't valid JSON. */
    public static Object parse(String text) {
        try (JsonReader r = new JsonReader(new StringReader(text))) {
            r.setStrictness(Strictness.STRICT);
            r.setNestingLimit(MAX_DEPTH);
            Object v = value(r);
            if (r.peek() != JsonToken.END_DOCUMENT) throw new IllegalArgumentException("JSON has trailing data");
            return v;
        } catch (IOException | IllegalStateException e) {
            throw new IllegalArgumentException("not valid JSON: " + e.getMessage(), e);
        }
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> parseObject(String text) {
        Object o = parse(text);
        if (!(o instanceof Map)) throw new IllegalArgumentException("JSON root is not an object");
        return (Map<String, Object>) o;
    }

    /** Parses a JSON object strictly, rejecting duplicate object keys at any nesting depth. */
    public static Map<String, Object> parseObjectStrict(String text) {
        return parseObject(text);
    }

    private static Object value(JsonReader r) throws IOException {
        switch (r.peek()) {
            case BEGIN_OBJECT: {
                Map<String, Object> m = new LinkedHashMap<>();
                r.beginObject();
                while (r.hasNext()) {
                    String k = r.nextName();
                    if (m.containsKey(k)) throw new IllegalArgumentException("JSON has duplicate key \"" + k + "\"");
                    m.put(k, value(r));
                }
                r.endObject();
                return m;
            }
            case BEGIN_ARRAY: {
                List<Object> l = new ArrayList<>();
                r.beginArray();
                while (r.hasNext()) l.add(value(r));
                r.endArray();
                return l;
            }
            case STRING: return r.nextString();
            case BOOLEAN: return r.nextBoolean();
            case NULL: r.nextNull(); return null;
            case NUMBER: {
                String n = r.nextString();
                try {
                    return Long.parseLong(n);
                } catch (NumberFormatException e) {
                    if (n.indexOf('.') < 0 && n.indexOf('e') < 0 && n.indexOf('E') < 0) {
                        return new BigInteger(n);
                    }
                    return new BigDecimal(n);
                }
            }
            default: throw new IllegalArgumentException("JSON ends unexpectedly");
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
        else if ((v instanceof Double d && !Double.isFinite(d))
                || (v instanceof Float f && !Float.isFinite(f))) {
            throw new IllegalArgumentException("JSON numbers must be finite");
        } else if (v instanceof BigDecimal decimal && decimal.scale() == 0) {
            // Keep decimal values distinct from integer-only manifest fields on reparse.
            b.append(decimal).append(".0");
        } else if (v instanceof Number || v instanceof Boolean) b.append(v);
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
