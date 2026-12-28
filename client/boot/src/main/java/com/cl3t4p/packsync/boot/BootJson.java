package com.cl3t4p.packsync.boot;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Minimal, strict RFC 8259 JSON parser & writer for the immutable bootstrapper (zero dependencies).
 * Rejects duplicate object keys, trailing tokens, unescaped control chars, and excessive nesting.
 */
final class BootJson {
    private static final int MAX_DEPTH = 64;

    private final String s;
    private int pos;

    private BootJson(String s) {
        this.s = s;
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> parseObjectStrict(String text) {
        if (text == null) throw new IllegalArgumentException("null JSON");
        BootJson p = new BootJson(text);
        p.skipWs();
        Object v = p.parseValue(0);
        p.skipWs();
        if (p.pos != p.s.length()) {
            throw new IllegalArgumentException("trailing data at position " + p.pos);
        }
        if (!(v instanceof Map<?, ?>)) {
            throw new IllegalArgumentException("JSON root is not an object");
        }
        return (Map<String, Object>) v;
    }

    private Object parseValue(int depth) {
        if (depth > MAX_DEPTH) throw new IllegalArgumentException("JSON nesting exceeds " + MAX_DEPTH);
        skipWs();
        if (pos >= s.length()) throw new IllegalArgumentException("unexpected end of JSON");
        char c = s.charAt(pos);
        return switch (c) {
            case '{' -> parseObject(depth + 1);
            case '[' -> parseArray(depth + 1);
            case '"' -> parseString();
            case 't' -> parseLiteral("true", Boolean.TRUE);
            case 'f' -> parseLiteral("false", Boolean.FALSE);
            case 'n' -> parseLiteral("null", null);
            default -> {
                if (c == '-' || (c >= '0' && c <= '9')) yield parseNumber();
                throw new IllegalArgumentException("unexpected character '" + c + "' at " + pos);
            }
        };
    }

    private Map<String, Object> parseObject(int depth) {
        pos++; // '{'
        Map<String, Object> map = new LinkedHashMap<>();
        skipWs();
        if (pos < s.length() && s.charAt(pos) == '}') {
            pos++;
            return map;
        }
        while (true) {
            skipWs();
            if (pos >= s.length() || s.charAt(pos) != '"') {
                throw new IllegalArgumentException("expected string key at " + pos);
            }
            String key = parseString();
            if (map.containsKey(key)) {
                throw new IllegalArgumentException("duplicate JSON key \"" + key + "\"");
            }
            skipWs();
            expect(':');
            Object val = parseValue(depth);
            map.put(key, val);
            skipWs();
            if (pos >= s.length()) throw new IllegalArgumentException("unterminated object");
            char c = s.charAt(pos);
            if (c == '}') {
                pos++;
                return map;
            }
            if (c != ',') throw new IllegalArgumentException("expected ',' or '}' at " + pos);
            pos++;
        }
    }

    private List<Object> parseArray(int depth) {
        pos++; // '['
        List<Object> list = new ArrayList<>();
        skipWs();
        if (pos < s.length() && s.charAt(pos) == ']') {
            pos++;
            return list;
        }
        while (true) {
            list.add(parseValue(depth));
            skipWs();
            if (pos >= s.length()) throw new IllegalArgumentException("unterminated array");
            char c = s.charAt(pos);
            if (c == ']') {
                pos++;
                return list;
            }
            if (c != ',') throw new IllegalArgumentException("expected ',' or ']' at " + pos);
            pos++;
        }
    }

    private String parseString() {
        expect('"');
        StringBuilder sb = new StringBuilder();
        while (pos < s.length()) {
            char c = s.charAt(pos++);
            if (c == '"') return sb.toString();
            if (c < 0x20) throw new IllegalArgumentException("unescaped control character in string");
            if (c == '\\') {
                if (pos >= s.length()) throw new IllegalArgumentException("unterminated escape");
                char e = s.charAt(pos++);
                switch (e) {
                    case '"', '\\', '/' -> sb.append(e);
                    case 'b' -> sb.append('\b');
                    case 'f' -> sb.append('\f');
                    case 'n' -> sb.append('\n');
                    case 'r' -> sb.append('\r');
                    case 't' -> sb.append('\t');
                    case 'u' -> {
                        if (pos + 4 > s.length()) throw new IllegalArgumentException("incomplete \\u escape");
                        String hex = s.substring(pos, pos + 4);
                        pos += 4;
                        try {
                            sb.append((char) Integer.parseInt(hex, 16));
                        } catch (NumberFormatException ex) {
                            throw new IllegalArgumentException("invalid \\u escape: " + hex);
                        }
                    }
                    default -> throw new IllegalArgumentException("invalid escape \\" + e);
                }
            } else {
                sb.append(c);
            }
        }
        throw new IllegalArgumentException("unterminated string");
    }

    private Object parseLiteral(String lit, Object val) {
        if (!s.startsWith(lit, pos)) {
            throw new IllegalArgumentException("invalid literal at " + pos);
        }
        pos += lit.length();
        return val;
    }

    private Number parseNumber() {
        int start = pos;
        if (s.charAt(pos) == '-') pos++;
        if (pos >= s.length()) throw new IllegalArgumentException("invalid number");
        if (s.charAt(pos) == '0') {
            pos++;
            if (pos < s.length() && s.charAt(pos) >= '0' && s.charAt(pos) <= '9') {
                throw new IllegalArgumentException("leading zero in number");
            }
        } else if (s.charAt(pos) >= '1' && s.charAt(pos) <= '9') {
            while (pos < s.length() && s.charAt(pos) >= '0' && s.charAt(pos) <= '9') pos++;
        } else {
            throw new IllegalArgumentException("invalid number at " + pos);
        }
        boolean isFloat = false;
        if (pos < s.length() && s.charAt(pos) == '.') {
            isFloat = true;
            pos++;
            if (pos >= s.length() || s.charAt(pos) < '0' || s.charAt(pos) > '9') {
                throw new IllegalArgumentException("invalid fraction at " + pos);
            }
            while (pos < s.length() && s.charAt(pos) >= '0' && s.charAt(pos) <= '9') pos++;
        }
        if (pos < s.length() && (s.charAt(pos) == 'e' || s.charAt(pos) == 'E')) {
            isFloat = true;
            pos++;
            if (pos < s.length() && (s.charAt(pos) == '+' || s.charAt(pos) == '-')) pos++;
            if (pos >= s.length() || s.charAt(pos) < '0' || s.charAt(pos) > '9') {
                throw new IllegalArgumentException("invalid exponent at " + pos);
            }
            while (pos < s.length() && s.charAt(pos) >= '0' && s.charAt(pos) <= '9') pos++;
        }
        String num = s.substring(start, pos);
        if (!isFloat) {
            try {
                return Long.parseLong(num);
            } catch (NumberFormatException e) {
                return new BigInteger(num);
            }
        }
        return new BigDecimal(num);
    }

    private void expect(char expected) {
        if (pos >= s.length() || s.charAt(pos) != expected) {
            throw new IllegalArgumentException("expected '" + expected + "' at " + pos);
        }
        pos++;
    }

    private void skipWs() {
        while (pos < s.length()) {
            char c = s.charAt(pos);
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') pos++;
            else break;
        }
    }

    static String write(Object v) {
        StringBuilder b = new StringBuilder();
        writeVal(b, v, 0);
        b.append('\n');
        return b.toString();
    }

    private static void writeVal(StringBuilder b, Object v, int ind) {
        if (v == null) b.append("null");
        else if (v instanceof String str) quote(b, str);
        else if (v instanceof Number || v instanceof Boolean) b.append(v);
        else if (v instanceof Map<?, ?> m) {
            if (m.isEmpty()) { b.append("{}"); return; }
            b.append("{\n");
            int n = 0;
            for (Map.Entry<?, ?> e : m.entrySet()) {
                pad(b, ind + 1);
                quote(b, String.valueOf(e.getKey()));
                b.append(": ");
                writeVal(b, e.getValue(), ind + 1);
                if (++n < m.size()) b.append(',');
                b.append('\n');
            }
            pad(b, ind);
            b.append('}');
        } else if (v instanceof List<?> l) {
            if (l.isEmpty()) { b.append("[]"); return; }
            b.append("[\n");
            for (int i = 0; i < l.size(); i++) {
                pad(b, ind + 1);
                writeVal(b, l.get(i), ind + 1);
                if (i + 1 < l.size()) b.append(',');
                b.append('\n');
            }
            pad(b, ind);
            b.append(']');
        } else {
            quote(b, String.valueOf(v));
        }
    }

    private static void pad(StringBuilder b, int ind) {
        for (int i = 0; i < ind; i++) b.append("  ");
    }

    private static void quote(StringBuilder b, String s) {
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
