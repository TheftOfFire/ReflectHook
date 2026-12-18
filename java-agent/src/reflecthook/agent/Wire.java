package reflecthook.agent;

/**
 * Minimal hand-rolled JSON writer for exactly the {@code HookToEngine}
 * message shapes this agent sends -- not a general JSON library on
 * purpose. This code (and everything it's called from) must be visible
 * to the bootstrap classloader (see {@link ReflectHookAgent}'s own doc), so
 * it deliberately has zero external dependencies rather than pulling in
 * a real JSON library.
 *
 * <p>Must match {@code crates/shared/src/lib.rs}'s serde-derived wire
 * format exactly: externally-tagged enums ({@code {"Variant":{...}}}),
 * unit enum variants as bare strings, {@code Vec<u8>} as a JSON array of
 * 0-255 integers (not base64 -- the Rust side has no
 * {@code serde_bytes} attribute on it).
 */
final class Wire {
    private Wire() {}

    /** Minimal recursive-descent JSON reader -- the counterpart to the
     * writer below, needed now that real interception requires actually
     * understanding {@code EngineToHook} messages instead of just
     * draining them (see {@code IpcClient}'s reader thread). Produces
     * {@code Map<String,Object>}/{@code List<Object>}/{@code String}/
     * {@code Long}/{@code Double}/{@code Boolean}/{@code null} -- just
     * enough to walk the specific shapes this agent needs, not a general
     * JSON library. */
    static Object parse(String json) {
        int[] pos = { 0 };
        Object value = parseValue(json, pos);
        skipWs(json, pos);
        return value;
    }

    private static Object parseValue(String s, int[] pos) {
        skipWs(s, pos);
        char c = s.charAt(pos[0]);
        if (c == '{') return parseObject(s, pos);
        if (c == '[') return parseArray(s, pos);
        if (c == '"') return parseString(s, pos);
        if (c == 't') { pos[0] += 4; return Boolean.TRUE; }
        if (c == 'f') { pos[0] += 5; return Boolean.FALSE; }
        if (c == 'n') { pos[0] += 4; return null; }
        return parseNumber(s, pos);
    }

    private static java.util.Map<String, Object> parseObject(String s, int[] pos) {
        java.util.Map<String, Object> map = new java.util.LinkedHashMap<>();
        pos[0]++; // '{'
        skipWs(s, pos);
        if (s.charAt(pos[0]) == '}') { pos[0]++; return map; }
        while (true) {
            skipWs(s, pos);
            String key = parseString(s, pos);
            skipWs(s, pos);
            pos[0]++; // ':'
            Object val = parseValue(s, pos);
            map.put(key, val);
            skipWs(s, pos);
            char c = s.charAt(pos[0]++);
            if (c == '}') break;
            // else ',' -- continue
        }
        return map;
    }

    private static java.util.List<Object> parseArray(String s, int[] pos) {
        java.util.List<Object> list = new java.util.ArrayList<>();
        pos[0]++; // '['
        skipWs(s, pos);
        if (s.charAt(pos[0]) == ']') { pos[0]++; return list; }
        while (true) {
            Object val = parseValue(s, pos);
            list.add(val);
            skipWs(s, pos);
            char c = s.charAt(pos[0]++);
            if (c == ']') break;
        }
        return list;
    }

    private static String parseString(String s, int[] pos) {
        pos[0]++; // opening '"'
        StringBuilder sb = new StringBuilder();
        while (true) {
            char c = s.charAt(pos[0]++);
            if (c == '"') break;
            if (c == '\\') {
                char esc = s.charAt(pos[0]++);
                switch (esc) {
                    case '"': sb.append('"'); break;
                    case '\\': sb.append('\\'); break;
                    case '/': sb.append('/'); break;
                    case 'n': sb.append('\n'); break;
                    case 'r': sb.append('\r'); break;
                    case 't': sb.append('\t'); break;
                    case 'b': sb.append('\b'); break;
                    case 'f': sb.append('\f'); break;
                    case 'u':
                        sb.append((char) Integer.parseInt(s.substring(pos[0], pos[0] + 4), 16));
                        pos[0] += 4;
                        break;
                    default: sb.append(esc);
                }
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    private static Object parseNumber(String s, int[] pos) {
        int start = pos[0];
        boolean isFloat = false;
        while (pos[0] < s.length()) {
            char c = s.charAt(pos[0]);
            if (c == '-' || c == '+' || (c >= '0' && c <= '9')) {
                pos[0]++;
            } else if (c == '.' || c == 'e' || c == 'E') {
                isFloat = true;
                pos[0]++;
            } else {
                break;
            }
        }
        String num = s.substring(start, pos[0]);
        return isFloat ? (Object) Double.parseDouble(num) : (Object) Long.parseLong(num);
    }

    private static void skipWs(String s, int[] pos) {
        while (pos[0] < s.length() && Character.isWhitespace(s.charAt(pos[0]))) pos[0]++;
    }

    @SuppressWarnings("unchecked")
    static java.util.Map<String, Object> asObj(Object o) {
        return (java.util.Map<String, Object>) o;
    }

    @SuppressWarnings("unchecked")
    static java.util.List<Object> asArr(Object o) {
        return (java.util.List<Object>) o;
    }

    static long asLong(Object o) {
        return ((Number) o).longValue();
    }

    static String escape(String s) {
        StringBuilder sb = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"':
                    sb.append("\\\"");
                    break;
                case '\\':
                    sb.append("\\\\");
                    break;
                case '\n':
                    sb.append("\\n");
                    break;
                case '\r':
                    sb.append("\\r");
                    break;
                case '\t':
                    sb.append("\\t");
                    break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        return sb.toString();
    }

    static String jstr(String s) {
        return s == null ? "null" : "\"" + escape(s) + "\"";
    }

    static String bytesToJsonArray(byte[] buf, int off, int len) {
        StringBuilder sb = new StringBuilder(len * 4 + 2);
        sb.append('[');
        for (int i = 0; i < len; i++) {
            if (i > 0) sb.append(',');
            sb.append(buf[off + i] & 0xFF);
        }
        sb.append(']');
        return sb.toString();
    }
}
