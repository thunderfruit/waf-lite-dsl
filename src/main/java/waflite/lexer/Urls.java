package waflite.lexer;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

/** URL helpers shared by the log readers and the engine. */
public final class Urls {
    private Urls() {
    }

    /** Percent-decodes (UTF-8) and turns '+' into a space. A malformed escape is kept as written. */
    public static String decode(String s) {
        if (s.indexOf('%') < 0 && s.indexOf('+') < 0) {
            return s;
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '+') {
                out.write(' ');
            } else if (c == '%' && i + 2 <= s.length() - 1 && hex(s.charAt(i + 1)) >= 0 && hex(s.charAt(i + 2)) >= 0) {
                out.write(hex(s.charAt(i + 1)) * 16 + hex(s.charAt(i + 2)));
                i += 2;
            } else {
                byte[] b = String.valueOf(c).getBytes(StandardCharsets.UTF_8);
                out.write(b, 0, b.length);
            }
        }
        return out.toString(StandardCharsets.UTF_8);
    }

    /** Maximum decoding passes; three covers double and triple encoding without looping on hostile input. */
    static final int MAX_PASSES = 3;

    /** Decodes repeatedly until the text stops changing (at most {@link #MAX_PASSES}), to undo double encoding. */
    public static String decodeAll(String s) {
        String current = s;
        for (int i = 0; i < MAX_PASSES; i++) {
            String next = decode(current);
            if (next.equals(current)) {
                break;
            }
            current = next;
        }
        return current;
    }

    private static int hex(char c) {
        return Character.digit(c, 16);
    }

    /** Parses {@code a=1&b=2} into decoded name/value pairs; the first occurrence of a name wins. */
    public static Map<String, String> parseParams(String query) {
        Map<String, String> params = new LinkedHashMap<>();
        if (query == null || query.isEmpty()) {
            return params;
        }
        for (String pair : query.split("&")) {
            if (pair.isEmpty()) {
                continue;
            }
            int eq = pair.indexOf('=');
            String name = decodeAll(eq < 0 ? pair : pair.substring(0, eq));
            String value = eq < 0 ? "" : decodeAll(pair.substring(eq + 1));
            params.putIfAbsent(name, value);
        }
        return params;
    }

    /** The decoded path of a request target, without query or fragment (CSIC sends absolute URLs; the reader already drops the origin). */
    public static String pathOf(String target) {
        int end = target.length();
        for (char c : new char[] {'?', '#'}) {
            int i = target.indexOf(c);
            if (i >= 0 && i < end) {
                end = i;
            }
        }
        return decodeAll(target.substring(0, end));
    }

    /** The part of a request target after '?', without a fragment; empty if there is none. */
    public static String queryOf(String target) {
        int q = target.indexOf('?');
        if (q < 0) {
            return "";
        }
        String query = target.substring(q + 1);
        int hash = query.indexOf('#');
        return hash < 0 ? query : query.substring(0, hash);
    }
}
