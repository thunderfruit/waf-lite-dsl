package waflite.sql;

import java.util.List;
import java.util.regex.Pattern;

/**
 * Fast second layer (RF-09b): lexes the value alone and checks the token-class string against known attack shapes,
 * without the parser. Idea from libinjection; the list here is small and hand-made.
 */
public final class SqlFingerprint {

    // Letters: U union, S select, o and/or, n number, s string, i identifier, = comparison, ; semicolon, D drop.
    private static final List<Pattern> KNOWN = List.of(
            Pattern.compile(".*US.*"),          // UNION ... SELECT
            Pattern.compile(".*o[nsi]=[nsi].*"), // tautology: or 1=1
            Pattern.compile(".*;[SDU].*"));      // stacked query

    private SqlFingerprint() {
    }

    public static boolean matches(String value) {
        // Lex as is and as if a quote opened before the value (the classic string-context break-out).
        return KNOWN.stream().anyMatch(p -> p.matcher(letters(value)).matches()
                || p.matcher(letters("'" + value)).matches());
    }

    static String letters(String text) {
        StringBuilder sb = new StringBuilder();
        for (SqlSyntax.Span s : SqlSyntax.lex(text)) {
            sb.append(switch (s.type()) {
                case SqlSym.UNION -> 'U';
                case SqlSym.SELECT -> 'S';
                case SqlSym.AND, SqlSym.OR -> 'o';
                case SqlSym.NUMBER -> 'n';
                case SqlSym.STRING -> 's';
                case SqlSym.IDENT -> 'i';
                case SqlSym.EQ -> '=';
                case SqlSym.SEMI -> ';';
                case SqlSym.DROP -> 'D';
                default -> '?';
            });
        }
        return sb.toString();
    }
}
