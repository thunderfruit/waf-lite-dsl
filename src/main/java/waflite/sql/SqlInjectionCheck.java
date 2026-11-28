package waflite.sql;

import java.util.List;

/**
 * Grammar-based injection check (RF-09, ADR-04, after Su and Wassermann, 2006).
 *
 * <p>The value is placed in query templates (numeric, single-quoted, double-quoted and parenthesized contexts). Each query that parses is
 * inspected: the value is confined if its characters fall inside exactly one token; otherwise it changed the query
 * structure. The WAF does not know the real queries, so the templates are an approximation.
 */
public final class SqlInjectionCheck {

    /**
     * @param benignIfParsed whether a parse in this context counts as evidence that the value is benign. The
     *                       double-quote context does not: it can only add attacks, so a lone quote or O'Brien
     *                       stays SUSPICIOUS instead of becoming BENIGN.
     */
    private record Template(String prefix, String suffix, boolean benignIfParsed) {
    }

    private static final List<Template> TEMPLATES = List.of(
            new Template("SELECT * FROM t WHERE id = ", "", true),
            new Template("SELECT * FROM t WHERE name = '", "'", true),
            new Template("SELECT * FROM t WHERE name = \"", "\"", false),
            new Template("SELECT * FROM t WHERE (id = ", ")", true));

    private final boolean useFingerprint;

    public SqlInjectionCheck() {
        this(false);
    }

    /** @param useFingerprint if true, a known token fingerprint is reported as ATTACK without running the parser */
    public SqlInjectionCheck(boolean useFingerprint) {
        this.useFingerprint = useFingerprint;
    }

    /**
     * A verdict with the query that explains it, for the web interface: the template filled with the value, and where
     * the value sits in it ({@code [start, end)}). The query is null when no template parsed or the fingerprint decided.
     */
    public record Explanation(SqlVerdict verdict, String query, int start, int end) {
    }

    public SqlVerdict check(String value) {
        return explain(value).verdict();
    }

    public Explanation explain(String value) {
        if (value == null || value.isBlank()) {
            return new Explanation(SqlVerdict.BENIGN, null, 0, 0);
        }
        if (useFingerprint && SqlFingerprint.matches(value)) {
            return new Explanation(SqlVerdict.ATTACK, null, 0, 0);
        }
        boolean anyParsed = false;
        Explanation firstParsed = null;
        for (Template t : TEMPLATES) {
            String query = t.prefix() + value + t.suffix();
            SqlSyntax.Analysis a = SqlSyntax.analyze(query);
            if (!a.valid()) {
                continue;
            }
            anyParsed |= t.benignIfParsed();
            int start = t.prefix().length();
            int end = start + value.length();
            if (firstParsed == null && t.benignIfParsed()) {
                firstParsed = new Explanation(SqlVerdict.BENIGN, query, start, end);
            }
            if (!confined(a.tokens(), query, start, end, value)) {
                return new Explanation(SqlVerdict.ATTACK, query, start, end);
            }
        }
        return anyParsed ? firstParsed : new Explanation(SqlVerdict.SUSPICIOUS, null, 0, 0);
    }

    /** Token types that can make up a plain value: numbers, names (t.col) and arithmetic such as dates (2026-11-02). */
    private static final java.util.Set<Integer> VALUE_LIKE = java.util.Set.of(
            SqlSym.NUMBER, SqlSym.IDENT, SqlSym.DOT, SqlSym.PLUS, SqlSym.MINUS, SqlSym.STAR, SqlSym.SLASH);

    /**
     * True if the (trimmed) value stayed inside one token (a string literal), or is made only of value-like tokens
     * with nothing else (no keyword, comparison, comma, parenthesis, semicolon or comment) between them.
     */
    private static boolean confined(List<SqlSyntax.Span> tokens, String query, int start, int end, String value) {
        int s = start + (value.length() - value.stripLeading().length());
        int e = end - (value.length() - value.stripTrailing().length());
        List<SqlSyntax.Span> inside = tokens.stream().filter(t -> t.start() < e && t.end() > s).toList();
        if (inside.isEmpty()) {
            return false;
        }
        if (inside.size() == 1 && inside.get(0).type() == SqlSym.STRING) {
            return inside.get(0).start() <= s && e <= inside.get(0).end();
        }
        if (inside.get(0).start() != s || inside.get(inside.size() - 1).end() != e) {
            return false;
        }
        for (int i = 0; i < inside.size(); i++) {
            if (!VALUE_LIKE.contains(inside.get(i).type())) {
                return false;
            }
            if (i > 0 && !query.substring(inside.get(i - 1).end(), inside.get(i).start()).isBlank()) {
                return false; // a comment sits between two tokens
            }
        }
        return true;
    }
}
