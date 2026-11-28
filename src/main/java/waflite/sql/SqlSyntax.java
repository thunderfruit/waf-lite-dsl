package waflite.sql;

import java.util.ArrayList;
import java.util.List;
import java_cup.runtime.Scanner;
import java_cup.runtime.Symbol;

/** Runs the generated SQL lexer and parser over a text and keeps the token offsets. */
public final class SqlSyntax {

    /** One token with its character offsets; {@code end} is exclusive. */
    public record Span(int type, int start, int end) {
    }

    /** Result of analyzing a text: whether it is a valid query in the subset, and its tokens. */
    public record Analysis(boolean valid, List<Span> tokens, String error) {
    }

    private SqlSyntax() {
    }

    /** Lexes the whole text without parsing; illegal characters come back as {@code error} tokens. */
    public static List<Span> lex(String text) {
        SqlLexer lexer = new SqlLexer(new java.io.StringReader(text));
        List<Span> tokens = new ArrayList<>();
        try {
            for (Symbol s = lexer.next_token(); s.sym != SqlSym.EOF; s = lexer.next_token()) {
                tokens.add(new Span(s.sym, s.left, s.right));
            }
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
        return tokens;
    }

    public static Analysis analyze(String text) {
        SqlLexer lexer = new SqlLexer(new java.io.StringReader(text));
        List<Span> tokens = new ArrayList<>();
        Scanner recording = () -> {
            Symbol s = lexer.next_token();
            if (s.sym != SqlSym.EOF) {
                tokens.add(new Span(s.sym, s.left, s.right));
            }
            return s;
        };
        SqlParser parser = new SqlParser(recording);
        try {
            parser.parse();
        } catch (Exception | Error e) {
            return new Analysis(false, tokens, lexer.lexicalError != null ? lexer.lexicalError : "syntax error");
        }
        if (parser.failed || lexer.lexicalError != null) {
            return new Analysis(false, tokens, lexer.lexicalError != null ? lexer.lexicalError : "syntax error");
        }
        return new Analysis(true, tokens, null);
    }
}
