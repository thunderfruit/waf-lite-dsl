package waflite.lexer;

/** One token from the HTTP log lexer. Positions are 1-based. */
public record Token(String type, String text, int line, int column) {
}
