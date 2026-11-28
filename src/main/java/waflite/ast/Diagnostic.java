package waflite.ast;

/** An error found while lexing, parsing or checking a rule file. Positions are 1-based. */
public record Diagnostic(int line, int column, String message) {
    @Override
    public String toString() {
        return line + ":" + column + ": " + message;
    }
}
