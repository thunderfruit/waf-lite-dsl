package waflite.ast;

/** One item inside the parentheses of a rule. Every node keeps its position (RNF-04). */
public sealed interface Option {

    String name();

    int line();

    int column();

    /** {@code name:"text"} */
    record StringOption(String name, String value, int line, int column) implements Option {
    }

    /** {@code name:123} */
    record NumberOption(String name, long value, int line, int column) implements Option {
    }

    /** {@code name} alone, for example {@code sqlcheck} */
    record FlagOption(String name, int line, int column) implements Option {
    }

    /** {@code field contains "text" [nocase]} */
    record Condition(String name, String operator, String value, boolean nocase, int line, int column)
            implements Option {
    }
}
