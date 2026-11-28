package waflite.ast;

/** A port number as written in the rule (range is checked by the semantic pass). */
public record Port(long value, int line, int column) {
}
