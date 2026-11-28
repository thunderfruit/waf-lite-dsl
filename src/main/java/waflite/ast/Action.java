package waflite.ast;

/** What a matching rule does: {@code alert} adds its score, {@code log} only records, {@code block} forces BLOCK. */
public enum Action {
    ALERT, LOG, BLOCK
}
