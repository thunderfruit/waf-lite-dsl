package waflite.engine;

/**
 * One rule match on one event (RF-06). This is the contract between the
 * engine and report/eval.
 */
public record Alert(String ruleId, long lineNumber, String field, String message, int score) {
}
