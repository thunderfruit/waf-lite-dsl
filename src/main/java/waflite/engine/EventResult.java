package waflite.engine;

import java.util.List;
import waflite.lexer.HttpEvent;

/** Everything the engine decided about one event. */
public record EventResult(HttpEvent event, List<Alert> alerts, int score, Verdict verdict) {
}
