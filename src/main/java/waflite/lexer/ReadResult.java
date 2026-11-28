package waflite.lexer;

import java.util.List;
import waflite.ast.Diagnostic;

/** Events read from a log or request file, plus the lines or requests that were malformed (reported, not fatal). */
public record ReadResult(List<HttpEvent> events, List<Diagnostic> malformed) {
}
