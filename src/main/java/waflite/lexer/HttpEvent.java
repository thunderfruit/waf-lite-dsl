package waflite.lexer;

import java.time.OffsetDateTime;
import java.util.Map;

/**
 * Typed event built from one access-log line (RF-05). This is the contract
 * between the log and request lexers and the detection engine.
 */
public record HttpEvent(
        long lineNumber,
        String clientIp,
        OffsetDateTime timestamp,
        String method,
        String uri,
        int status,
        long size,
        String userAgent,
        Map<String, String> params) {
}
