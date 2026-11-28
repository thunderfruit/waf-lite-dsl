package waflite.report;

import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import waflite.ast.Diagnostic;
import waflite.engine.Alert;
import waflite.engine.EventResult;
import waflite.engine.Verdict;

/** Plain-text report of the alerts and a summary (RF-10). */
public final class Report {
    private Report() {
    }

    public static String format(List<EventResult> results, List<Diagnostic> malformed) {
        StringBuilder sb = new StringBuilder();
        Map<String, Integer> perRule = new TreeMap<>();
        int alerted = 0;
        int blocked = 0;
        for (EventResult r : results) {
            if (r.alerts().isEmpty()) {
                continue;
            }
            if (r.verdict() == Verdict.ALERT) {
                alerted++;
            } else if (r.verdict() == Verdict.BLOCK) {
                blocked++;
            }
            sb.append(String.format("line %d [%s] score %d  %s %s%n", r.event().lineNumber(), r.verdict(), r.score(),
                    r.event().method(), r.event().uri()));
            for (Alert a : r.alerts()) {
                sb.append(String.format("    rule %s  field %s  score %d  %s%n", a.ruleId(), a.field(), a.score(),
                        a.message()));
                perRule.merge(a.ruleId(), 1, Integer::sum);
            }
        }
        for (Diagnostic d : malformed) {
            sb.append("malformed input at line ").append(d).append('\n');
        }
        sb.append("--- summary ---\n");
        sb.append("events analyzed: ").append(results.size()).append('\n');
        sb.append("malformed lines or requests: ").append(malformed.size()).append('\n');
        sb.append("events with verdict ALERT: ").append(alerted).append('\n');
        sb.append("events with verdict BLOCK: ").append(blocked).append('\n');
        sb.append("alerts per rule:");
        if (perRule.isEmpty()) {
            sb.append(" none");
        }
        perRule.forEach((k, v) -> sb.append(" ").append(k).append("=").append(v));
        sb.append('\n');
        return sb.toString();
    }
}
