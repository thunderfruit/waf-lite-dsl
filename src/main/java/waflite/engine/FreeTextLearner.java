package waflite.engine;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import waflite.lexer.HttpEvent;
import waflite.sql.SqlInjectionCheck;
import waflite.sql.SqlVerdict;

/**
 * Learns which parameters carry free text (names, addresses) from normal traffic.
 *
 * <p>A parameter is free text when the SQL check itself flags some of its normal values as SUSPICIOUS (for example
 * {@code O'Brien}): those values would raise false alarms, so the parameter is better ignored when only SUSPICIOUS.
 * The training traffic must be clean; an attack inside it would teach the system to ignore that parameter.
 */
public final class FreeTextLearner {

    /** A parameter needs at least this many suspicious normal values... */
    static final int MIN_SUSPICIOUS = 3;
    /** ...and at least this share of its values (0.1 %), so one stray value among thousands does not count. */
    static final double MIN_RATE = 0.001;

    private FreeTextLearner() {
    }

    public static Set<String> learn(List<HttpEvent> normalEvents, SqlInjectionCheck sql) {
        Map<String, int[]> counts = new HashMap<>(); // name -> {values seen, suspicious values}
        for (HttpEvent e : normalEvents) {
            for (Map.Entry<String, String> p : e.params().entrySet()) {
                int[] c = counts.computeIfAbsent(p.getKey(), k -> new int[2]);
                c[0]++;
                if (sql.check(p.getValue()) == SqlVerdict.SUSPICIOUS) {
                    c[1]++;
                }
            }
        }
        Set<String> free = new TreeSet<>();
        counts.forEach((name, c) -> {
            if (c[1] >= MIN_SUSPICIOUS && (double) c[1] / c[0] >= MIN_RATE) {
                free.add(name);
            }
        });
        return free;
    }
}
