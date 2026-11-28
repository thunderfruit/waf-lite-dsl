package waflite.eval;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeSet;
import java.util.function.Predicate;
import waflite.lexer.HttpEvent;

/** Runs detectors over labeled requests and writes the results as CSV (RF-11, RNF-06). */
public final class Evaluator {

    /** One request and its ground truth: {@code "benign"} or an attack type such as {@code "sqli_union"}. */
    public record Labeled(HttpEvent event, String label) {
        boolean attack() {
            return !label.equals("benign");
        }
    }

    /** One CSV row; {@code seconds} is the only non-deterministic field and is left out on request. */
    public record Row(String method, String attackType, Metrics metrics, double seconds, int requests) {
    }

    private Evaluator() {
    }

    /**
     * Evaluates every detector. For each one there is an "all" row and one row per attack type (that type's
     * requests as positives, all benign requests as negatives). A request is positive when the detector says so.
     */
    public static List<Row> evaluate(List<Labeled> data, Map<String, Predicate<HttpEvent>> detectors) {
        List<Row> rows = new ArrayList<>();
        TreeSet<String> types = new TreeSet<>();
        data.stream().filter(Labeled::attack).forEach(l -> types.add(l.label()));
        for (Map.Entry<String, Predicate<HttpEvent>> d : detectors.entrySet()) {
            long start = System.nanoTime();
            boolean[] flagged = new boolean[data.size()];
            for (int i = 0; i < flagged.length; i++) {
                flagged[i] = d.getValue().test(data.get(i).event());
            }
            double seconds = (System.nanoTime() - start) / 1e9;
            rows.add(new Row(d.getKey(), "all", count(data, flagged, null), seconds, data.size()));
            for (String t : types) {
                rows.add(new Row(d.getKey(), t, count(data, flagged, t), seconds, data.size()));
            }
        }
        return rows;
    }

    private static Metrics count(List<Labeled> data, boolean[] flagged, String type) {
        int tp = 0;
        int fp = 0;
        int tn = 0;
        int fn = 0;
        for (int i = 0; i < data.size(); i++) {
            Labeled l = data.get(i);
            if (l.attack() && type != null && !l.label().equals(type)) {
                continue; // another attack type: not part of this row
            }
            if (l.attack()) {
                if (flagged[i]) { tp++; } else { fn++; }
            } else {
                if (flagged[i]) { fp++; } else { tn++; }
            }
        }
        return new Metrics(tp, fp, tn, fn);
    }

    public static String toCsv(List<Row> rows, boolean withTiming) {
        StringBuilder sb = new StringBuilder("method,attack_type,tp,fp,tn,fn,tpr,fpr,precision,f1");
        sb.append(withTiming ? ",seconds,requests_per_second\n" : "\n");
        for (Row r : rows) {
            Metrics m = r.metrics();
            sb.append(String.format(Locale.ROOT, "%s,%s,%d,%d,%d,%d,%.4f,%.4f,%.4f,%.4f", r.method(), r.attackType(),
                    m.tp(), m.fp(), m.tn(), m.fn(), m.tpr(), m.fpr(), m.precision(), m.f1()));
            if (withTiming) {
                sb.append(String.format(Locale.ROOT, ",%.4f,%.0f", r.seconds(),
                        r.seconds() == 0 ? 0 : r.requests() / r.seconds()));
            }
            sb.append('\n');
        }
        return sb.toString();
    }
}
