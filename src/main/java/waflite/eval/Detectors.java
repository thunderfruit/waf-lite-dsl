package waflite.eval;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;
import java.util.regex.Pattern;
import waflite.ast.Option;
import waflite.ast.Rule;
import waflite.ast.RuleFile;
import waflite.engine.DetectionEngine;
import waflite.engine.Verdict;
import waflite.lexer.HttpEvent;
import waflite.lexer.Urls;
import waflite.sql.SqlInjectionCheck;

/** The detectors compared in experiment E1: the baseline (a) and the three WAF-Lite configurations. */
public final class Detectors {

    /** Baseline (a): a keyword/regex blacklist over the decoded URI and all parameter values. */
    private static final Pattern BLACKLIST = Pattern.compile(
            "(?i)(union\\s+select|\\bor\\s+1\\s*=\\s*1|'\\s*or\\s*'|<script|onerror\\s*=|\\.\\./|drop\\s+table|--\\s)");

    private Detectors() {
    }

    public static Map<String, Predicate<HttpEvent>> all(RuleFile rules, DetectionEngine.Thresholds t) {
        return all(rules, t, waflite.engine.Learned.none());
    }

    public static Map<String, Predicate<HttpEvent>> all(RuleFile rules, DetectionEngine.Thresholds t,
                                                        waflite.engine.Learned freeText) {
        Map<String, Predicate<HttpEvent>> m = new LinkedHashMap<>();
        m.put("a_blacklist", Detectors::blacklist);
        m.put("rules_only", engine(withSql(rules, false), t, freeText));
        m.put("grammar_only", engine(sqlOnly(rules), t, freeText));
        m.put("rules_plus_grammar", engine(rules, t, freeText));
        return m;
    }

    static boolean blacklist(HttpEvent e) {
        if (BLACKLIST.matcher(Urls.decode(e.uri())).find()) {
            return true;
        }
        return e.params().values().stream().anyMatch(v -> BLACKLIST.matcher(v).find());
    }

    private static Predicate<HttpEvent> engine(RuleFile rules, DetectionEngine.Thresholds t, waflite.engine.Learned freeText) {
        DetectionEngine eng = new DetectionEngine(rules.rules(), t, new SqlInjectionCheck(), freeText);
        // Positive = ALERT or BLOCK (docs/06-plan-de-pruebas.md, section 5).
        return e -> eng.evaluate(e).verdict() != Verdict.LOG;
    }

    private static boolean usesSql(Rule r) {
        return r.options().stream().anyMatch(o -> o instanceof Option.FlagOption f && f.name().equals("sqlcheck"));
    }

    private static RuleFile withSql(RuleFile f, boolean keep) {
        return new RuleFile(f.rules().stream().filter(r -> usesSql(r) == keep).toList());
    }

    private static RuleFile sqlOnly(RuleFile f) {
        List<Rule> only = f.rules().stream().filter(Detectors::usesSql).toList();
        return new RuleFile(only);
    }
}
