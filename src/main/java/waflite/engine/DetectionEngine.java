package waflite.engine;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import waflite.ast.Action;
import waflite.ast.Address;
import waflite.ast.Option;
import waflite.ast.Rule;
import waflite.lexer.HttpEvent;
import waflite.lexer.Urls;
import waflite.sql.SqlInjectionCheck;
import waflite.sql.SqlVerdict;

/**
 * Evaluates rules against events and decides a verdict from the sum of scores (RF-06, RF-07).
 *
 * <p>Rules are expected to have passed the semantic check. Matching is done on URL-decoded text, decoded repeatedly to undo double encoding. The destination
 * address and port of a rule are not checked: access logs do not record them (see docs/09-limitaciones.md).
 */
public final class DetectionEngine {

    /** Score at which an event becomes ALERT and BLOCK; below the first it is LOG. */
    public record Thresholds(int alert, int block) {
        public static Thresholds defaults() {
            return new Thresholds(3, 10);
        }
    }

    private final List<Rule> rules;
    private final Thresholds thresholds;
    private final SqlInjectionCheck sql;
    private final Learned learned;

    public DetectionEngine(List<Rule> rules, Thresholds thresholds, SqlInjectionCheck sql) {
        this(rules, thresholds, sql, Learned.none());
    }

    public DetectionEngine(List<Rule> rules, Thresholds thresholds, SqlInjectionCheck sql, Set<String> learnedFreeText) {
        this(rules, thresholds, sql, new Learned(learnedFreeText, TrafficProfile.empty()));
    }

    /** @param learned free-text params (added to each rule's own freetext list) and the allowlist profile, both from normal traffic */
    public DetectionEngine(List<Rule> rules, Thresholds thresholds, SqlInjectionCheck sql, Learned learned) {
        this.rules = rules;
        this.thresholds = thresholds;
        this.sql = sql;
        this.learned = learned;
    }

    public EventResult evaluate(HttpEvent e) {
        List<Alert> alerts = new ArrayList<>();
        int score = 0;
        boolean forceBlock = false;
        for (Rule r : rules) {
            Alert a = match(r, e);
            if (a == null) {
                continue;
            }
            alerts.add(a);
            score += a.score();
            forceBlock |= r.action() == Action.BLOCK;
        }
        Verdict v = forceBlock || score >= thresholds.block() ? Verdict.BLOCK
                : score >= thresholds.alert() ? Verdict.ALERT : Verdict.LOG;
        return new EventResult(e, alerts, score, v);
    }

    private Alert match(Rule r, HttpEvent e) {
        if (!addressMatches(r.source(), e.clientIp())) {
            return null;
        }
        String id = null;
        String msg = "";
        int score = 1;
        boolean sqlcheck = false;
        Set<String> freeText = learned.freeText();
        boolean allowlist = false;
        boolean valueProfile = false;
        String field = null;
        for (Option o : r.options()) {
            if (o instanceof Option.NumberOption n && n.name().equals("id")) {
                id = Long.toString(n.value());
            } else if (o instanceof Option.NumberOption n && n.name().equals("score")) {
                score = (int) n.value();
            } else if (o instanceof Option.StringOption s && s.name().equals("msg")) {
                msg = s.value();
            } else if (o instanceof Option.StringOption s && s.name().equals("freetext")) {
                freeText = Stream.concat(learned.freeText().stream(), Arrays.stream(s.value().split(",")).map(String::trim).filter(x -> !x.isEmpty()))
                        .collect(Collectors.toSet());
            } else if (o instanceof Option.FlagOption f && f.name().equals("sqlcheck")) {
                sqlcheck = true;
            } else if (o instanceof Option.FlagOption f && f.name().equals("allowlist")) {
                allowlist = true;
            } else if (o instanceof Option.FlagOption f && f.name().equals("valueprofile")) {
                valueProfile = true;
            } else if (o instanceof Option.Condition c) {
                String matched = conditionField(c, e);
                if (matched == null) {
                    return null;
                }
                field = field == null ? matched : field;
            }
        }
        if (valueProfile) {
            String violation = learned.profile().valueViolation(e);
            if (violation == null) {
                return null;
            }
            field = field == null ? violation : field;
            msg = msg + " [" + violation + "]";
        }
        if (allowlist) {
            String violation = learned.profile().violation(e);
            if (violation == null) {
                return null;
            }
            field = field == null ? violation : field;
            msg = msg + " [" + violation + "]";
        }
        if (sqlcheck) {
            String[] hit = sqlHit(e.params(), freeText);
            if (hit == null) {
                return null;
            }
            field = field == null ? "param:" + hit[0] : field;
            msg = msg + " [" + hit[1] + " in " + hit[0] + "]";
            if (hit[1].equals(SqlVerdict.SUSPICIOUS.name())) {
                score = Math.max(1, score / 2);
            }
        }
        if (id == null) {
            id = "line" + r.line();
        }
        return new Alert(id, e.lineNumber(), field, msg, r.action() == Action.LOG ? 0 : score);
    }

    /**
     * The first param flagged by the SQL check: {name, ATTACK|SUSPICIOUS}; an ATTACK wins over a SUSPICIOUS.
     * In a free-text param (names, addresses) an unparseable value is normal, so SUSPICIOUS is ignored there; an
     * ATTACK still counts.
     */
    private String[] sqlHit(Map<String, String> params, Set<String> freeText) {
        String[] suspicious = null;
        for (Map.Entry<String, String> p : params.entrySet()) {
            SqlVerdict v = sql.check(p.getValue());
            if (v == SqlVerdict.ATTACK) {
                return new String[] {p.getKey(), v.name()};
            }
            if (v == SqlVerdict.SUSPICIOUS && suspicious == null && !freeText.contains(p.getKey())) {
                suspicious = new String[] {p.getKey(), v.name()};
            }
        }
        return suspicious;
    }

    private static boolean addressMatches(Address a, String clientIp) {
        return switch (a.kind()) {
            case ANY -> true;
            case IPV4, CIDR -> Ipv4.matches(a.text(), clientIp);
        };
    }

    /** Returns the matched field name ("uri", "param:q"...) or null if the condition does not hold. */
    private static String conditionField(Option.Condition c, HttpEvent e) {
        String needle = c.nocase() ? c.value().toLowerCase(Locale.ROOT) : c.value();
        switch (c.name()) {
            case "uri":
                return contains(Urls.decodeAll(e.uri()), needle, c.nocase()) ? "uri" : null;
            case "method":
                return contains(e.method(), needle, c.nocase()) ? "method" : null;
            case "user_agent":
                return contains(e.userAgent(), needle, c.nocase()) ? "user_agent" : null;
            case "param":
                for (Map.Entry<String, String> p : e.params().entrySet()) {
                    if (contains(p.getValue(), needle, c.nocase())) {
                        return "param:" + p.getKey();
                    }
                }
                return null;
            default:
                return null;
        }
    }

    private static boolean contains(String haystack, String needle, boolean nocase) {
        if (haystack == null) {
            return false;
        }
        return (nocase ? haystack.toLowerCase(Locale.ROOT) : haystack).contains(needle);
    }
}
