package waflite.semantic;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import waflite.ast.Address;
import waflite.ast.Diagnostic;
import waflite.ast.Option;
import waflite.ast.Port;
import waflite.ast.Rule;
import waflite.ast.RuleFile;

/** Semantic checks over the rule AST (RF-04): unknown names, type errors, duplicate IDs and value ranges. */
public final class SemanticChecker {

    /** Event fields a condition may test. */
    public static final Set<String> FIELDS = Set.of("uri", "method", "user_agent", "param");

    private enum Type { STRING, NUMBER, FLAG }

    private static final Map<String, Type> OPTIONS = Map.of(
            "msg", Type.STRING, "score", Type.NUMBER, "id", Type.NUMBER, "sqlcheck", Type.FLAG,
            "freetext", Type.STRING, "allowlist", Type.FLAG,
            "valueprofile", Type.FLAG);

    private SemanticChecker() {
    }

    public static List<Diagnostic> check(RuleFile file) {
        List<Diagnostic> errors = new ArrayList<>();
        Map<Long, Rule> ids = new HashMap<>();
        for (Rule r : file.rules()) {
            if (!"http".equals(r.protocol())) {
                errors.add(new Diagnostic(r.line(), r.column(), "unknown protocol '" + r.protocol() + "' (only http)"));
            }
            checkAddress(r.source(), errors);
            checkAddress(r.destination(), errors);
            checkPort(r.sourcePort(), errors);
            checkPort(r.destinationPort(), errors);
            Set<String> seen = new HashSet<>();
            boolean hasCondition = false;
            boolean hasSql = false;
            Option freetext = null;
            for (Option o : r.options()) {
                if (o instanceof Option.Condition c) {
                    hasCondition = true;
                    if (!FIELDS.contains(c.name())) {
                        errors.add(new Diagnostic(c.line(), c.column(), "unknown field '" + c.name()
                                + "' (expected one of: " + String.join(", ", new java.util.TreeSet<>(FIELDS)) + ")"));
                    }
                } else if (o instanceof Option.StringOption s) {
                    expectType(s.name(), Type.STRING, "a string", s, errors, seen);
                    if ("freetext".equals(s.name())) {
                        freetext = s;
                    }
                } else if (o instanceof Option.NumberOption n) {
                    expectType(n.name(), Type.NUMBER, "a number", n, errors, seen);
                    if ("id".equals(n.name())) {
                        Rule prev = ids.put(n.value(), r);
                        if (prev != null) {
                            errors.add(new Diagnostic(n.line(), n.column(), "duplicate rule id " + n.value()
                                    + " (first used at line " + prev.line() + ")"));
                        }
                    }
                    if ("score".equals(n.name()) && n.value() > 100) {
                        errors.add(new Diagnostic(n.line(), n.column(), "score must be between 0 and 100"));
                    }
                } else if (o instanceof Option.FlagOption f) {
                    expectType(f.name(), Type.FLAG, "a flag without value", f, errors, seen);
                    hasSql |= "sqlcheck".equals(f.name()) || "allowlist".equals(f.name())
                            || "valueprofile".equals(f.name());
                }
            }
            if (freetext != null && !hasSql) {
                errors.add(new Diagnostic(freetext.line(), freetext.column(), "freetext only works together with sqlcheck"));
            }
            if (!hasCondition && !hasSql) {
                errors.add(new Diagnostic(r.line(), r.column(), "rule has no condition (add a field condition, sqlcheck, allowlist or valueprofile)"));
            }
        }
        errors.sort(java.util.Comparator.comparingInt(Diagnostic::line).thenComparingInt(Diagnostic::column));
        return errors;
    }

    private static void expectType(String name, Type actual, String what, Option at, List<Diagnostic> errors,
                                   Set<String> seen) {
        Type expected = OPTIONS.get(name);
        if (expected == null) {
            errors.add(new Diagnostic(at.line(), at.column(), "unknown option '" + name
                    + "' (expected one of: " + String.join(", ", new java.util.TreeSet<>(OPTIONS.keySet())) + ")"));
            return;
        }
        if (expected != actual) {
            errors.add(new Diagnostic(at.line(), at.column(), "option '" + name + "' must be "
                    + switch (expected) { case STRING -> "a string"; case NUMBER -> "a number"; case FLAG -> "a flag without value"; }
                    + ", not " + what));
        }
        if (!seen.add(name)) {
            errors.add(new Diagnostic(at.line(), at.column(), "option '" + name + "' appears more than once"));
        }
    }

    private static void checkAddress(Address a, List<Diagnostic> errors) {
        if (a.kind() == Address.Kind.ANY) {
            return;
        }
        String[] parts = a.text().split("/");
        for (String octet : parts[0].split("\\.")) {
            if (Integer.parseInt(octet) > 255) {
                errors.add(new Diagnostic(a.line(), a.column(), "octet out of range (0-255) in " + a.text()));
                return;
            }
        }
        if (parts.length == 2 && Integer.parseInt(parts[1]) > 32) {
            errors.add(new Diagnostic(a.line(), a.column(), "CIDR prefix out of range (0-32) in " + a.text()));
        }
    }

    private static void checkPort(Port p, List<Diagnostic> errors) {
        if (p != null && (p.value() < 1 || p.value() > 65535)) {
            errors.add(new Diagnostic(p.line(), p.column(), "port out of range (1-65535)"));
        }
    }
}
