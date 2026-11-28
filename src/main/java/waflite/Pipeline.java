package waflite;

import java.util.ArrayList;
import java.util.List;
import waflite.ast.Diagnostic;
import waflite.ast.RuleFile;
import waflite.engine.DetectionEngine;
import waflite.engine.EventResult;
import waflite.lexer.HttpLogReader;
import waflite.lexer.RawHttpReader;
import waflite.lexer.ReadResult;
import waflite.parser.RuleParser;
import waflite.semantic.SemanticChecker;
import waflite.sql.SqlInjectionCheck;

/** The whole pipeline: rule text and log text in, results out (rules -> AST -> checks -> engine). */
public final class Pipeline {

    /** Thrown when the rule file has lexical, syntax or semantic errors; the engine never runs (IT-003). */
    public static final class RuleErrors extends Exception {
        private final transient List<Diagnostic> diagnostics;

        public RuleErrors(List<Diagnostic> diagnostics) {
            super(diagnostics.size() + " error(s) in the rule file");
            this.diagnostics = diagnostics;
        }

        public List<Diagnostic> diagnostics() {
            return diagnostics;
        }
    }

    public record Output(List<EventResult> results, List<Diagnostic> malformed) {
    }

    private Pipeline() {
    }

    public static RuleFile loadRules(String rulesText) throws RuleErrors {
        RuleParser.Result parsed = RuleParser.parse(rulesText);
        if (!parsed.ok()) {
            throw new RuleErrors(parsed.errors());
        }
        List<Diagnostic> semantic = SemanticChecker.check(parsed.ast());
        if (!semantic.isEmpty()) {
            throw new RuleErrors(semantic);
        }
        return parsed.ast();
    }

    public static ReadResult read(String inputText, boolean raw) {
        return raw ? RawHttpReader.read(inputText) : HttpLogReader.read(inputText);
    }

    /**
     * Pairs requests with their ground truth: every benign request is {@code "benign"}; attack request i gets labels[i]
     * (or {@code "attack"} when labels is null). Shared by the CLI evaluation and the web interface.
     */
    public static List<waflite.eval.Evaluator.Labeled> label(List<waflite.lexer.HttpEvent> benign,
                                                              List<waflite.lexer.HttpEvent> attacks, List<String> labels)
            throws java.io.IOException {
        List<String> names = labels != null ? labels : java.util.Collections.nCopies(attacks.size(), "attack");
        if (names.size() != attacks.size()) {
            throw new java.io.IOException(names.size() + " labels for " + attacks.size() + " attack requests");
        }
        List<waflite.eval.Evaluator.Labeled> data = new ArrayList<>();
        benign.forEach(e -> data.add(new waflite.eval.Evaluator.Labeled(e, "benign")));
        for (int i = 0; i < names.size(); i++) {
            data.add(new waflite.eval.Evaluator.Labeled(attacks.get(i), names.get(i)));
        }
        return data;
    }

    public static Output run(RuleFile rules, ReadResult input, DetectionEngine.Thresholds thresholds, boolean fingerprint) {
        return run(rules, input, thresholds, fingerprint, waflite.engine.Learned.none());
    }

    public static Output run(RuleFile rules, ReadResult input, DetectionEngine.Thresholds thresholds, boolean fingerprint,
                             waflite.engine.Learned learned) {
        DetectionEngine engine = new DetectionEngine(rules.rules(), thresholds, new SqlInjectionCheck(fingerprint), learned);
        List<EventResult> results = new ArrayList<>();
        input.events().forEach(e -> results.add(engine.evaluate(e)));
        return new Output(results, input.malformed());
    }
}
