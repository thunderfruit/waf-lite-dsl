package waflite;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Collectors;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import waflite.ast.RuleFile;
import waflite.engine.DetectionEngine;
import waflite.engine.EventResult;
import waflite.engine.Verdict;

/** End-to-end tests over the hand-written samples in data/samples. */
class PipelineIT {

    private static Pipeline.Output run(String log, boolean raw, String rulesPath) throws Exception {
        RuleFile rules = Pipeline.loadRules(Files.readString(Path.of(rulesPath)));
        return Pipeline.run(rules, Pipeline.read(Files.readString(Path.of(log)), raw),
                DetectionEngine.Thresholds.defaults(), false);
    }

    private static String ruleIds(EventResult r) {
        return r.alerts().stream().map(a -> a.ruleId()).sorted().collect(Collectors.joining(","));
    }

    @Test
    @DisplayName("IT-001 [RF-06 RF-10] sample rules + benign log produce no alerts")
    void it_001() throws Exception {
        Pipeline.Output out = run("data/samples/access-benign.log", false, "data/samples/sample.rules");
        assertEquals(6, out.results().size());
        assertTrue(out.results().stream().allMatch(r -> r.alerts().isEmpty()));
        assertTrue(out.malformed().isEmpty());
    }

    @Test
    @DisplayName("IT-002 [RF-05 RF-06 RF-07] sample rules + attack log produce the expected alerts and verdicts")
    void it_002() throws Exception {
        Pipeline.Output out = run("data/samples/access-attacks.log", false, "data/samples/sample.rules");
        List<EventResult> r = out.results();
        assertEquals("1001,4001,5001", ruleIds(r.get(0)));
        assertEquals(Verdict.BLOCK, r.get(0).verdict());
        assertEquals("1002,4001,5001", ruleIds(r.get(1)));
        assertEquals("2001", ruleIds(r.get(3)));
        assertEquals("3001", ruleIds(r.get(4)));
        assertEquals(Verdict.ALERT, r.get(4).verdict());
        assertEquals(1, out.malformed().size());
        assertEquals(7, out.malformed().get(0).line());
    }

    @Test
    @DisplayName("IT-005 [RF-05b RF-09] sample raw requests: the POST SQLi is detected and the benign POST is not")
    void it_005() throws Exception {
        Pipeline.Output out = run("data/samples/requests-raw.txt", true, "data/samples/sample.rules");
        assertEquals(3, out.results().size());
        assertTrue(out.results().get(0).alerts().isEmpty());
        assertTrue(out.results().get(1).alerts().isEmpty());
        assertEquals("5001", ruleIds(out.results().get(2)));
    }

    @Test
    @DisplayName("IT-003 [RF-04] a rule file with semantic errors is rejected before the engine runs")
    void it_003() {
        Pipeline.RuleErrors e = assertThrows(Pipeline.RuleErrors.class, () -> Pipeline.loadRules(
                "alert http any -> any (colour contains \"x\"; score:\"high\"; id:1;)"));
        assertEquals(2, e.diagnostics().size());
        assertTrue(e.diagnostics().get(0).message().contains("colour"));
        // A syntax error is also rejected, with its position.
        assertEquals(1, assertThrows(Pipeline.RuleErrors.class, () -> Pipeline.loadRules("alert http")).diagnostics().size());
    }

    @Test
    @DisplayName("IT-004 [RF-09 RF-06] SQL check and rules combined on the attack log")
    void it_004() throws Exception {
        Pipeline.Output out = run("data/samples/access-attacks.log", false, "data/samples/sample.rules");
        // The obfuscated UNION SELECT (line 3) evades the keyword rule 1001 but the SQL check catches it.
        EventResult obfuscated = out.results().get(2);
        assertEquals("5001", ruleIds(obfuscated));
        assertEquals(Verdict.ALERT, obfuscated.verdict());
        // The stacked query (line 6) is also caught only by the SQL check.
        assertEquals("5001", ruleIds(out.results().get(5)));
    }
}
