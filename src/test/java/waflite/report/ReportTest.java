package waflite.report;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import waflite.Pipeline;

class ReportTest {

    @Test
    @DisplayName("UT-REP-001 [RF-10] the CLI report lists alerts and summary metrics")
    void ut_rep_001() throws Exception {
        var rules = Pipeline.loadRules(Files.readString(Path.of("data/samples/sample.rules")));
        var in = Pipeline.read(Files.readString(Path.of("data/samples/access-attacks.log")), false);
        var out = Pipeline.run(rules, in, waflite.engine.DetectionEngine.Thresholds.defaults(), false);
        String text = Report.format(out.results(), out.malformed());
        assertTrue(text.contains("line 1 [BLOCK] score 12"), text);
        assertTrue(text.contains("rule 3001  field uri  score 3  Path traversal"), text);
        assertTrue(text.contains("events analyzed: 6"), text);
        assertTrue(text.contains("malformed lines or requests: 1"), text);
        assertTrue(text.contains("alerts per rule: 1001=1 1002=1 2001=1 3001=1 4001=2 5001=4"), text);
    }
}
