package waflite.semantic;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import waflite.ast.Diagnostic;
import waflite.parser.RuleParser;

class SemanticCheckerTest {

    private static List<Diagnostic> check(String rules) {
        RuleParser.Result r = RuleParser.parse(rules);
        assertTrue(r.ok(), r.errors().toString());
        return SemanticChecker.check(r.ast());
    }

    @Test
    @DisplayName("UT-SEM-001 [RF-04] an unknown field is reported")
    void ut_sem_001() {
        List<Diagnostic> d = check("alert http any -> any (colour contains \"x\"; id:1;)");
        assertEquals(1, d.size());
        assertTrue(d.get(0).message().startsWith("unknown field 'colour'"), d.toString());
        assertEquals(1, d.get(0).line());
        assertTrue(check("alert http any -> any (uri contains \"a\"; shout:\"b\"; id:1;)").get(0).message()
                .startsWith("unknown option 'shout'"));
    }

    @Test
    @DisplayName("UT-SEM-002 [RF-04] a type error is reported (for example score:\"high\")")
    void ut_sem_002() {
        List<Diagnostic> d = check("alert http any -> any (uri contains \"a\"; score:\"high\"; id:1;)");
        assertEquals("option 'score' must be a number, not a string", d.get(0).message());
        assertTrue(check("alert tcp 300.1.1.1 -> any:70000 (uri contains \"a\";)").size() >= 3);
        assertTrue(check("alert http any -> any (msg:\"only a message\";)").get(0).message().contains("no condition"));
    }

    @Test
    @DisplayName("UT-SEM-003 [RF-04] duplicate rule IDs are reported")
    void ut_sem_003() {
        List<Diagnostic> d = check("alert http any -> any (uri contains \"a\"; id:7;)\n"
                + "alert http any -> any (uri contains \"b\"; id:7;)");
        assertEquals(1, d.size());
        assertEquals(2, d.get(0).line());
        assertTrue(d.get(0).message().contains("duplicate rule id 7"));
        assertTrue(check(java.nio.file.Path.of("data/samples/sample.rules").toFile().exists()
                ? read("data/samples/sample.rules") : "").isEmpty());
    }

    @Test
    @DisplayName("UT-SEM-004 [RF-04] freetext needs sqlcheck and a string value")
    void ut_sem_004() {
        assertTrue(check("alert http any -> any (sqlcheck; freetext:\"name\"; id:1;)").isEmpty());
        List<Diagnostic> d = check("alert http any -> any (uri contains \"a\"; freetext:\"name\"; id:1;)");
        assertEquals(1, d.size());
        assertTrue(d.get(0).message().contains("freetext only works together with sqlcheck"));
        assertEquals(1, check("alert http any -> any (sqlcheck; freetext:5; id:1;)").size());
    }

    @Test
    @DisplayName("UT-SEM-005 [RF-04] allowlist counts as a condition and takes no value")
    void ut_sem_005() {
        assertTrue(check("alert http any -> any (allowlist; score:3; id:1;)").isEmpty());
        assertTrue(check("alert http any -> any (valueprofile; score:3; id:2;)").isEmpty());
        List<Diagnostic> d = check("alert http any -> any (allowlist:5; id:1;)");
        assertEquals(2, d.size(), "a wrong type, and so the rule has no valid condition either");
        assertTrue(d.get(1).message().contains("must be a flag"));
    }

    private static String read(String path) {
        try {
            return java.nio.file.Files.readString(java.nio.file.Path.of(path));
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }
}
