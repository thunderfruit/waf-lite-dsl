package waflite.web;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import waflite.Pipeline;
import waflite.engine.DetectionEngine;
import waflite.engine.Verdict;

class ServiceTest {

    private Service service;

    @BeforeEach
    void start() {
        service = new Service(Path.of("."));
    }

    @AfterEach
    void stop() {
        service.close();
    }

    private Service.Job finished(Service.Job job) throws InterruptedException {
        for (int i = 0; i < 600 && (job.state.equals("queued") || job.state.equals("running")); i++) {
            Thread.sleep(50);
        }
        assertEquals("done", job.state, job.error);
        return job;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asMap(Object o) {
        return (Map<String, Object>) o;
    }

    @Test
    @DisplayName("UT-WEB-003 [RF-04, RF-10b] rule validation lists the rules, or the errors with line and column")
    void ut_web_003() {
        Map<String, Object> ok = service.validate("alert http any -> any (msg:\"x\"; uri contains \"x\"; score:4; id:7;)\n");
        assertEquals(true, ok.get("ok"));
        assertEquals(1, ok.get("count"));
        assertEquals("7", asMap(((List<?>) ok.get("rules")).get(0)).get("id"));
        Map<String, Object> bad = service.validate("alert http any -> any (uri contains;)\n");
        assertEquals(false, bad.get("ok"));
        assertFalse(((List<?>) bad.get("errors")).isEmpty());
    }

    @Test
    @DisplayName("UT-WEB-004 [RF-06, RF-10b] an analysis job gives the same verdicts as the command line, and a page of events")
    void ut_web_004() throws Exception {
        Service.Job job = finished(service.startAnalyze(Map.of("example", "samples-attacks")));
        var rules = Pipeline.loadRules(Files.readString(Path.of("data/rules/default.rules")));
        var expected = Pipeline.run(rules, Pipeline.read(Files.readString(Path.of("data/samples/access-attacks.log")), false),
                DetectionEngine.Thresholds.defaults(), false);
        long blocks = expected.results().stream().filter(r -> r.verdict() == Verdict.BLOCK).count();
        Map<String, Object> counts = asMap(asMap(service.summary(job)).get("counts"));
        assertEquals((int) blocks, counts.get("block"));
        assertEquals(expected.malformed().size(), asMap(service.summary(job)).get("malformed"));
        Map<String, Object> page = service.events(job, "all", 0, 100);
        assertEquals(expected.results().size() + expected.malformed().size(), page.get("total"));
        long risk = expected.results().stream().filter(r -> r.verdict() != Verdict.LOG).count() + expected.malformed().size();
        assertEquals((int) risk, service.events(job, "risk", 0, 100).get("total"));
    }

    @Test
    @DisplayName("UT-WEB-005 [RF-09, RF-10b] an event shows its fields, each decoding pass, the rules that fired and the SQL check")
    void ut_web_005() throws Exception {
        Service.Job job = finished(service.startAnalyze(Map.of("example", "samples-attacks")));
        Map<String, Object> d = service.detail(job, 0);
        assertEquals("BLOCK", d.get("verdict"));
        List<?> decoding = (List<?>) d.get("decoding");
        assertTrue(((List<?>) asMap(decoding.get(0)).get("passes")).size() >= 2, "the URI arrived percent-encoded");
        assertFalse(((List<?>) d.get("hits")).isEmpty());
        Map<String, Object> sql = asMap(((List<?>) d.get("sql")).get(0));
        assertEquals("ATTACK", sql.get("verdict"));
        assertNotNull(sql.get("query"));
        assertTrue(service.detail(job, -1).containsKey("error"), "a malformed line opens as an error");
    }

    @Test
    @DisplayName("UT-WEB-006 [RF-11, RF-10b] a labeled example marks every verdict right or wrong and covers all 102 attacks")
    void ut_web_006() throws Exception {
        Service.Job job = finished(service.startAnalyze(Map.of("example", "eval-set")));
        Map<String, Object> labeled = asMap(asMap(service.summary(job)).get("labeled"));
        assertEquals(102, (int) labeled.get("tp") + (int) labeled.get("fn"));
        Object outcome = asMap(((List<?>) service.events(job, "all", 0, 5).get("items")).get(0)).get("outcome");
        assertNotNull(outcome);
    }

    @Test
    @DisplayName("UT-WEB-007 [RF-11, RF-10b] live evaluation returns the four detectors with a confusion matrix each")
    void ut_web_007() throws Exception {
        Service.Job job = finished(service.startEval(Map.of("set", "eval-set")));
        List<?> rows = (List<?>) asMap(service.summary(job)).get("rows");
        List<Object> methods = new ArrayList<>();
        rows.stream().map(r -> asMap(r)).filter(r -> r.get("attackType").equals("all")).forEach(r -> {
            methods.add(r.get("method"));
            assertEquals(102, (int) r.get("tp") + (int) r.get("fn"));
        });
        assertEquals(List.of("a_blacklist", "rules_only", "grammar_only", "rules_plus_grammar"), methods);
    }

    @Test
    @DisplayName("UT-WEB-008 [RF-10b] learning builds a model the analysis can use; asking for it before learning is an error")
    void ut_web_008() throws Exception {
        assertThrows(IllegalArgumentException.class, () -> service.startAnalyze(Map.of("example", "samples-raw", "learned", "1")));
        Service.Job learn = finished(service.startLearn(Map.of("source", "eval-benign")));
        assertTrue((int) asMap(service.summary(learn)).get("requests") > 0);
        finished(service.startAnalyze(Map.of("example", "samples-raw", "learned", "1", "rules", "sensitive-learned.rules")));
        service.forget();
        assertThrows(IllegalArgumentException.class, () -> service.startAnalyze(Map.of("example", "samples-raw", "learned", "1")));
    }

    @Test
    @DisplayName("UT-WEB-009 [RF-10b] names from the request can only select known examples and rule files, never other paths")
    void ut_web_009() {
        assertThrows(IllegalArgumentException.class, () -> service.startAnalyze(Map.of("example", "../../etc/passwd")));
        assertThrows(IllegalArgumentException.class, () -> service.startAnalyze(Map.of("example", "samples-raw", "rules", "../pom.xml")));
        assertThrows(IllegalArgumentException.class, () -> service.startAnalyze(Map.of("alert", "x", "input", "a", "mode", "log")));
        assertThrows(IllegalArgumentException.class, () -> service.ruleText("../pom.xml"));
        assertThrows(IllegalArgumentException.class, () -> service.job("j999"));
    }
}
