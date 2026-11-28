package waflite.engine;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.OffsetDateTime;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import waflite.Pipeline;
import waflite.lexer.HttpEvent;
import waflite.lexer.Urls;
import waflite.sql.SqlInjectionCheck;

class DetectionEngineTest {

    private static HttpEvent event(String ip, String uri, String agent) {
        return new HttpEvent(3, ip, OffsetDateTime.now(), "GET", uri, 200, 0, agent, Urls.parseParams(Urls.queryOf(uri)));
    }

    private static DetectionEngine engine(String rules, DetectionEngine.Thresholds t) throws Exception {
        return new DetectionEngine(Pipeline.loadRules(rules).rules(), t, new SqlInjectionCheck());
    }

    @Test
    @DisplayName("UT-ENG-001 [RF-06] a matching rule produces an alert with rule ID, field and score")
    void ut_eng_001() throws Exception {
        DetectionEngine e = engine("alert http any -> any (msg:\"m\"; uri contains \"UNION SELECT\" nocase; score:5; id:9;)",
                DetectionEngine.Thresholds.defaults());
        EventResult r = e.evaluate(event("1.2.3.4", "/p?id=1%20union%20select%201", "x"));
        assertEquals(1, r.alerts().size());
        Alert a = r.alerts().get(0);
        assertEquals("9", a.ruleId());
        assertEquals("uri", a.field());
        assertEquals(5, a.score());
        assertEquals(3, a.lineNumber());
        // Source filter and a param condition.
        DetectionEngine f = engine("alert http 10.0.0.0/8 -> any (param contains \"x\"; id:1;)", DetectionEngine.Thresholds.defaults());
        assertTrue(f.evaluate(event("192.168.0.1", "/p?a=x", "")).alerts().isEmpty());
        assertEquals("param:a", f.evaluate(event("10.1.2.3", "/p?a=x", "")).alerts().get(0).field());
        assertTrue(f.evaluate(event(null, "/p?a=x", "")).alerts().isEmpty());
    }

    @Test
    @DisplayName("UT-ENG-002 [RF-06] a non-matching event produces no alert")
    void ut_eng_002() throws Exception {
        DetectionEngine e = engine("alert http any -> any (uri contains \"../\"; id:1;)\n"
                + "alert http any -> any (sqlcheck; id:2;)", DetectionEngine.Thresholds.defaults());
        EventResult r = e.evaluate(event("1.2.3.4", "/p?id=42&q=hello+world", "x"));
        assertTrue(r.alerts().isEmpty());
        assertEquals(Verdict.LOG, r.verdict());
        assertEquals(0, r.score());
    }

    @Test
    @DisplayName("UT-ENG-004 [RF-06] a suspicious value in a freetext param is ignored, an attack there is not")
    void ut_eng_004() throws Exception {
        String strict = "alert http any -> any (sqlcheck; score:6; id:1;)";
        String free = "alert http any -> any (sqlcheck; freetext:\"name, city\"; score:6; id:1;)";
        HttpEvent apostrophe = event("1.2.3.4", "/p?name=O%27Brien&id=5", "x");
        assertEquals(1, engine(strict, DetectionEngine.Thresholds.defaults()).evaluate(apostrophe).alerts().size());
        assertTrue(engine(free, DetectionEngine.Thresholds.defaults()).evaluate(apostrophe).alerts().isEmpty());
        // The same value in a param that is not free text still counts, and so does an attack in a free-text param.
        assertEquals(1, engine(free, DetectionEngine.Thresholds.defaults())
                .evaluate(event("1.2.3.4", "/p?id=O%27Brien", "x")).alerts().size());
        assertEquals(1, engine(free, DetectionEngine.Thresholds.defaults())
                .evaluate(event("1.2.3.4", "/p?city=x%27%20or%20%271%27%3D%271", "x")).alerts().size());
    }

    @Test
    @DisplayName("UT-ENG-005 [RF-06] free-text params are learned from normal traffic and then ignored when only suspicious")
    void ut_eng_005() throws Exception {
        java.util.List<HttpEvent> normal = new java.util.ArrayList<>();
        for (int i = 0; i < 2000; i++) {
            normal.add(event("1.1.1.1", "/p?id=" + i + "&city=Lima", "x"));
        }
        for (int i = 0; i < 4; i++) { // four O'Brien-like names among 2004 values: 0.2 %, above the minimum rate
            normal.add(event("1.1.1.1", "/p?id=1&city=D%27Urgell", "x"));
        }
        normal.add(event("1.1.1.1", "/p?id=1&note=O%27Neil", "x")); // one stray value is not enough
        java.util.Set<String> learned = FreeTextLearner.learn(normal, new SqlInjectionCheck());
        assertEquals(java.util.Set.of("city"), learned);
        String rules = "alert http any -> any (sqlcheck; score:6; id:1;)";
        HttpEvent apostrophe = event("1.2.3.4", "/p?city=O%27Brien", "x");
        assertEquals(1, engine(rules, DetectionEngine.Thresholds.defaults()).evaluate(apostrophe).alerts().size());
        DetectionEngine learning = new DetectionEngine(Pipeline.loadRules(rules).rules(), DetectionEngine.Thresholds.defaults(),
                new SqlInjectionCheck(), learned);
        assertTrue(learning.evaluate(apostrophe).alerts().isEmpty());
        assertEquals(1, learning.evaluate(event("1.2.3.4", "/p?city=x%27%20or%20%271%27%3D%271", "x")).alerts().size());
    }

    private static HttpEvent request(String method, String uri) {
        return new HttpEvent(1, null, null, method, uri, -1, -1, "", Urls.parseParams(Urls.queryOf(uri)));
    }

    @Test
    @DisplayName("UT-ENG-006 [RF-06] the allowlist learned from normal traffic flags unknown paths, methods and parameters")
    void ut_eng_006() throws Exception {
        java.util.List<HttpEvent> normal = java.util.List.of(
                request("GET", "/shop/list.jsp?id=1&page=2"), request("POST", "/shop/buy.jsp?id=3"),
                request("GET", "/shop/list.jsp?id=7"));
        TrafficProfile profile = TrafficProfile.learn(normal);
        assertEquals(2, profile.paths());
        assertEquals(null, profile.violation(request("GET", "/shop/list.jsp?page=9")));
        assertEquals("path", profile.violation(request("GET", "/statmail.nsf")));
        assertEquals("path", profile.violation(request("GET", "/shop/list.jsp/extra")));
        assertEquals("method", profile.violation(request("PUT", "/shop/list.jsp?id=1")));
        assertEquals("param:idA", profile.violation(request("GET", "/shop/list.jsp?idA=1")));
        assertEquals("path", profile.violation(request("GET", "/shop%2Flist.jsp%252Fx")), "the path is decoded before comparing");
        assertEquals(null, TrafficProfile.empty().violation(request("GET", "/anything")), "an empty profile flags nothing");

        String rule = "alert http any -> any (msg:\"profile\"; allowlist; score:3; id:1;)";
        DetectionEngine learning = new DetectionEngine(Pipeline.loadRules(rule).rules(), DetectionEngine.Thresholds.defaults(),
                new SqlInjectionCheck(), new Learned(java.util.Set.of(), profile));
        EventResult r = learning.evaluate(request("GET", "/statmail.nsf"));
        assertEquals("path", r.alerts().get(0).field());
        assertEquals(Verdict.ALERT, r.verdict());
        assertTrue(learning.evaluate(request("GET", "/shop/list.jsp?id=5")).alerts().isEmpty());
        assertTrue(engine(rule, DetectionEngine.Thresholds.defaults()).evaluate(request("GET", "/statmail.nsf")).alerts().isEmpty());
    }

    @Test
    @DisplayName("UT-ENG-011 [RF-06] the allowlist learns path templates: many ids or file names at one place become a wildcard")
    void ut_eng_011() throws Exception {
        java.util.List<HttpEvent> normal = new java.util.ArrayList<>();
        for (int i = 1; i <= 30; i++) {
            normal.add(request("GET", "/app/items/" + i + "?q=a"));
            normal.add(request("GET", "/app/files/D" + i + "/photo.jpg"));
        }
        normal.add(request("GET", "/app/login"));
        normal.add(request("POST", "/app/login"));
        TrafficProfile profile = TrafficProfile.learn(normal);
        assertEquals(null, profile.violation(request("GET", "/app/items/99999?q=a")), "an unseen id fits the template");
        assertEquals(null, profile.violation(request("GET", "/app/files/D777/photo.jpg")), "wildcards also normalise the levels below");
        assertEquals("path", profile.violation(request("GET", "/app/files/D777/other.jpg")), "a fixed place below a wildcard stays exact");
        assertEquals("path", profile.violation(request("GET", "/app/admin")), "a fixed route outside the wildcards stays exact");
        assertEquals("path", profile.violation(request("GET", "/app/logout")), "few siblings do not make a wildcard");
        assertEquals("param:z", profile.violation(request("GET", "/app/items/5?z=1")), "parameters are still checked");
        java.util.List<HttpEvent> scanned = new java.util.ArrayList<>();
        for (int i = 1; i <= 30; i++) {
            scanned.add(request("GET", "/probe" + (char) ('a' + i % 26) + (char) ('a' + i / 26) + "x"));
        }
        assertEquals("path", TrafficProfile.learn(scanned).violation(request("GET", "/never-seen")),
                "many route names without digits (a scanner) are not a wildcard");
        assertEquals("method", profile.violation(request("PUT", "/app/items/5?q=a")));
    }

    @Test
    @DisplayName("UT-ENG-007 [RF-06] a line break in a decoded value is flagged even when it arrives double-encoded")
    void ut_eng_007() throws Exception {
        String rules = "alert http any -> any (uri contains \"\\n\"; score:5; id:1;)\nalert http any -> any (param contains \"\\n\"; score:5; id:2;)";
        DetectionEngine e = engine(rules, DetectionEngine.Thresholds.defaults());
        // The break sits in the URL and in the parameter, so both rules fire.
        assertEquals(2, e.evaluate(event("1.2.3.4", "/p?id=1any%250D%250ASet-cookie%253A%2BX", "x")).alerts().size());
        assertEquals(2, e.evaluate(event("1.2.3.4", "/p?id=1%0Aany", "x")).alerts().size());
        assertTrue(e.evaluate(event("1.2.3.4", "/p?id=1&q=hello+world", "x")).alerts().isEmpty());
    }

    @Test
    @DisplayName("UT-ENG-008 [RF-06] the value profile flags a character a known parameter never carried")
    void ut_eng_008() throws Exception {
        TrafficProfile profile = TrafficProfile.learn(java.util.List.of(
                request("GET", "/shop/login.jsp?remember=on&name=O%27Neil"), request("GET", "/shop/login.jsp?remember=off&name=Ana+Maria")));
        assertEquals(null, profile.valueViolation(request("GET", "/shop/login.jsp?remember=on&name=Ana+O%27Neil")));
        assertEquals("value:remember", profile.valueViolation(request("GET", "/shop/login.jsp?remember=on%2F")));
        assertEquals("value:name", profile.valueViolation(request("GET", "/shop/login.jsp?name=Ana%3B")));
        assertEquals(null, profile.valueViolation(request("GET", "/other.jsp?x=%2F")), "an unknown path is left to the allowlist");
        assertEquals(null, profile.valueViolation(request("GET", "/shop/login.jsp?extra=%2F")), "an unknown parameter is left to the allowlist");
        String rule = "alert http any -> any (msg:\"v\"; valueprofile; score:3; id:1;)";
        DetectionEngine e = new DetectionEngine(Pipeline.loadRules(rule).rules(), DetectionEngine.Thresholds.defaults(),
                new SqlInjectionCheck(), new Learned(java.util.Set.of(), profile));
        assertEquals("value:remember", e.evaluate(request("GET", "/shop/login.jsp?remember=on%2F")).alerts().get(0).field());
        assertTrue(e.evaluate(request("GET", "/shop/login.jsp?remember=off")).alerts().isEmpty());
    }

    @Test
    @DisplayName("UT-ENG-009 [RF-06] SSI directives and sensitive file reads are flagged, also when double-encoded")
    void ut_eng_009() throws Exception {
        String rules = "alert http any -> any (param contains \"<!--#\"; score:5; id:1;)\n"
                + "alert http any -> any (param contains \"/etc/passwd\"; score:5; id:2;)";
        DetectionEngine e = engine(rules, DetectionEngine.Thresholds.defaults());
        assertEquals(1, e.evaluate(event("1.2.3.4", "/p?id=%253C%2521--%2523exec+cmd%253D%2522ls%2522+--%253E", "x")).alerts().size());
        assertEquals(1, e.evaluate(event("1.2.3.4", "/p?f=..%252F..%252Fetc%252Fpasswd", "x")).alerts().size());
        assertTrue(e.evaluate(event("1.2.3.4", "/p?id=7&q=hello", "x")).alerts().isEmpty());
    }

    @Test
    @DisplayName("UT-ENG-003 [RF-07] the score sum and threshold decide LOG, ALERT or BLOCK")
    void ut_eng_003() throws Exception {
        String rules = "alert http any -> any (uri contains \"a\"; score:2; id:1;)\n"
                + "alert http any -> any (uri contains \"b\"; score:4; id:2;)\n"
                + "log http any -> any (uri contains \"c\"; score:50; id:3;)\n"
                + "block http any -> any (uri contains \"d\"; score:1; id:4;)";
        DetectionEngine e = engine(rules, new DetectionEngine.Thresholds(3, 6));
        assertEquals(Verdict.LOG, e.evaluate(event("1.1.1.1", "/a", "")).verdict());
        assertEquals(Verdict.ALERT, e.evaluate(event("1.1.1.1", "/b", "")).verdict());
        assertEquals(6, e.evaluate(event("1.1.1.1", "/ab", "")).score());
        assertEquals(Verdict.BLOCK, e.evaluate(event("1.1.1.1", "/ab", "")).verdict());
        EventResult logOnly = e.evaluate(event("1.1.1.1", "/c", ""));
        assertEquals(0, logOnly.score());
        assertEquals(1, logOnly.alerts().size());
        assertEquals(Verdict.BLOCK, e.evaluate(event("1.1.1.1", "/d", "")).verdict());
        // SUSPICIOUS input scores half of the rule score.
        DetectionEngine s = engine("alert http any -> any (sqlcheck; score:6; id:1;)", DetectionEngine.Thresholds.defaults());
        assertEquals(3, s.evaluate(new HttpEvent(1, "1.1.1.1", null, "GET", "/", 200, 0, "", Map.of("n", "O'Brien"))).score());
    }

    @Test
    @DisplayName("UT-ENG-010 [RF-06 RF-07] default rule ID, log and block actions, all conditions required, unusual thresholds")
    void ut_eng_010() throws Exception {
        DetectionEngine.Thresholds d = DetectionEngine.Thresholds.defaults();
        HttpEvent e = event("1.2.3.4", "/p?a=x", "agent");
        // A rule without id is named after its own line (line 1 here).
        assertEquals("line1", engine("alert http any -> any (uri contains \"/p\"; score:2;)", d).evaluate(e).alerts().get(0).ruleId());
        // A log rule records the alert but adds no score.
        EventResult logged = engine("log http any -> any (uri contains \"/p\"; score:9; id:1;)", d).evaluate(e);
        assertEquals(1, logged.alerts().size());
        assertEquals(0, logged.score());
        assertEquals(Verdict.LOG, logged.verdict());
        // A block rule forces BLOCK although its score is below the threshold.
        EventResult blocked = engine("block http any -> any (uri contains \"/p\"; score:1; id:1;)", d).evaluate(e);
        assertEquals(1, blocked.score());
        assertEquals(Verdict.BLOCK, blocked.verdict());
        // Every condition must hold.
        String both = "alert http any -> any (uri contains \"/p\"; user_agent contains \"nope\"; id:1;)";
        assertTrue(engine(both, d).evaluate(e).alerts().isEmpty());
        // Thresholds are not validated: alert above block still decides BLOCK first, and zero alerts everything.
        assertEquals(Verdict.BLOCK, engine("alert http any -> any (uri contains \"/p\"; score:3; id:1;)",
                new DetectionEngine.Thresholds(10, 3)).evaluate(e).verdict());
        assertEquals(Verdict.BLOCK, engine("alert http any -> any (uri contains \"nothing\"; id:1;)",
                new DetectionEngine.Thresholds(0, 0)).evaluate(e).verdict());
    }
}
