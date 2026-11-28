package waflite.eval;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import waflite.lexer.HttpEvent;

class MetricsTest {

    @Test
    @DisplayName("UT-EVA-001 [RF-11] TPR, FPR, precision and F1 are correct for a fixed confusion matrix")
    void ut_eva_001() {
        Metrics m = new Metrics(8, 2, 18, 2);
        assertEquals(0.8, m.tpr(), 1e-9);
        assertEquals(0.1, m.fpr(), 1e-9);
        assertEquals(0.8, m.precision(), 1e-9);
        assertEquals(0.8, m.f1(), 1e-9);
        Metrics zero = new Metrics(0, 0, 0, 0);
        assertEquals(0, zero.f1());
        assertEquals(0, zero.precision());
    }

    @Test
    @DisplayName("UT-EVA-002 [RF-11 RNF-06] CSV export is identical across two runs on the same input")
    void ut_eva_002() {
        List<Evaluator.Labeled> data = List.of(
                new Evaluator.Labeled(ev("/a?x=1"), "benign"), new Evaluator.Labeled(ev("/b?x=2"), "benign"),
                new Evaluator.Labeled(ev("/c?x=bad"), "sqli"), new Evaluator.Labeled(ev("/d?x=bad2"), "xss"));
        Map<String, Predicate<HttpEvent>> det = new LinkedHashMap<>();
        det.put("bad_in_uri", e -> e.uri().contains("bad"));
        String first = Evaluator.toCsv(Evaluator.evaluate(data, det), false);
        String second = Evaluator.toCsv(Evaluator.evaluate(data, det), false);
        assertEquals(first, second);
        assertEquals("method,attack_type,tp,fp,tn,fn,tpr,fpr,precision,f1\n"
                + "bad_in_uri,all,2,0,2,0,1.0000,0.0000,1.0000,1.0000\n"
                + "bad_in_uri,sqli,1,0,2,0,1.0000,0.0000,1.0000,1.0000\n"
                + "bad_in_uri,xss,1,0,2,0,1.0000,0.0000,1.0000,1.0000\n", first);
    }

    private static HttpEvent ev(String uri) {
        return new HttpEvent(1, null, null, "GET", uri, -1, -1, "", Map.of());
    }
}
