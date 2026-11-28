package waflite.web;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class JsonTest {

    @Test
    @DisplayName("UT-WEB-001 [RF-10b] the JSON writer escapes quotes, backslashes and control characters and keeps key order")
    void ut_web_001() {
        assertEquals("{\"b\":1,\"a\":[true,null,\"x\"]}", Json.write(Json.map("b", 1, "a", java.util.Arrays.asList(true, null, "x"))));
        assertEquals("\"a\\\"b\\\\c\\nd\\u0001\"", Json.write("a\"b\\c\nd\u0001"));
        assertEquals("\"\\u2028\"", Json.write("\u2028"));
        assertEquals("0.500000", Json.write(0.5));
        assertEquals("null", Json.write(Double.NaN));
        assertEquals("[]", Json.write(List.of()));
    }

    @Test
    @DisplayName("UT-WEB-002 [RF-10b] form fields are decoded exactly once, so a pasted request keeps its own percent signs")
    void ut_web_002() {
        var m = WebServer.form("input=GET+%2Fa%3Fq%3D%2527&alert=3");
        assertEquals("GET /a?q=%27", m.get("input"));
        assertEquals("3", m.get("alert"));
    }
}
