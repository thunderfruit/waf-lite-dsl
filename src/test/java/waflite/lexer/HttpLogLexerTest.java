package waflite.lexer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class HttpLogLexerTest {

    private static final String LINE = "192.168.56.11 - - [20/Oct/2026:10:00:05 -0500] \"GET /products.php?id=42&sort=price HTTP/1.1\""
            + " 200 3301 \"-\" \"Mozilla/5.0 (Windows NT 10.0)\"";

    @Test
    @DisplayName("UT-LEX-101 [RF-05] a combined-format line yields IP, timestamp, method, URI, status, size, user agent")
    void ut_lex_101() {
        ReadResult r = HttpLogReader.read(LINE + "\n");
        assertTrue(r.malformed().isEmpty(), r.malformed().toString());
        HttpEvent e = r.events().get(0);
        assertEquals("192.168.56.11", e.clientIp());
        assertEquals("2026-10-20T10:00:05-05:00", e.timestamp().toString());
        assertEquals("GET", e.method());
        assertEquals("/products.php?id=42&sort=price", e.uri());
        assertEquals(200, e.status());
        assertEquals(3301, e.size());
        assertEquals("Mozilla/5.0 (Windows NT 10.0)", e.userAgent());
        assertEquals(1, e.lineNumber());
    }

    @Test
    @DisplayName("UT-LEX-102 [RF-05 RNF-04] a malformed line is reported with its line number and does not stop the run")
    void ut_lex_102() throws Exception {
        ReadResult r = HttpLogReader.read(Files.readString(Path.of("data/samples/access-attacks.log")));
        assertEquals(6, r.events().size());
        assertEquals(1, r.malformed().size());
        assertEquals(7, r.malformed().get(0).line());
        // The same through the common format (no referer or user agent) and a last line without newline.
        ReadResult mix = HttpLogReader.read("1.2.3.4 - - [01/Jan/2026:00:00:00 +0000] \"GET / HTTP/1.1\" 200 5\n"
                + "garbage here\n\n" + LINE);
        assertEquals(2, mix.events().size());
        assertEquals(1, mix.malformed().size());
        assertEquals(2, mix.malformed().get(0).line());
        assertEquals(4, mix.events().get(1).lineNumber());
    }

    @Test
    @DisplayName("UT-LEX-105 [RF-05] a lone \"-\" request (Apache timeout, status 408) is an event without a URI; a lone method is still malformed")
    void ut_lex_105() {
        ReadResult r = HttpLogReader.read("1.2.3.4 - - [01/Jan/2026:00:00:00 +0000] \"-\" 408 - \"-\" \"-\"\n"
                + "1.2.3.4 - - [01/Jan/2026:00:00:01 +0000] \"GET\" 200 5\n" + LINE);
        assertEquals(2, r.events().size());
        assertEquals(1, r.malformed().size());
        assertEquals(2, r.malformed().get(0).line());
        HttpEvent empty = r.events().get(0);
        assertEquals("-", empty.method());
        assertEquals("-", empty.uri());
        assertEquals(408, empty.status());
        assertEquals(0, empty.size());
        assertEquals(3, r.events().get(1).lineNumber());
    }

    @Test
    @DisplayName("UT-LEX-103 [RF-05] GET query parameters are extracted and URL-decoded")
    void ut_lex_103() {
        HttpEvent e = HttpLogReader.read("1.2.3.4 - - [01/Jan/2026:00:00:00 +0000] \"GET /s?q=union+station&x=%27%20or%201%3D1&y HTTP/1.1\" 200 0 \"-\" \"-\"\n")
                .events().get(0);
        assertEquals("union station", e.params().get("q"));
        assertEquals("' or 1=1", e.params().get("x"));
        assertEquals("", e.params().get("y"));
        assertEquals("a b%zz", Urls.decode("a+b%zz"));
        assertEquals("é", Urls.decode("%C3%A9"));
    }

    @Test
    @DisplayName("UT-LEX-104 [RF-05] double-encoded parameters are decoded until stable, capped at three passes")
    void ut_lex_104() {
        assertEquals("' or 1=1", Urls.decodeAll("%2527%2520or%25201%253D1"));
        assertEquals("100%", Urls.decodeAll("100%25"));
        assertEquals("%41", Urls.decodeAll("%25252541"), "four layers: only three passes are applied");
        HttpEvent e = HttpLogReader.read("1.2.3.4 - - [01/Jan/2026:00:00:00 +0000] \"GET /s?x=%2527%2520or%25201%253D1 HTTP/1.1\" 200 0 \"-\" \"-\"\n")
                .events().get(0);
        assertEquals("' or 1=1", e.params().get("x"));
    }
}
