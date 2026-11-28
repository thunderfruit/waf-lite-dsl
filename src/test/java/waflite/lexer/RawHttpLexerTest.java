package waflite.lexer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class RawHttpLexerTest {

    @Test
    @DisplayName("UT-LEX-201 [RF-05b] a raw HTTP request (CSIC 2010 format) yields method, URI, headers and body")
    void ut_lex_201() {
        ReadResult r = RawHttpReader.read("GET http://localhost:8080/shop/products.jsp?id=42 HTTP/1.1\n"
                + "Host: localhost:8080\nUser-Agent: Mozilla/5.0\n\n");
        assertTrue(r.malformed().isEmpty(), r.malformed().toString());
        HttpEvent e = r.events().get(0);
        assertEquals("GET", e.method());
        assertEquals("/shop/products.jsp?id=42", e.uri());
        assertEquals("Mozilla/5.0", e.userAgent());
        assertEquals("42", e.params().get("id"));
        assertEquals(-1, e.status());
    }

    @Test
    @DisplayName("UT-LEX-202 [RF-05b] form-urlencoded POST body parameters are extracted and URL-decoded")
    void ut_lex_202() throws Exception {
        ReadResult r = RawHttpReader.read(Files.readString(Path.of("data/samples/requests-raw.txt")));
        HttpEvent post = r.events().get(2);
        assertEquals("POST", post.method());
        assertEquals("admin' OR '1'='1", post.params().get("login"));
        assertEquals("x", post.params().get("pwd"));
    }

    @Test
    @DisplayName("UT-LEX-203 [RF-05b RNF-04] several requests in one file are split correctly; a malformed one is reported")
    void ut_lex_203() throws Exception {
        ReadResult r = RawHttpReader.read(Files.readString(Path.of("data/samples/requests-raw.txt")));
        assertEquals(3, r.events().size());
        assertTrue(r.malformed().isEmpty());
        assertEquals(1, r.events().get(0).lineNumber());
        assertEquals(5, r.events().get(1).lineNumber());

        ReadResult bad = RawHttpReader.read("GET /a HTTP/1.1\nHost: x\n\n"
                + "this is not a request\nHost: y\n\n"
                + "POST /b HTTP/1.1\nContent-Type: application/x-www-form-urlencoded\nContent-Length: 99\n\na=1\n\n"
                + "GET /c?z=1 HTTP/1.1\nHost: x\n\n");
        assertEquals(2, bad.events().size());
        assertEquals(2, bad.malformed().size());
        assertEquals("/c?z=1", bad.events().get(1).uri());
        assertTrue(bad.malformed().get(1).message().contains("Content-Length"));
    }
}
