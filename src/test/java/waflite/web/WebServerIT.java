package waflite.web;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.InputStream;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class WebServerIT {

    private static WebServer server;
    private static final HttpClient CLIENT = HttpClient.newHttpClient();

    @BeforeAll
    static void start() throws Exception {
        server = WebServer.start(Path.of("."), 0);
    }

    @AfterAll
    static void stop() {
        server.stop();
    }

    private static String url(String path) {
        return "http://127.0.0.1:" + server.port() + path;
    }

    private static HttpResponse<String> get(String path) throws Exception {
        return CLIENT.send(HttpRequest.newBuilder(URI.create(url(path))).build(), HttpResponse.BodyHandlers.ofString());
    }

    private static HttpResponse<String> post(String path, String form, boolean withHeader) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url(path))).POST(HttpRequest.BodyPublishers.ofString(form))
                .header("Content-Type", "application/x-www-form-urlencoded");
        if (withHeader) {
            b.header("X-WafLite", "1");
        }
        return CLIENT.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    @Test
    @DisplayName("IT-006 [RF-10b] the interface and the API answer on the loopback address, and a job runs from start to summary")
    void it_006() throws Exception {
        HttpResponse<String> page = get("/");
        assertEquals(200, page.statusCode());
        assertTrue(page.body().contains("WAF-Lite"));
        assertTrue(get("/api/meta").body().contains("\"examples\""));

        HttpResponse<String> started = post("/api/analyze", "example=samples-raw", true);
        assertEquals(200, started.statusCode());
        String id = started.body().replaceAll(".*\"id\":\"(j\\d+)\".*", "$1");
        String status = "";
        for (int i = 0; i < 200 && !status.contains("\"state\":\"done\""); i++) {
            Thread.sleep(50);
            status = get("/api/jobs/" + id).body();
        }
        assertTrue(status.contains("\"state\":\"done\""), status);
        assertTrue(get("/api/jobs/" + id + "/summary").body().contains("\"counts\""));
        assertEquals(400, post("/api/analyze", "rulesText=alert+oops", true).statusCode());
    }

    @Test
    @DisplayName("IT-007 [RF-10b] a POST without the X-WafLite header and a request with a foreign Host header are refused")
    void it_007() throws Exception {
        assertEquals(403, post("/api/analyze", "example=samples-raw", false).statusCode());
        try (Socket s = new Socket("127.0.0.1", server.port())) {
            s.getOutputStream().write("GET /api/meta HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
            InputStream in = s.getInputStream();
            String head = new String(in.readNBytes(12), StandardCharsets.US_ASCII);
            assertTrue(head.startsWith("HTTP/1.1 403"), head);
        }
    }
}
