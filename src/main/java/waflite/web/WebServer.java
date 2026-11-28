package waflite.web;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.Executors;
import waflite.Pipeline;

/**
 * The web interface (RF-10b): the JDK's own HTTP server on the loopback address, serving {@code ui/index.html} and a
 * small JSON API over {@link Service}. No dependencies. Input arrives as form fields, so no JSON parser is needed.
 *
 * <p>Two guards protect a local server from web pages the user happens to open: the Host header must be the loopback
 * address (against DNS rebinding) and every POST must carry {@code X-WafLite: 1}, a header a foreign page cannot send
 * without a CORS preflight, which this server never grants.
 */
public final class WebServer {

    private static final int MAX_BODY = 64 * 1024 * 1024;

    private final HttpServer http;
    private final Service service;
    private final Path index;

    private WebServer(HttpServer http, Service service, Path index) {
        this.http = http;
        this.service = service;
        this.index = index;
    }

    /** Starts the server for the project folder {@code root}; port 0 picks a free one. */
    public static WebServer start(Path root, int port) throws IOException {
        HttpServer http = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), port), 0);
        WebServer s = new WebServer(http, new Service(root), root.resolve("ui/index.html"));
        http.createContext("/", s::handle);
        http.setExecutor(Executors.newFixedThreadPool(4, r -> {
            Thread t = new Thread(r, "waflite-http");
            t.setDaemon(true);
            return t;
        }));
        http.start();
        return s;
    }

    public int port() {
        return http.getAddress().getPort();
    }

    public void stop() {
        http.stop(0);
        service.close();
    }

    private void handle(HttpExchange x) throws IOException {
        try {
            String host = x.getRequestHeaders().getFirst("Host");
            if (host == null || !(host.startsWith("127.0.0.1:") || host.startsWith("localhost:"))) {
                send(x, 403, "text/plain", "forbidden host");
                return;
            }
            boolean post = x.getRequestMethod().equals("POST");
            if (post && !"1".equals(x.getRequestHeaders().getFirst("X-WafLite"))) {
                send(x, 403, "text/plain", "missing X-WafLite header");
                return;
            }
            if (!post && !x.getRequestMethod().equals("GET")) {
                send(x, 405, "text/plain", "method not allowed");
                return;
            }
            String path = x.getRequestURI().getPath();
            Map<String, String> p = form(x.getRequestURI().getRawQuery());
            if (post) {
                byte[] body = x.getRequestBody().readNBytes(MAX_BODY + 1);
                if (body.length > MAX_BODY) {
                    send(x, 413, "text/plain", "request too large");
                    return;
                }
                p.putAll(form(new String(body, StandardCharsets.UTF_8)));
            }
            if (path.equals("/") || path.equals("/index.html")) {
                if (!Files.isReadable(index)) {
                    send(x, 404, "text/plain", "ui/index.html not found: run from the project folder");
                    return;
                }
                send(x, 200, "text/html; charset=utf-8", Files.readString(index));
                return;
            }
            send(x, 200, "application/json; charset=utf-8", Json.write(api(path, post, p)));
        } catch (Pipeline.RuleErrors e) {
            send(x, 400, "application/json; charset=utf-8", Json.write(Json.map("error", "rules", "errors", ruleErrors(e))));
        } catch (IllegalArgumentException e) {
            send(x, 400, "application/json; charset=utf-8", Json.write(Json.map("error", e.getMessage())));
        } catch (RuntimeException | IOException e) {
            send(x, 500, "application/json; charset=utf-8", Json.write(Json.map("error", String.valueOf(e.getMessage()))));
        }
    }

    private static Object ruleErrors(Pipeline.RuleErrors e) {
        return e.diagnostics().stream().map(d -> (Object) Json.map("line", d.line(), "column", d.column(), "message", d.message())).toList();
    }

    private Object api(String path, boolean post, Map<String, String> p) throws IOException, Pipeline.RuleErrors {
        switch (path) {
            case "/api/meta":
                return service.meta();
            case "/api/rules/file":
                return Json.map("name", p.get("name"), "text", service.ruleText(p.getOrDefault("name", "")));
            case "/api/results/file":
                return service.savedResult(p.getOrDefault("name", ""));
            case "/api/rules/validate":
                return service.validate(p.getOrDefault("rulesText", ""));
            case "/api/analyze":
                return started(post, service.startAnalyze(p));
            case "/api/eval":
                return started(post, service.startEval(p));
            case "/api/learn":
                return started(post, service.startLearn(p));
            case "/api/learn/clear":
                needPost(post);
                service.forget();
                return Json.map("ok", true);
            default:
                break;
        }
        String[] part = path.split("/");
        if (part.length >= 4 && part[1].equals("api") && part[2].equals("jobs")) {
            Service.Job job = service.job(part[3]);
            String what = part.length > 4 ? part[4] : "";
            switch (what) {
                case "":
                    return job.status();
                case "summary":
                    return service.summary(job);
                case "events":
                    return service.events(job, p.getOrDefault("filter", "all"), num(p, "offset", 0), Math.min(num(p, "limit", 100), 500));
                case "event":
                    return service.detail(job, num(p, "index", 0));
                case "cancel":
                    needPost(post);
                    service.cancel(job.id);
                    return Json.map("ok", true);
                default:
                    break;
            }
        }
        throw new IllegalArgumentException("unknown path " + path);
    }

    private static Object started(boolean post, Service.Job job) {
        needPost(post);
        return job.status();
    }

    private static void needPost(boolean post) {
        if (!post) {
            throw new IllegalArgumentException("this call needs POST");
        }
    }

    private static int num(Map<String, String> p, String key, int fallback) {
        try {
            return p.containsKey(key) ? Integer.parseInt(p.get(key)) : fallback;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(key + " must be a whole number");
        }
    }

    /** Form fields, decoded exactly once (the text of a request must not be decoded twice). */
    static Map<String, String> form(String text) {
        Map<String, String> m = new LinkedHashMap<>();
        if (text == null || text.isEmpty()) {
            return m;
        }
        for (String pair : text.split("&")) {
            int eq = pair.indexOf('=');
            if (!pair.isEmpty()) {
                m.putIfAbsent(URLDecoder.decode(eq < 0 ? pair : pair.substring(0, eq), StandardCharsets.UTF_8),
                        eq < 0 ? "" : URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8));
            }
        }
        return m;
    }

    private static void send(HttpExchange x, int status, String type, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        x.getResponseHeaders().set("Content-Type", type);
        x.getResponseHeaders().set("Cache-Control", "no-store");
        x.sendResponseHeaders(status, bytes.length);
        try (var out = x.getResponseBody()) {
            out.write(bytes);
        }
    }
}
