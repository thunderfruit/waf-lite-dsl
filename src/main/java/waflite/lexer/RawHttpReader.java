package waflite.lexer;

import java.io.IOException;
import java.io.Reader;
import java.io.StringReader;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import waflite.ast.Diagnostic;

/** Assembles the tokens of {@link RawHttpLexer} into {@link HttpEvent}s, one per request (RF-05b). */
public final class RawHttpReader {

    private RawHttpReader() {
    }

    public static ReadResult read(String text) {
        try {
            return read(new StringReader(text));
        } catch (IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    public static ReadResult read(Reader in) throws IOException {
        RawHttpLexer lexer = new RawHttpLexer(in);
        List<HttpEvent> events = new ArrayList<>();
        List<Diagnostic> malformed = new ArrayList<>();
        List<Token> request = new ArrayList<>();
        for (Token t = lexer.yylex(); !t.type().equals("EOF"); t = lexer.yylex()) {
            if (!t.type().equals("END")) {
                request.add(t);
            } else if (!request.isEmpty()) {
                assemble(request, events, malformed);
                request.clear();
            }
        }
        return new ReadResult(events, malformed);
    }

    private static void assemble(List<Token> tokens, List<HttpEvent> events, List<Diagnostic> malformed) {
        Token first = tokens.get(0);
        for (Token t : tokens) {
            if (t.type().equals("ERROR")) {
                malformed.add(new Diagnostic(t.line(), t.column(), "malformed request: unexpected '" + t.text() + "'"));
                return;
            }
        }
        if (!first.type().equals("REQUEST_LINE")) {
            malformed.add(new Diagnostic(first.line(), first.column(), "malformed request: no request line"));
            return;
        }
        String[] parts = first.text().split(" ");
        String method = parts[0];
        String target = parts[1];
        Map<String, String> headers = new LinkedHashMap<>();
        String body = null;
        String name = null;
        for (Token t : tokens.subList(1, tokens.size())) {
            switch (t.type()) {
                case "HEADER_NAME" -> {
                    name = t.text().trim().toLowerCase();
                    headers.putIfAbsent(name, "");
                }
                case "HEADER_VALUE" -> headers.put(name, t.text().trim());
                case "BODY" -> body = t.text();
                default -> { }
            }
        }
        long declared = headers.containsKey("content-length") ? Long.parseLong(headers.get("content-length")) : 0;
        long actual = body == null ? 0 : body.length();
        if (declared != actual) {
            malformed.add(new Diagnostic(first.line(), first.column(), "malformed request: Content-Length is "
                    + declared + " but the body has " + actual + " characters"));
            return;
        }
        String path = stripOrigin(target);
        Map<String, String> params = Urls.parseParams(Urls.queryOf(path));
        String type = headers.getOrDefault("content-type", "").toLowerCase();
        if (body != null && type.contains("application/x-www-form-urlencoded")) {
            Urls.parseParams(body).forEach(params::putIfAbsent);
        }
        events.add(new HttpEvent(first.line(), null, null, method, path, -1, -1,
                headers.getOrDefault("user-agent", ""), params));
    }

    /** CSIC 2010 writes absolute URLs ({@code http://host:8080/path}); the event keeps path and query only. */
    private static String stripOrigin(String target) {
        int scheme = target.indexOf("://");
        if (scheme < 0) {
            return target;
        }
        int slash = target.indexOf('/', scheme + 3);
        return slash < 0 ? "/" : target.substring(slash);
    }
}
