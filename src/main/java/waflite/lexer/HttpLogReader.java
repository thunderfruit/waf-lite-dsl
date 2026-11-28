package waflite.lexer;

import java.io.IOException;
import java.io.Reader;
import java.io.StringReader;
import java.time.OffsetDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import waflite.ast.Diagnostic;

/** Assembles the tokens of {@link HttpLogLexer} into {@link HttpEvent}s, one per log line (RF-05). */
public final class HttpLogReader {

    private static final DateTimeFormatter DATE = DateTimeFormatter.ofPattern("dd/MMM/yyyy:HH:mm:ss Z", Locale.ENGLISH);

    private HttpLogReader() {
    }

    public static ReadResult read(String text) {
        try {
            return read(new StringReader(text));
        } catch (IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    public static ReadResult read(Reader in) throws IOException {
        HttpLogLexer lexer = new HttpLogLexer(in);
        List<HttpEvent> events = new ArrayList<>();
        List<Diagnostic> malformed = new ArrayList<>();
        List<Token> line = new ArrayList<>();
        for (Token t = lexer.yylex(); !t.type().equals("EOF"); t = lexer.yylex()) {
            if (!t.type().equals("EOL")) {
                line.add(t);
                continue;
            }
            if (!line.isEmpty()) {
                assemble(line, events, malformed);
                line.clear();
            }
        }
        return new ReadResult(events, malformed);
    }

    private static void assemble(List<Token> line, List<HttpEvent> events, List<Diagnostic> malformed) {
        Token first = line.get(0);
        for (Token t : line) {
            if (t.type().equals("ERROR")) {
                malformed.add(new Diagnostic(t.line(), t.column(), "malformed log line: unexpected '" + t.text() + "'"));
                return;
            }
        }
        String[] required = {"IP", "IDENT", "USER", "DATE", "METHOD"};
        for (int i = 0; i < required.length; i++) {
            if (i >= line.size() || !line.get(i).type().equals(required[i])) {
                malformed.add(new Diagnostic(first.line(), first.column(), "malformed log line: missing " + required[i]));
                return;
            }
        }
        String ip = line.get(0).text();
        String method = line.get(4).text();
        // Apache writes a lone "-" as the request for connections that sent nothing (timeouts, status 408): no URI.
        boolean emptyRequest = method.equals("-") && (line.size() < 6 || !line.get(5).type().equals("URI"));
        if (!emptyRequest && (line.size() < 6 || !line.get(5).type().equals("URI"))) {
            malformed.add(new Diagnostic(first.line(), first.column(), "malformed log line: missing URI"));
            return;
        }
        String uri = emptyRequest ? "-" : line.get(5).text();
        String status = null;
        String size = null;
        String agent = null;
        for (int i = emptyRequest ? 5 : 6; i < line.size(); i++) {
            Token t = line.get(i);
            switch (t.type()) {
                case "STATUS" -> status = t.text();
                case "SIZE" -> size = t.text();
                case "AGENT" -> agent = t.text();
                default -> { /* VERSION and REFERER are not kept */ }
            }
        }
        if (status == null || size == null) {
            malformed.add(new Diagnostic(first.line(), first.column(), "malformed log line: missing status or size"));
            return;
        }
        OffsetDateTime when;
        try {
            when = OffsetDateTime.parse(line.get(3).text(), DATE);
        } catch (DateTimeParseException e) {
            malformed.add(new Diagnostic(first.line(), first.column(), "malformed log line: bad date '" + line.get(3).text() + "'"));
            return;
        }
        Map<String, String> params = Urls.parseParams(Urls.queryOf(uri));
        events.add(new HttpEvent(first.line(), ip, when, method, uri, (int) number(status), number(size),
                agent == null ? "" : agent, params));
    }

    private static long number(String s) {
        return s.equals("-") ? 0 : Long.parseLong(s);
    }
}
