package waflite;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import waflite.ast.Diagnostic;
import waflite.ast.RuleFile;
import waflite.engine.DetectionEngine;
import waflite.engine.FreeTextLearner;
import waflite.eval.Detectors;
import waflite.eval.Evaluator;
import waflite.lexer.ReadResult;
import waflite.report.Report;
import waflite.sql.SqlInjectionCheck;

/** Command-line entry point (RF-10). */
public final class Main {

    private static final String USAGE = """
            Usage:
              waf-lite --rules FILE (--log ACCESS_LOG | --raw REQUESTS) [--alert N] [--block N] [--fingerprint] [--learn NORMAL_TRAFFIC]
              waf-lite --eval --rules FILE --benign REQUESTS --attacks REQUESTS [--labels FILE] [--learn NORMAL_REQUESTS] [--out CSV] [--no-timing]
              waf-lite --bench LINES --rules FILE
              waf-lite --serve [--port N]   (web interface at http://127.0.0.1:N, default 8787; run from the project folder)
            """;

    private Main() {
    }

    public static void main(String[] args) {
        System.exit(run(args, System.out, System.err));
    }

    static int run(String[] args, java.io.PrintStream out, java.io.PrintStream err) {
        java.util.Map<String, String> o = new java.util.HashMap<>();
        for (int i = 0; i < args.length; i++) {
            if (!args[i].startsWith("--")) {
                err.print(USAGE);
                return 2;
            }
            boolean flag = args[i].equals("--eval") || args[i].equals("--fingerprint") || args[i].equals("--no-timing")
                    || args[i].equals("--serve");
            if (!flag && i + 1 >= args.length) {
                err.print(USAGE);
                return 2;
            }
            o.put(args[i].substring(2), flag ? "true" : args[++i]);
        }
        if (o.containsKey("serve")) {
            return serve(o, out, err);
        }
        if (!o.containsKey("rules")) {
            err.print(USAGE);
            return 2;
        }
        try {
            RuleFile rules = Pipeline.loadRules(Files.readString(Path.of(o.get("rules"))));
            DetectionEngine.Thresholds th = new DetectionEngine.Thresholds(
                    Integer.parseInt(o.getOrDefault("alert", "3")), Integer.parseInt(o.getOrDefault("block", "10")));
            waflite.engine.Learned free = waflite.engine.Learned.none();
            if (o.containsKey("learn")) {
                // The training traffic has the same format as the input: raw requests for --eval and --raw, logs for --log.
                ReadResult normal = Pipeline.read(Files.readString(Path.of(o.get("learn"))), o.containsKey("eval") || o.containsKey("raw"));
                if (normal.events().isEmpty()) {
                    err.println("error: no normal requests could be read from " + o.get("learn")
                            + " (with --log the file must be an access log; with --raw or --eval, raw requests)");
                    return 1;
                }
                free = new waflite.engine.Learned(FreeTextLearner.learn(normal.events(), new SqlInjectionCheck()),
                        waflite.engine.TrafficProfile.learn(normal.events()));
                out.println("learned from " + normal.events().size() + " normal requests: free-text params " + free.freeText()
                        + ", profile of " + free.profile().paths() + " paths");
            }
            if (o.containsKey("eval")) {
                return eval(o, rules, th, free, out, err);
            }
            if (o.containsKey("bench")) {
                return bench(Long.parseLong(o.get("bench")), rules, th, out);
            }
            boolean raw = o.containsKey("raw");
            if (raw == o.containsKey("log")) {
                err.print(USAGE);
                return 2;
            }
            ReadResult in = Pipeline.read(Files.readString(Path.of(o.get(raw ? "raw" : "log"))), raw);
            Pipeline.Output result = Pipeline.run(rules, in, th, o.containsKey("fingerprint"), free);
            out.print(Report.format(result.results(), result.malformed()));
            return 0;
        } catch (Pipeline.RuleErrors e) {
            for (Diagnostic d : e.diagnostics()) {
                err.println(o.get("rules") + ":" + d);
            }
            return 1;
        } catch (IOException | NumberFormatException e) {
            err.println("error: " + e.getMessage());
            return 1;
        }
    }

    private static int eval(java.util.Map<String, String> o, RuleFile rules, DetectionEngine.Thresholds th,
                            waflite.engine.Learned free, java.io.PrintStream out, java.io.PrintStream err) throws IOException {
        if (!o.containsKey("benign") || !o.containsKey("attacks")) {
            err.print(USAGE);
            return 2;
        }
        ReadResult benign = Pipeline.read(Files.readString(Path.of(o.get("benign"))), true);
        ReadResult attacks = Pipeline.read(Files.readString(Path.of(o.get("attacks"))), true);
        List<String> labels = o.containsKey("labels")
                ? Files.readAllLines(Path.of(o.get("labels"))).stream().filter(s -> !s.isBlank()).map(String::trim).toList()
                : null;
        List<Evaluator.Labeled> data = Pipeline.label(benign.events(), attacks.events(), labels);
        int skipped = benign.malformed().size() + attacks.malformed().size();
        String csv = Evaluator.toCsv(Evaluator.evaluate(data, Detectors.all(rules, th, free)), !o.containsKey("no-timing"));
        if (o.containsKey("out")) {
            Files.writeString(Path.of(o.get("out")), csv);
            out.println("wrote " + o.get("out") + " (" + data.size() + " requests, " + skipped + " malformed skipped)");
        } else {
            out.print(csv);
        }
        return 0;
    }

    private static int serve(java.util.Map<String, String> o, java.io.PrintStream out, java.io.PrintStream err) {
        try {
            int port = Integer.parseInt(o.getOrDefault("port", "8787"));
            waflite.web.WebServer server = waflite.web.WebServer.start(Path.of("."), port);
            out.println("WAF-Lite interface at http://127.0.0.1:" + server.port() + "/  (Ctrl+C to stop)");
            Thread.currentThread().join();
            return 0;
        } catch (NumberFormatException | IOException e) {
            err.println("error: " + e.getMessage());
            return 1;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return 0;
        }
    }

    /** E3: reads and evaluates LINES synthetic access-log lines in batches and reports lines per second. */
    private static int bench(long lines, RuleFile rules, DetectionEngine.Thresholds th, java.io.PrintStream out)
            throws IOException {
        String base = Files.readString(Path.of("data/samples/access-benign.log")) + Files.readString(Path.of("data/samples/access-attacks.log"));
        String[] sample = base.lines().filter(l -> !l.isBlank() && !l.startsWith("this line")).toArray(String[]::new);
        int batch = 10_000;
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < batch; i++) {
            sb.append(sample[i % sample.length]).append('\n');
        }
        String chunk = sb.toString();
        long done = 0;
        long start = System.nanoTime();
        while (done < lines) {
            Pipeline.run(rules, Pipeline.read(chunk, false), th, false);
            done += batch;
        }
        double s = (System.nanoTime() - start) / 1e9;
        Runtime rt = Runtime.getRuntime();
        out.printf(java.util.Locale.ROOT, "lines=%d seconds=%.2f lines_per_second=%.0f heap_used_mb=%d%n", done, s, done / s,
                (rt.totalMemory() - rt.freeMemory()) / (1024 * 1024));
        return 0;
    }
}
