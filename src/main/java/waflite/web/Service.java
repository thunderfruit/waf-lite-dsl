package waflite.web;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Predicate;
import waflite.Pipeline;
import waflite.ast.Diagnostic;
import waflite.ast.Option;
import waflite.ast.Rule;
import waflite.ast.RuleFile;
import waflite.engine.Alert;
import waflite.engine.DetectionEngine;
import waflite.engine.EventResult;
import waflite.engine.FreeTextLearner;
import waflite.engine.Learned;
import waflite.engine.TrafficProfile;
import waflite.engine.Verdict;
import waflite.eval.Detectors;
import waflite.eval.Evaluator;
import waflite.lexer.HttpEvent;
import waflite.lexer.ReadResult;
import waflite.lexer.Urls;
import waflite.sql.SqlInjectionCheck;
import waflite.sql.SqlVerdict;

/**
 * What the web interface does, without any HTTP: analyze, evaluate and learn run as background jobs so the
 * interface can show real progress; results stay in memory (the last few jobs). One job runs at a time.
 */
final class Service {

    /** One background job and its live progress. */
    static final class Job {
        final String id;
        final String kind;
        volatile String state = "queued";
        volatile int pct;
        volatile String phase = "";
        volatile long done;
        volatile long total;
        volatile String error;
        volatile boolean cancelled;
        volatile Object result;
        final AtomicInteger block = new AtomicInteger();
        final AtomicInteger alert = new AtomicInteger();
        final AtomicInteger log = new AtomicInteger();
        final AtomicInteger clean = new AtomicInteger();

        Job(String id, String kind) {
            this.id = id;
            this.kind = kind;
        }

        Map<String, Object> status() {
            return Json.map("id", id, "kind", kind, "state", state, "pct", pct, "phase", phase, "done", done, "total", total,
                    "counts", Json.map("block", block.get(), "alert", alert.get(), "log", log.get(), "clean", clean.get()),
                    "error", error);
        }
    }

    /** The finished analysis of one input, kept so the interface can page through it and open single events. */
    record Analysis(List<EventResult> results, List<Diagnostic> malformed, int malformedCount, Map<Long, String> labels,
                    DetectionEngine.Thresholds th, String rulesName, String source, boolean learnedUsed,
                    boolean fingerprint, Set<String> freeText, List<int[]> rows) {
    }

    private interface Task {
        void run(Job job) throws Exception;
    }

    private static final int KEEP_JOBS = 8;

    private final Catalog catalog;
    private final ExecutorService executor = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "waflite-job");
        t.setDaemon(true);
        return t;
    });
    private final Map<String, Job> jobs = new LinkedHashMap<>() {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, Job> eldest) {
            return size() > KEEP_JOBS;
        }
    };
    private int nextJob = 1;
    private volatile Learned learned = Learned.none();
    private volatile Map<String, Object> learnedInfo;

    Service(Path root) {
        this.catalog = new Catalog(root);
    }

    void close() {
        executor.shutdownNow();
    }

    // ---- catalog and rules -------------------------------------------------------------------------------------

    Map<String, Object> meta() {
        List<Object> examples = new ArrayList<>();
        for (Catalog.Example e : Catalog.EXAMPLES) {
            examples.add(Json.map("id", e.id(), "title", e.title(), "description", e.description(), "kind", e.kind(),
                    "labeled", e.labeled(), "available", catalog.available(e)));
        }
        List<Object> sources = new ArrayList<>();
        for (Catalog.Source s : Catalog.LEARN_SOURCES) {
            sources.add(Json.map("id", s.id(), "title", s.title(), "available", catalog.exists(s.file())));
        }
        List<Object> sets = new ArrayList<>();
        for (Catalog.Example e : Catalog.EXAMPLES) {
            if (e.labeled()) {
                sets.add(Json.map("id", e.id(), "title", e.title(), "available", catalog.available(e)));
            }
        }
        return Json.map("rules", catalog.ruleFiles(), "examples", examples, "learnSources", sources, "evalSets", sets,
                "saved", catalog.savedResults(), "learned", learnedInfo, "defaults", Json.map("alert", 3, "block", 10));
    }

    String ruleText(String name) throws IOException {
        return catalog.ruleText(name);
    }

    /** Parses and checks rule text; on success also lists the rules (id, message, score) for the rules table. */
    Map<String, Object> validate(String text) {
        try {
            RuleFile file = Pipeline.loadRules(text);
            List<Object> rules = new ArrayList<>();
            for (Rule r : file.rules()) {
                String id = "line" + r.line();
                String msg = "";
                long score = 1;
                for (Option o : r.options()) {
                    if (o instanceof Option.NumberOption n && n.name().equals("id")) {
                        id = Long.toString(n.value());
                    } else if (o instanceof Option.NumberOption n && n.name().equals("score")) {
                        score = n.value();
                    } else if (o instanceof Option.StringOption s && s.name().equals("msg")) {
                        msg = s.value();
                    }
                }
                rules.add(Json.map("id", id, "msg", msg, "score", score, "action", r.action().name().toLowerCase(), "line", r.line()));
            }
            return Json.map("ok", true, "count", rules.size(), "rules", rules, "errors", List.of());
        } catch (Pipeline.RuleErrors e) {
            return Json.map("ok", false, "count", 0, "rules", List.of(), "errors", diagnostics(e.diagnostics()));
        }
    }

    Map<String, Object> savedResult(String name) throws IOException {
        List<Object> rows = new ArrayList<>();
        String[] lines = catalog.savedResult(name).split("\n");
        String[] head = lines[0].split(",");
        for (int i = 1; i < lines.length; i++) {
            if (lines[i].isBlank()) {
                continue;
            }
            String[] c = lines[i].split(",");
            Map<String, Object> row = new LinkedHashMap<>();
            for (int k = 0; k < head.length && k < c.length; k++) {
                row.put(head[k], k < 2 ? c[k] : Double.parseDouble(c[k]));
            }
            rows.add(row);
        }
        return Json.map("name", name, "rows", rows);
    }

    private static List<Object> diagnostics(List<Diagnostic> list) {
        List<Object> out = new ArrayList<>();
        list.forEach(d -> out.add(Json.map("line", d.line(), "column", d.column(), "message", d.message())));
        return out;
    }

    // ---- jobs ------------------------------------------------------------------------------------------------

    synchronized Job job(String id) {
        Job j = jobs.get(id);
        if (j == null) {
            throw new IllegalArgumentException("unknown job: " + id);
        }
        return j;
    }

    void cancel(String id) {
        job(id).cancelled = true;
    }

    private synchronized Job submit(String kind, Task task) {
        Job job = new Job("j" + nextJob++, kind);
        jobs.put(job.id, job);
        executor.submit(() -> {
            job.state = "running";
            try {
                task.run(job);
                job.state = job.cancelled ? "cancelled" : "done";
                job.pct = job.cancelled ? job.pct : 100;
            } catch (CancellationException e) {
                job.state = "cancelled";
            } catch (Exception | OutOfMemoryError e) {
                job.error = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
                job.state = "error";
            }
        });
        return job;
    }

    private RuleFile rulesFor(Map<String, String> p) throws Pipeline.RuleErrors, IOException {
        String text = p.get("rulesText");
        return Pipeline.loadRules(text != null && !text.isBlank() ? text : catalog.ruleText(p.getOrDefault("rules", "default.rules")));
    }

    private static String rulesName(Map<String, String> p) {
        String text = p.get("rulesText");
        return text != null && !text.isBlank() ? "reglas editadas" : p.getOrDefault("rules", "default.rules");
    }

    private static DetectionEngine.Thresholds thresholds(Map<String, String> p) {
        try {
            return new DetectionEngine.Thresholds(Integer.parseInt(p.getOrDefault("alert", "3")), Integer.parseInt(p.getOrDefault("block", "10")));
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("alert and block must be whole numbers");
        }
    }

    private Learned learnedFor(Map<String, String> p) {
        if (!"1".equals(p.get("learned"))) {
            return Learned.none();
        }
        if (learnedInfo == null) {
            throw new IllegalArgumentException("nothing has been learned yet: run the learning first");
        }
        return learned;
    }

    Job startAnalyze(Map<String, String> p) throws Pipeline.RuleErrors, IOException {
        RuleFile rules = rulesFor(p);
        DetectionEngine.Thresholds th = thresholds(p);
        Learned model = learnedFor(p);
        boolean useLearned = "1".equals(p.get("learned"));
        boolean fingerprint = "1".equals(p.get("fingerprint"));
        String exampleId = p.get("example");
        Catalog.Example ex = exampleId == null ? null : catalog.example(exampleId);
        String input = p.get("input");
        boolean raw = "raw".equals(p.get("mode"));
        if (ex == null && (input == null || input.isBlank())) {
            throw new IllegalArgumentException("give an example or some input text");
        }
        if (ex == null && !raw && !"log".equals(p.get("mode"))) {
            throw new IllegalArgumentException("mode must be raw or log");
        }
        if (ex != null && !catalog.available(ex)) {
            throw new IllegalArgumentException("this example needs files that are not in the repository (data/datasets/README.md)");
        }
        String source = ex != null ? ex.title() : p.getOrDefault("name", "texto pegado");
        return submit("analyze", job -> {
            job.phase = "Cargando las reglas";
            job.pct = 5;
            job.phase = "Leyendo las peticiones";
            job.pct = 10;
            List<HttpEvent> events;
            List<Diagnostic> malformed = List.of();
            int malformedCount = 0;
            Map<Long, String> labels = null;
            if (ex != null && ex.labeled()) {
                List<Evaluator.Labeled> data = catalog.loadLabeled(ex);
                events = data.stream().map(Evaluator.Labeled::event).toList();
                labels = new java.util.HashMap<>();
                for (Evaluator.Labeled l : data) {
                    labels.put(l.event().lineNumber(), l.label());
                }
            } else {
                ReadResult in = ex != null ? catalog.loadPlain(ex) : Pipeline.read(input, raw);
                events = in.events();
                malformed = in.malformed();
                malformedCount = malformed.size();
            }
            job.total = events.size();
            job.phase = "Evaluando reglas y gramática SQL";
            DetectionEngine engine = new DetectionEngine(rules.rules(), th, new SqlInjectionCheck(fingerprint), model);
            List<EventResult> results = new ArrayList<>(events.size());
            for (HttpEvent e : events) {
                if (job.cancelled) {
                    return;
                }
                EventResult r = engine.evaluate(e);
                results.add(r);
                count(job, r);
                job.done = results.size();
                job.pct = 15 + (int) (80.0 * results.size() / events.size());
            }
            job.phase = "Armando el informe";
            List<int[]> rows = new ArrayList<>();
            for (int i = 0; i < results.size(); i++) {
                rows.add(new int[] {0, i, (int) results.get(i).event().lineNumber()});
            }
            for (int i = 0; i < malformed.size(); i++) {
                rows.add(new int[] {1, i, malformed.get(i).line()});
            }
            rows.sort(Comparator.<int[]>comparingInt(r -> r[2]).thenComparingInt(r -> r[0]));
            job.result = new Analysis(results, malformed, malformedCount, labels, th, rulesName(p), source, useLearned,
                    fingerprint, model.freeText(), rows);
        });
    }

    private static void count(Job job, EventResult r) {
        switch (shown(r)) {
            case "BLOCK" -> job.block.incrementAndGet();
            case "ALERT" -> job.alert.incrementAndGet();
            case "LOG" -> job.log.incrementAndGet();
            default -> job.clean.incrementAndGet();
        }
    }

    /** What the interface calls the verdict: a LOG with no alerts at all is "LIMPIO". */
    static String shown(EventResult r) {
        if (r.verdict() == Verdict.LOG) {
            return r.alerts().isEmpty() ? "LIMPIO" : "LOG";
        }
        return r.verdict().name();
    }

    Job startEval(Map<String, String> p) throws Pipeline.RuleErrors, IOException {
        RuleFile rules = rulesFor(p);
        DetectionEngine.Thresholds th = thresholds(p);
        Learned model = learnedFor(p);
        boolean useLearned = "1".equals(p.get("learned"));
        Catalog.Example ex = catalog.example(p.getOrDefault("set", ""));
        if (!ex.labeled() || !catalog.available(ex)) {
            throw new IllegalArgumentException("this set cannot be evaluated: it has no labels or its files are missing");
        }
        return submit("eval", job -> {
            job.phase = "Leyendo las peticiones etiquetadas";
            job.pct = 5;
            List<Evaluator.Labeled> data = catalog.loadLabeled(ex);
            Map<String, Predicate<HttpEvent>> detectors = new LinkedHashMap<>();
            Detectors.all(rules, th, model).forEach((name, d) -> detectors.put(name, e -> {
                if (job.cancelled) {
                    throw new CancellationException();
                }
                long n = ++job.done;
                if (n % 256 == 0) {
                    job.pct = 10 + (int) (88.0 * n / job.total);
                }
                return d.test(e);
            }));
            job.total = (long) data.size() * detectors.size();
            job.phase = "Probando cuatro detectores";
            List<Evaluator.Row> rows = Evaluator.evaluate(data, detectors);
            List<Object> out = new ArrayList<>();
            for (Evaluator.Row r : rows) {
                var m = r.metrics();
                out.add(Json.map("method", r.method(), "attackType", r.attackType(), "tp", m.tp(), "fp", m.fp(), "tn", m.tn(),
                        "fn", m.fn(), "tpr", m.tpr(), "fpr", m.fpr(), "precision", m.precision(), "f1", m.f1(), "seconds", r.seconds()));
            }
            long attacks = data.stream().filter(l -> !l.label().equals("benign")).count();
            job.result = Json.map("set", ex.title(), "requests", data.size(), "attacks", attacks, "benign", data.size() - attacks,
                    "rules", rulesName(p), "learned", useLearned, "rows", out);
        });
    }

    Job startLearn(Map<String, String> p) {
        Catalog.Source src = catalog.learnSource(p.getOrDefault("source", ""));
        if (!catalog.exists(src.file())) {
            throw new IllegalArgumentException("this source needs files that are not in the repository (data/datasets/README.md)");
        }
        return submit("learn", job -> {
            job.phase = "Leyendo el tráfico normal";
            job.pct = 5;
            List<HttpEvent> events = Pipeline.read(catalog.read(src.file()), true).events();
            job.total = events.size();
            job.phase = "Buscando campos de texto libre";
            job.pct = 30;
            Set<String> free = FreeTextLearner.learn(events, new SqlInjectionCheck());
            job.phase = "Armando la lista blanca y el perfil de valores";
            job.pct = 70;
            TrafficProfile profile = TrafficProfile.learn(events);
            learned = new Learned(free, profile);
            learnedInfo = Json.map("source", src.title(), "requests", events.size(), "freeText", new ArrayList<>(free),
                    "paths", profile.paths());
            job.result = learnedInfo;
        });
    }

    void forget() {
        learned = Learned.none();
        learnedInfo = null;
    }

    // ---- results of a finished job ----------------------------------------------------------------------------

    private static Analysis analysis(Job job) {
        if (!(job.result instanceof Analysis a)) {
            throw new IllegalArgumentException("job " + job.id + " has no analysis (state " + job.state + ")");
        }
        return a;
    }

    Object summary(Job job) {
        if (!"done".equals(job.state)) {
            throw new IllegalArgumentException("job " + job.id + " is " + job.state);
        }
        if (!(job.result instanceof Analysis)) {
            return job.result;
        }
        Analysis a = analysis(job);
        Map<String, int[]> perRule = new TreeMap<>();
        Map<String, String> messages = new LinkedHashMap<>();
        int[] c = new int[4];
        int tp = 0;
        int fp = 0;
        int tn = 0;
        int fn = 0;
        for (EventResult r : a.results()) {
            String v = shown(r);
            c[v.equals("BLOCK") ? 0 : v.equals("ALERT") ? 1 : v.equals("LOG") ? 2 : 3]++;
            for (Alert al : r.alerts()) {
                perRule.computeIfAbsent(al.ruleId(), k -> new int[1])[0]++;
                messages.putIfAbsent(al.ruleId(), al.message());
            }
            if (a.labels() != null) {
                boolean attack = !"benign".equals(a.labels().get(r.event().lineNumber()));
                boolean positive = r.verdict() != Verdict.LOG;
                if (attack) {
                    if (positive) { tp++; } else { fn++; }
                } else {
                    if (positive) { fp++; } else { tn++; }
                }
            }
        }
        List<Object> rules = new ArrayList<>();
        perRule.forEach((id, n) -> rules.add(Json.map("id", id, "msg", messages.get(id), "hits", n[0])));
        return Json.map("total", a.results().size(), "counts", Json.map("block", c[0], "alert", c[1], "log", c[2], "clean", c[3]),
                "malformed", a.malformedCount(), "perRule", rules, "rules", a.rulesName(), "source", a.source(),
                "learned", a.learnedUsed(), "fingerprint", a.fingerprint(),
                "thresholds", Json.map("alert", a.th().alert(), "block", a.th().block()),
                "labeled", a.labels() == null ? null : Json.map("tp", tp, "fp", fp, "tn", tn, "fn", fn));
    }

    /** One page of the event list; filter "risk" keeps ALERT, BLOCK and unreadable lines. */
    Map<String, Object> events(Job job, String filter, int offset, int limit) {
        Analysis a = analysis(job);
        boolean risk = "risk".equals(filter);
        List<Object> items = new ArrayList<>();
        int total = 0;
        for (int[] row : a.rows()) {
            Map<String, Object> item = row[0] == 0 ? eventItem(a, row[1]) : Json.map("index", -1 - row[1], "line", row[2], "method", "",
                    "uri", a.malformed().get(row[1]).message(), "verdict", "ERROR", "score", 0, "label", null, "outcome", null);
            String v = (String) item.get("verdict");
            if (risk && !(v.equals("BLOCK") || v.equals("ALERT") || v.equals("ERROR"))) {
                continue;
            }
            if (total >= offset && items.size() < limit) {
                items.add(item);
            }
            total++;
        }
        return Json.map("total", total, "offset", offset, "items", items);
    }

    private Map<String, Object> eventItem(Analysis a, int idx) {
        EventResult r = a.results().get(idx);
        String label = a.labels() == null ? null : a.labels().get(r.event().lineNumber());
        String outcome = null;
        if (label != null) {
            boolean attack = !label.equals("benign");
            boolean positive = r.verdict() != Verdict.LOG;
            outcome = attack ? (positive ? "detectado" : "no detectado") : (positive ? "falso positivo" : "correcto");
        }
        String uri = r.event().uri();
        return Json.map("index", idx, "line", r.event().lineNumber(), "method", r.event().method(),
                "uri", uri.length() > 200 ? uri.substring(0, 200) + "..." : uri, "verdict", shown(r), "score", r.score(),
                "label", label, "outcome", outcome);
    }

    /** Everything the event view shows: the fields read, the decoding passes, the rules that fired and the SQL check. */
    Map<String, Object> detail(Job job, int index) {
        Analysis a = analysis(job);
        if (index < 0) {
            Diagnostic d = a.malformed().get(-1 - index);
            return Json.map("error", true, "line", d.line(), "column", d.column(), "message", d.message());
        }
        EventResult r = a.results().get(index);
        HttpEvent e = r.event();
        SqlInjectionCheck sql = new SqlInjectionCheck(a.fingerprint());

        Set<String> hot = new HashSet<>();
        List<Object> hits = new ArrayList<>();
        for (Alert al : r.alerts()) {
            hits.add(Json.map("ruleId", al.ruleId(), "field", al.field(), "message", al.message(), "score", al.score()));
            if (al.field() != null && al.field().startsWith("param:")) {
                hot.add(al.field().substring(6));
            }
        }
        List<Object> sqlList = new ArrayList<>();
        for (Map.Entry<String, String> p : e.params().entrySet()) {
            SqlInjectionCheck.Explanation x = sql.explain(p.getValue());
            if (x.verdict() == SqlVerdict.BENIGN) {
                continue;
            }
            boolean ignored = x.verdict() == SqlVerdict.SUSPICIOUS && a.freeText().contains(p.getKey());
            sqlList.add(Json.map("param", p.getKey(), "verdict", x.verdict().name(), "ignored", ignored, "query", x.query(),
                    "start", x.start(), "end", x.end()));
            if (!ignored) {
                hot.add(p.getKey());
            }
        }

        Map<String, String> rawValues = new LinkedHashMap<>();
        for (String pair : Urls.queryOf(e.uri()).split("&")) {
            int eq = pair.indexOf('=');
            if (!pair.isEmpty()) {
                rawValues.putIfAbsent(Urls.decodeAll(eq < 0 ? pair : pair.substring(0, eq)), eq < 0 ? "" : pair.substring(eq + 1));
            }
        }
        List<Object> decoding = new ArrayList<>();
        decoding.add(Json.map("name", "uri", "passes", passes(e.uri()), "fromBody", false));
        List<Object> fields = new ArrayList<>();
        fields.add(Json.map("kind", "METODO", "text", e.method(), "hot", false));
        int q = e.uri().indexOf('?');
        fields.add(Json.map("kind", "RUTA", "text", q < 0 ? e.uri() : e.uri().substring(0, q), "hot", false));
        for (Map.Entry<String, String> p : e.params().entrySet()) {
            String raw = rawValues.get(p.getKey());
            decoding.add(Json.map("name", p.getKey(), "passes", raw == null ? List.of(p.getValue()) : passes(raw), "fromBody", raw == null));
            fields.add(Json.map("kind", "PARAM", "text", p.getKey(), "hot", false));
            fields.add(Json.map("kind", "VALOR", "text", p.getValue(), "hot", hot.contains(p.getKey())));
        }
        if (e.userAgent() != null && !e.userAgent().isBlank()) {
            fields.add(Json.map("kind", "AGENTE", "text", e.userAgent(), "hot", false));
        }
        if (e.clientIp() != null) {
            fields.add(Json.map("kind", "IP", "text", e.clientIp(), "hot", false));
        }
        String label = a.labels() == null ? null : a.labels().get(e.lineNumber());
        return Json.map("index", index, "line", e.lineNumber(), "method", e.method(), "uri", e.uri(), "verdict", shown(r),
                "score", r.score(), "label", label, "fields", fields, "decoding", decoding, "hits", hits, "sql", sqlList,
                "thresholds", Json.map("alert", a.th().alert(), "block", a.th().block()));
    }

    /** The text as it arrived, then after each further decoding pass (at most three, like the engine). */
    static List<String> passes(String raw) {
        List<String> list = new ArrayList<>();
        String current = raw;
        list.add(current);
        for (int i = 0; i < 3; i++) {
            String next = Urls.decode(current);
            if (next.equals(current)) {
                break;
            }
            list.add(next);
            current = next;
        }
        return list;
    }
}
