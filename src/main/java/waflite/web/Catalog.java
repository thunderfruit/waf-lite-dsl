package waflite.web;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;
import waflite.Pipeline;
import waflite.ast.Diagnostic;
import waflite.eval.Evaluator;
import waflite.lexer.HttpEvent;
import waflite.lexer.ReadResult;

/** What the web interface can offer: example inputs, rule files and training sources, all read from the project folder. */
final class Catalog {

    /**
     * @param kind    {@code log} or {@code raw}
     * @param labeled whether attack labels exist, so verdicts can be marked right or wrong
     * @param limit   how many requests to take from each side of a labeled set; 0 means all
     */
    record Example(String id, String title, String description, String kind, boolean labeled, String benign,
                   String attacks, String labels, int limit) {
    }

    private static final String SAMPLES = "data/samples/";
    private static final String CSIC = "data/datasets/csic2010/";

    static final List<Example> EXAMPLES = List.of(
            new Example("samples-attacks", "Ataques en un log de acceso",
                    "Seis líneas con ataques y una línea mal formada, escritas a mano.", "log", false,
                    null, SAMPLES + "access-attacks.log", null, 0),
            new Example("samples-benign", "Tráfico normal en un log",
                    "Seis líneas normales: no debería salir ninguna alerta.", "log", false,
                    null, SAMPLES + "access-benign.log", null, 0),
            new Example("samples-raw", "Tres peticiones crudas",
                    "Un GET y un POST normales y un POST con inyección SQL en el cuerpo.", "raw", false,
                    null, SAMPLES + "requests-raw.txt", null, 0),
            new Example("eval-set", "Conjunto pequeño etiquetado",
                    "Peticiones normales y 102 ataques con su tipo. Cada veredicto se marca como correcto o no.", "raw", true,
                    SAMPLES + "eval/benign.txt", SAMPLES + "eval/attacks.txt", SAMPLES + "eval/attacks.labels", 0),
            new Example("csic-slice", "CSIC 2010: 200 normales y 200 anómalas",
                    "Del conjunto de prueba, que el sistema no vio al aprender. Mezcladas y etiquetadas.", "raw", true,
                    CSIC + "normalTrafficTest.txt", CSIC + "anomalousTrafficTest.txt", CSIC + "attacks.labels", 200),
            new Example("csic-full", "CSIC 2010: conjunto de prueba completo",
                    "Decenas de miles de peticiones etiquetadas. Tarda unos segundos.", "raw", true,
                    CSIC + "normalTrafficTest.txt", CSIC + "anomalousTrafficTest.txt", CSIC + "attacks.labels", 0));

    /** Normal traffic the system can learn from. */
    record Source(String id, String title, String file) {
    }

    static final List<Source> LEARN_SOURCES = List.of(
            new Source("eval-benign", "Tráfico normal pequeño", SAMPLES + "eval/benign.txt"),
            new Source("csic-train", "CSIC 2010: tráfico normal de entrenamiento", CSIC + "normalTrafficTraining.txt"));

    private final Path root;

    Catalog(Path root) {
        this.root = root;
    }

    Example example(String id) {
        return EXAMPLES.stream().filter(e -> e.id().equals(id)).findFirst()
                .orElseThrow(() -> new IllegalArgumentException("unknown example: " + id));
    }

    Source learnSource(String id) {
        return LEARN_SOURCES.stream().filter(s -> s.id().equals(id)).findFirst()
                .orElseThrow(() -> new IllegalArgumentException("unknown training source: " + id));
    }

    boolean exists(String file) {
        return file == null || Files.isReadable(root.resolve(file));
    }

    boolean available(Example e) {
        return exists(e.benign()) && exists(e.attacks()) && exists(e.labels());
    }

    String read(String file) throws IOException {
        if (!exists(file)) {
            throw new IOException("missing file " + file + " (datasets are not in the repository: see data/datasets/README.md)");
        }
        return Files.readString(root.resolve(file));
    }

    /** Names of the rule files (only files inside {@code data/rules}, so a request can never name another path). */
    List<String> ruleFiles() {
        try (Stream<Path> s = Files.list(root.resolve("data/rules"))) {
            return s.map(p -> p.getFileName().toString()).filter(n -> n.endsWith(".rules")).sorted().toList();
        } catch (IOException e) {
            return List.of();
        }
    }

    String ruleText(String name) throws IOException {
        if (!ruleFiles().contains(name)) {
            throw new IllegalArgumentException("unknown rule file: " + name);
        }
        return Files.readString(root.resolve("data/rules").resolve(name));
    }

    /** Names of the saved evaluation results (CSV files in {@code results}). */
    List<String> savedResults() {
        try (Stream<Path> s = Files.list(root.resolve("results"))) {
            return s.map(p -> p.getFileName().toString()).filter(n -> n.endsWith(".csv")).sorted().toList();
        } catch (IOException e) {
            return List.of();
        }
    }

    String savedResult(String name) throws IOException {
        if (!savedResults().contains(name)) {
            throw new IllegalArgumentException("unknown result file: " + name);
        }
        return Files.readString(root.resolve("results").resolve(name));
    }

    /** Events and malformed lines of an unlabeled example. */
    ReadResult loadPlain(Example e) throws IOException {
        return Pipeline.read(read(e.attacks()), e.kind().equals("raw"));
    }

    /**
     * A labeled example: normal and attack requests alternating, numbered 1..N (each source file counts its own
     * lines, so the original numbers would repeat). The labels come from the file, not from the detector.
     */
    List<Evaluator.Labeled> loadLabeled(Example e) throws IOException {
        List<HttpEvent> benign = Pipeline.read(read(e.benign()), true).events();
        List<HttpEvent> attacks = Pipeline.read(read(e.attacks()), true).events();
        List<String> labels = Files.readAllLines(root.resolve(e.labels())).stream().filter(s -> !s.isBlank()).map(String::trim).toList();
        if (e.limit() > 0) {
            benign = benign.subList(0, Math.min(e.limit(), benign.size()));
            attacks = attacks.subList(0, Math.min(e.limit(), Math.min(attacks.size(), labels.size())));
            labels = labels.subList(0, attacks.size());
        }
        List<Evaluator.Labeled> data = Pipeline.label(benign, attacks, labels);
        List<Evaluator.Labeled> normal = data.subList(0, benign.size());
        List<Evaluator.Labeled> bad = data.subList(benign.size(), data.size());
        List<Evaluator.Labeled> mixed = new ArrayList<>(data.size());
        for (int i = 0; i < Math.max(normal.size(), bad.size()); i++) {
            if (i < bad.size()) {
                mixed.add(renumber(bad.get(i), mixed.size() + 1));
            }
            if (i < normal.size()) {
                mixed.add(renumber(normal.get(i), mixed.size() + 1));
            }
        }
        return mixed;
    }

    private static Evaluator.Labeled renumber(Evaluator.Labeled l, long n) {
        HttpEvent h = l.event();
        return new Evaluator.Labeled(new HttpEvent(n, h.clientIp(), h.timestamp(), h.method(), h.uri(), h.status(), h.size(),
                h.userAgent(), h.params()), l.label());
    }

    /** For the summary: how many lines each reader skipped. */
    static List<Diagnostic> none() {
        return List.of();
    }
}
