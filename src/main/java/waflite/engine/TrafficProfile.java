package waflite.engine;

import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import waflite.lexer.HttpEvent;
import waflite.lexer.Urls;

/**
 * Allowlist learned from normal traffic: which paths exist, which methods each path accepts, which parameter names
 * each path takes and which non-alphanumeric characters each parameter has carried. A request outside the profile
 * (unknown path, unusual method, unknown parameter) is suspicious, and so is a known parameter with a character it has
 * never carried (for example {@code on/} where only {@code on} and {@code off} were seen).
 *
 * <p>Paths are learned as templates: when more than {@value #WILDCARD_LIMIT} different segments appear at the same place
 * and at least half of them contain a digit (record ids, uploaded file names), that place becomes a wildcard, so {@code /items/9999} fits a profile that saw
 * {@code /items/1} to {@code /items/30}. Places with few segments (fixed routes) stay exact.
 *
 * <p>An empty profile (no training) flags nothing. The training traffic must be clean: an attack inside it would
 * become part of the allowed behaviour.
 */
public final class TrafficProfile {

    /** {@code symbols} maps each parameter name to the non-alphanumeric characters seen in its values. */
    private record Entry(Set<String> methods, Map<String, Set<Character>> symbols) {
    }

    /**
     * More distinct segments than this at one place of the path, mostly with digits, make that place a wildcard. The digit
     * rule keeps a scanner that probes many route names (no digits) from turning the whole site into a wildcard.
     */
    static final int WILDCARD_LIMIT = 20;

    private static final TrafficProfile EMPTY = new TrafficProfile(Map.of(), Set.of());

    private final Map<String, Entry> byPath;
    /** Normalised path prefixes whose next segment is a wildcard, for example {@code /app/items}. */
    private final Set<String> wildcards;

    private TrafficProfile(Map<String, Entry> byPath, Set<String> wildcards) {
        this.byPath = byPath;
        this.wildcards = wildcards;
    }

    /** The path with every wildcard place replaced by {@code *}. */
    private static String normalise(String path, Set<String> wildcards) {
        String[] segments = path.split("/", -1);
        StringBuilder prefix = new StringBuilder();
        for (int i = 1; i < segments.length; i++) {
            String segment = wildcards.contains(prefix.toString()) ? "*" : segments[i];
            prefix.append('/').append(segment);
        }
        return segments.length > 1 ? prefix.toString() : path;
    }

    private static boolean hasDigit(String segment) {
        return segment.chars().anyMatch(Character::isDigit);
    }

    /** Finds the wildcard places level by level, so a wildcard near the root also normalises the levels below it. */
    private static Set<String> findWildcards(List<String> paths) {
        Set<String> wildcards = new HashSet<>();
        for (int depth = 1; ; depth++) {
            Map<String, Set<String>> children = new HashMap<>();
            boolean deeper = false;
            for (String path : paths) {
                String[] segments = path.split("/", -1);
                if (segments.length <= depth) {
                    continue;
                }
                deeper = true;
                String prefix = normalise(String.join("/", java.util.Arrays.copyOfRange(segments, 0, depth)), wildcards);
                children.computeIfAbsent(prefix, k -> new HashSet<>()).add(segments[depth]);
            }
            if (!deeper) {
                return wildcards;
            }
            children.forEach((prefix, seen) -> {
                if (seen.size() > WILDCARD_LIMIT && 2 * seen.stream().filter(TrafficProfile::hasDigit).count() >= seen.size()) {
                    wildcards.add(prefix);
                }
            });
        }
    }

    public static TrafficProfile empty() {
        return EMPTY;
    }

    public static TrafficProfile learn(List<HttpEvent> normalEvents) {
        Map<String, Entry> byPath = new HashMap<>();
        Set<String> wildcards = findWildcards(normalEvents.stream().map(e -> Urls.pathOf(e.uri())).distinct().toList());
        for (HttpEvent e : normalEvents) {
            Entry entry = byPath.computeIfAbsent(normalise(Urls.pathOf(e.uri()), wildcards), k -> new Entry(new HashSet<>(), new HashMap<>()));
            entry.methods().add(e.method());
            e.params().forEach((name, value) -> {
                Set<Character> seen = entry.symbols().computeIfAbsent(name, k -> new HashSet<>());
                value.chars().filter(c -> !Character.isLetterOrDigit(c)).forEach(c -> seen.add((char) c));
            });
        }
        return new TrafficProfile(byPath, wildcards);
    }

    public boolean isEmpty() {
        return byPath.isEmpty();
    }

    public int paths() {
        return byPath.size();
    }

    /** The first way the event leaves the profile ("path", "method" or "param:NAME"), or null if it fits. */
    public String violation(HttpEvent e) {
        if (byPath.isEmpty()) {
            return null;
        }
        Entry entry = byPath.get(normalise(Urls.pathOf(e.uri()), wildcards));
        if (entry == null) {
            return "path";
        }
        if (!entry.methods().contains(e.method())) {
            return "method";
        }
        for (String name : e.params().keySet()) {
            if (!entry.symbols().containsKey(name)) {
                return "param:" + name;
            }
        }
        return null;
    }

    /**
     * The first known parameter whose value has a non-alphanumeric character it never carried in training, as
     * "value:NAME", or null. Unknown paths and parameters are left to {@link #violation}.
     */
    public String valueViolation(HttpEvent e) {
        Entry entry = byPath.get(normalise(Urls.pathOf(e.uri()), wildcards));
        if (entry == null) {
            return null;
        }
        for (Map.Entry<String, String> p : e.params().entrySet()) {
            Set<Character> known = entry.symbols().get(p.getKey());
            if (known != null && p.getValue().chars().anyMatch(c -> !Character.isLetterOrDigit(c) && !known.contains((char) c))) {
                return "value:" + p.getKey();
            }
        }
        return null;
    }
}
