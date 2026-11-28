package waflite.engine;

import java.util.Set;

/** Everything the system learns from normal traffic: free-text parameters and the allowlist profile. */
public record Learned(Set<String> freeText, TrafficProfile profile) {

    public static Learned none() {
        return new Learned(Set.of(), TrafficProfile.empty());
    }
}
