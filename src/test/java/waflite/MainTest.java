package waflite;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class MainTest {

    private static int run(ByteArrayOutputStream err, String... args) {
        return Main.run(args, new PrintStream(new ByteArrayOutputStream()), new PrintStream(err));
    }

    @Test
    @DisplayName("UT-CLI-001 [RF-10] missing options give the usage and code 2; unreadable files and bad numbers give code 1")
    void ut_cli_001(@TempDir Path dir) throws Exception {
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        assertEquals(2, run(err));
        assertTrue(err.toString().contains("Usage"));
        assertEquals(2, run(new ByteArrayOutputStream(), "--rules"));
        assertEquals(2, run(new ByteArrayOutputStream(), "rules.txt"));
        Path rules = Files.writeString(dir.resolve("r.rules"), "alert http any -> any (uri contains \"x\"; id:1;)\n");
        assertEquals(2, run(new ByteArrayOutputStream(), "--rules", rules.toString()), "neither --log nor --raw");

        err = new ByteArrayOutputStream();
        assertEquals(1, run(err, "--rules", dir.resolve("missing.rules").toString(), "--log", "x"));
        assertTrue(err.toString().startsWith("error:"));
        err = new ByteArrayOutputStream();
        assertEquals(1, run(err, "--rules", rules.toString(), "--log", dir.resolve("missing.log").toString()));
        assertTrue(err.toString().startsWith("error:"));
        Path log = Files.writeString(dir.resolve("a.log"), "");
        assertEquals(1, run(new ByteArrayOutputStream(), "--rules", rules.toString(), "--log", log.toString(), "--alert", "many"));
        assertEquals(0, run(new ByteArrayOutputStream(), "--rules", rules.toString(), "--log", log.toString()));
    }

    @Test
    @DisplayName("UT-CLI-002 [RF-10] --learn with a file the chosen reader cannot read is an error, not a silent empty profile")
    void ut_cli_002(@TempDir Path dir) throws Exception {
        Path rules = Files.writeString(dir.resolve("r.rules"), "alert http any -> any (uri contains \"x\"; id:1;)\n");
        Path log = Path.of("data/samples/access-benign.log");
        Path raw = Path.of("data/samples/requests-raw.txt");
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        assertEquals(1, run(err, "--rules", rules.toString(), "--log", log.toString(), "--learn", raw.toString()));
        assertTrue(err.toString().contains("no normal requests could be read"));
        assertEquals(0, run(new ByteArrayOutputStream(), "--rules", rules.toString(), "--log", log.toString(), "--learn", log.toString()));
        assertEquals(0, run(new ByteArrayOutputStream(), "--rules", rules.toString(), "--raw", raw.toString(), "--learn", raw.toString()));
    }
}
