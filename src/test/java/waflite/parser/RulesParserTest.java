package waflite.parser;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import waflite.ast.Option;
import waflite.ast.Rule;

class RulesParserTest {

    private static final String RULE =
            "alert http any -> any (msg:\"SQLi\"; uri contains \"union select\" nocase; score:5; sqlcheck;)";

    @Test
    @DisplayName("UT-PAR-001 [RF-02] a valid rule file parses without errors")
    void ut_par_001() {
        RuleParser.Result r = RuleParser.parse(RULE + "\n# comment\n" + RULE.replace("alert", "log"));
        assertTrue(r.ok(), r.errors().toString());
        assertEquals(2, r.ast().rules().size());
        assertTrue(RuleParser.parse("").ok());
    }

    @Test
    @DisplayName("UT-PAR-002 [RF-02 RNF-04] a syntax error reports line, column and expected tokens")
    void ut_par_002() {
        RuleParser.Result r = RuleParser.parse("alert http any -> any (msg \"x\";)\nalert http any any");
        assertFalse(r.ok());
        String message = r.errors().get(0).toString();
        assertTrue(message.startsWith("1:28: syntax error: found STRING"), message);
        assertTrue(message.contains("COLON") && message.contains("CONTAINS"), message);
        RuleParser.Result eof = RuleParser.parse("alert http any -> any (msg:\"x\";");
        assertTrue(eof.errors().get(0).message().contains("found end of file"), eof.errors().toString());
    }

    @Test
    @DisplayName("UT-PAR-003 [RF-03] the AST of data/samples/sample.rules matches the golden file")
    void ut_par_003() throws Exception {
        String text = Files.readString(Path.of("data/samples/sample.rules"));
        RuleParser.Result r = RuleParser.parse(text);
        assertTrue(r.ok(), r.errors().toString());
        String golden = Files.readString(Path.of("src/test/resources/golden/sample.rules.ast.txt")).strip();
        assertEquals(golden, r.ast().toString());
    }

    @Test
    @DisplayName("UT-PAR-004 [RF-03] option values have typed AST nodes (string, number, flag)")
    void ut_par_004() {
        Rule rule = RuleParser.parse(RULE).ast().rules().get(0);
        assertTrue(rule.options().get(0) instanceof Option.StringOption);
        assertTrue(rule.options().get(1) instanceof Option.Condition c && c.nocase());
        assertTrue(rule.options().get(2) instanceof Option.NumberOption n && n.value() == 5);
        assertTrue(rule.options().get(3) instanceof Option.FlagOption);
    }
}
