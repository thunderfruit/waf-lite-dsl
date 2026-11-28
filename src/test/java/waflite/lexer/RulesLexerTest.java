package waflite.lexer;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.StringReader;
import java.util.ArrayList;
import java.util.List;
import java_cup.runtime.Symbol;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import waflite.parser.RulesSym;

class RulesLexerTest {

    private static List<Symbol> lex(String text, RulesLexer[] holder) throws Exception {
        RulesLexer lexer = new RulesLexer(new StringReader(text));
        holder[0] = lexer;
        List<Symbol> out = new ArrayList<>();
        for (Symbol s = lexer.next_token(); s.sym != RulesSym.EOF; s = lexer.next_token()) {
            out.add(s);
        }
        return out;
    }

    private static List<Integer> types(String text) throws Exception {
        return lex(text, new RulesLexer[1]).stream().map(s -> s.sym).toList();
    }

    @Test
    @DisplayName("UT-LEX-001 [RF-01] keywords such as alert, http, any, contains, nocase")
    void ut_lex_001() throws Exception {
        assertEquals(List.of(RulesSym.ACTION, RulesSym.IDENT, RulesSym.ANY, RulesSym.CONTAINS, RulesSym.NOCASE),
                types("alert http any contains nocase"));
        assertEquals(List.of(RulesSym.ACTION, RulesSym.ACTION), types("log block"));
    }

    @Test
    @DisplayName("UT-LEX-002 [RF-01] IPv4, CIDR and port tokens")
    void ut_lex_002() throws Exception {
        assertEquals(List.of(RulesSym.IPV4, RulesSym.CIDR, RulesSym.ANY, RulesSym.COLON, RulesSym.NUMBER),
                types("10.0.0.1 10.0.0.0/8 any:80"));
    }

    @Test
    @DisplayName("UT-LEX-003 [RF-01] strings, numbers and operators (->, :, ;)")
    void ut_lex_003() throws Exception {
        RulesLexer[] h = new RulesLexer[1];
        List<Symbol> s = lex("-> ( ) : ; \"a\\\"b\" 42", h);
        assertEquals(List.of(RulesSym.ARROW, RulesSym.LPAREN, RulesSym.RPAREN, RulesSym.COLON, RulesSym.SEMI,
                RulesSym.STRING, RulesSym.NUMBER), s.stream().map(x -> x.sym).toList());
        assertEquals("a\"b", s.get(5).value);
        assertEquals(42L, s.get(6).value);
    }

    @Test
    @DisplayName("UT-LEX-004 [RF-01] comments are skipped and line/column positions are correct")
    void ut_lex_004() throws Exception {
        List<Symbol> s = lex("# first line\nalert  http\n   any", new RulesLexer[1]);
        assertEquals(3, s.size());
        assertEquals(2, s.get(0).left);
        assertEquals(1, s.get(0).right);
        assertEquals(8, s.get(1).right);
        assertEquals(3, s.get(2).left);
        assertEquals(4, s.get(2).right);
    }

    @Test
    @DisplayName("UT-LEX-005 [RF-01 RNF-04] an invalid character reports line and column")
    void ut_lex_005() throws Exception {
        RulesLexer[] h = new RulesLexer[1];
        lex("alert\n  @ http \"open", h);
        assertEquals("2:3: illegal character '@'", h[0].errors.get(0).toString());
        assertEquals("2:10: unterminated string", h[0].errors.get(1).toString());
    }
}
