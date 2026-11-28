package waflite.parser;

import java.io.StringReader;
import java.util.ArrayList;
import java.util.List;
import waflite.ast.Diagnostic;
import waflite.ast.RuleFile;
import waflite.lexer.RulesLexer;

/** Facade over the generated lexer and parser: text in, AST and diagnostics out. */
public final class RuleParser {

    /** The AST (null if there were errors) and every lexical or syntax error found. */
    public record Result(RuleFile ast, List<Diagnostic> errors) {
        public boolean ok() {
            return errors.isEmpty();
        }
    }

    private RuleParser() {
    }

    public static Result parse(String text) {
        RulesLexer lexer = new RulesLexer(new StringReader(text));
        RulesParser parser = new RulesParser(lexer);
        RuleFile ast = null;
        try {
            ast = (RuleFile) parser.parse().value;
        } catch (Exception e) {
            // The syntax error is already in parser.errors; an unrecovered error ends the parse.
        }
        List<Diagnostic> errors = new ArrayList<>(lexer.errors);
        errors.addAll(parser.errors);
        errors.sort(java.util.Comparator.comparingInt(Diagnostic::line).thenComparingInt(Diagnostic::column));
        return new Result(errors.isEmpty() ? ast : null, errors);
    }
}
