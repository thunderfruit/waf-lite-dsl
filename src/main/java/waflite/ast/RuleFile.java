package waflite.ast;

import java.util.List;

/** Root of the AST: the rules of one file in source order. */
public record RuleFile(List<Rule> rules) {
}
