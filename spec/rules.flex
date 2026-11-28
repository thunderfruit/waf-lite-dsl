/*
 * rules.flex - lexer for the WAF-Lite rule language (RF-01).
 *
 * Example input:
 *   alert http any -> any (msg:"SQLi"; uri contains "union select" nocase; score:5;)
 *
 * Symbols carry line (left) and column (right), both 1-based. Illegal characters do not stop the lexer:
 * they are collected in {@code errors} with their position and skipped (RNF-04).
 */
package waflite.lexer;

import java.util.ArrayList;
import java.util.List;
import java_cup.runtime.Symbol;
import waflite.ast.Diagnostic;
import waflite.parser.RulesSym;

%%

%class RulesLexer
%public
%unicode
%cupsym RulesSym
%cup
%line
%column

%{
  public final List<Diagnostic> errors = new ArrayList<>();

  private Symbol symbol(int type) {
    return new Symbol(type, yyline + 1, yycolumn + 1);
  }

  private Symbol symbol(int type, Object value) {
    return new Symbol(type, yyline + 1, yycolumn + 1, value);
  }

  private static String unescape(String quoted) {
    String body = quoted.substring(1, quoted.length() - 1);
    StringBuilder sb = new StringBuilder();
    for (int i = 0; i < body.length(); i++) {
      char c = body.charAt(i);
      if (c == '\\' && i + 1 < body.length()) {
        char n = body.charAt(++i);
        sb.append(n == 'n' ? '\n' : n == 't' ? '\t' : n);
      } else {
        sb.append(c);
      }
    }
    return sb.toString();
  }
%}

OCTET   = [0-9]{1,3}
IPV4    = {OCTET} ("." {OCTET}){3}
CIDR    = {IPV4} "/" [0-9]{1,2}
NUMBER  = [0-9]+
IDENT   = [a-zA-Z_][a-zA-Z0-9_]*
STRING  = \" ( [^\"\\\r\n] | \\ [^\r\n] )* \"

%%

"alert" | "log" | "block"  { return symbol(RulesSym.ACTION, yytext()); }
"any"                      { return symbol(RulesSym.ANY); }
"contains"                 { return symbol(RulesSym.CONTAINS); }
"nocase"                   { return symbol(RulesSym.NOCASE); }
"->"                       { return symbol(RulesSym.ARROW); }
"("                        { return symbol(RulesSym.LPAREN); }
")"                        { return symbol(RulesSym.RPAREN); }
":"                        { return symbol(RulesSym.COLON); }
";"                        { return symbol(RulesSym.SEMI); }

{CIDR}    { return symbol(RulesSym.CIDR, yytext()); }
{IPV4}    { return symbol(RulesSym.IPV4, yytext()); }
{NUMBER}  { long v;
            try { v = Long.parseLong(yytext()); } catch (NumberFormatException e) { v = Long.MAX_VALUE; }
            return symbol(RulesSym.NUMBER, v); }
{STRING}  { return symbol(RulesSym.STRING, unescape(yytext())); }
{IDENT}   { return symbol(RulesSym.IDENT, yytext()); }

"#" [^\r\n]*   { /* comment */ }
[ \t\r\n\f]+   { }

\"         { errors.add(new Diagnostic(yyline + 1, yycolumn + 1, "unterminated string")); }
[^]        { errors.add(new Diagnostic(yyline + 1, yycolumn + 1, "illegal character '" + yytext() + "'")); }
