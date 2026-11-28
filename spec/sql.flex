/*
 * sql.flex - lexer for the SQL subset, MySQL style (RF-08).
 *
 * Keywords are case-insensitive. Comments (-- , #, block comments) are skipped, as MySQL treats them as white
 * space; this is what lets the injection check see through comment-based obfuscation (experiment E4).
 * Every token carries its character offsets (left = start, right = end, exclusive) so the injection check can
 * tell whether a user value stayed inside a single token.
 */
package waflite.sql;

import java_cup.runtime.Symbol;

%%

%class SqlLexer
%public
%unicode
%cupsym SqlSym
%cup
%char
%caseless

%{
  /** Set when the text has an unterminated string/comment or an illegal character. */
  public String lexicalError = null;

  private Symbol tok(int type) {
    return new Symbol(type, (int) yychar, (int) yychar + yylength(), yytext());
  }
%}

DIGIT   = [0-9]
NUMBER  = {DIGIT}+ ("." {DIGIT}+)? | "0x" [0-9a-f]+
IDENT   = [a-zA-Z_à-ÿÀ-ß][a-zA-Z0-9_$à-ÿÀ-ß]*  /* explicit A-Z: %caseless does not cover these ranges (SLEEP, FOO) */
QIDENT  = "`" [^`\r\n]+ "`"
SQSTR   = "'" ( [^'\\] | "''" | "\\" [^] )* "'"
DQSTR   = "\"" ( [^\"\\] | "\"\"" | "\\" [^] )* "\""
LINEC   = ("-- " | "--\t" | "#") [^\r\n]*
BLOCKC  = "/*" ~"*/"
SPACE   = [ \t\r\n\f]+

%%

"select"    { return tok(SqlSym.SELECT); }
"insert"    { return tok(SqlSym.INSERT); }
"into"      { return tok(SqlSym.INTO); }
"values"    { return tok(SqlSym.VALUES); }
"update"    { return tok(SqlSym.UPDATE); }
"set"       { return tok(SqlSym.SET); }
"delete"    { return tok(SqlSym.DELETE); }
"drop"      { return tok(SqlSym.DROP); }
"table"     { return tok(SqlSym.TABLE); }
"from"      { return tok(SqlSym.FROM); }
"where"     { return tok(SqlSym.WHERE); }
"union"     { return tok(SqlSym.UNION); }
"all"       { return tok(SqlSym.ALL); }
"order"     { return tok(SqlSym.ORDER); }
"by"        { return tok(SqlSym.BY); }
"limit"     { return tok(SqlSym.LIMIT); }
"and"       { return tok(SqlSym.AND); }
"or"        { return tok(SqlSym.OR); }
"not"       { return tok(SqlSym.NOT); }
"like"      { return tok(SqlSym.LIKE); }
"in"        { return tok(SqlSym.IN); }
"is"        { return tok(SqlSym.IS); }
"null"      { return tok(SqlSym.NULL); }

"="         { return tok(SqlSym.EQ); }
"<>" | "!=" { return tok(SqlSym.NE); }
"<="        { return tok(SqlSym.LE); }
">="        { return tok(SqlSym.GE); }
"<"         { return tok(SqlSym.LT); }
">"         { return tok(SqlSym.GT); }
"+"         { return tok(SqlSym.PLUS); }
"-"         { return tok(SqlSym.MINUS); }
"*"         { return tok(SqlSym.STAR); }
"/"         { return tok(SqlSym.SLASH); }
"("         { return tok(SqlSym.LPAREN); }
")"         { return tok(SqlSym.RPAREN); }
","         { return tok(SqlSym.COMMA); }
";"         { return tok(SqlSym.SEMI); }
"."         { return tok(SqlSym.DOT); }

{NUMBER}    { return tok(SqlSym.NUMBER); }
{SQSTR} | {DQSTR}  { return tok(SqlSym.STRING); }
{IDENT} | {QIDENT} { return tok(SqlSym.IDENT); }

"--" / [\r\n] { }
{LINEC}     { /* comment: skipped */ }
{BLOCKC}    { /* comment: skipped */ }
{SPACE}     { }

[^]         { lexicalError = "illegal or unterminated token '" + yytext() + "' at offset " + yychar;
              return tok(SqlSym.error); }
