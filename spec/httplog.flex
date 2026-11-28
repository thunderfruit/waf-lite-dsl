/*
 * httplog.flex - lexer for HTTP access logs, Apache/Nginx combined (and common) format (RF-05).
 *
 * Example line (combined format):
 *   127.0.0.1 - - [10/Oct/2026:13:55:36 -0300] "GET /index.php?id=1 HTTP/1.1" 200 2326 "-" "Mozilla/5.0"
 *
 * Token types: IP, IDENT, USER, DATE, METHOD, URI, VERSION, STATUS, SIZE, REFERER, AGENT, EOL, ERROR, EOF.
 * Lexical states: YYINITIAL (host, ident, user), DATE ([...]), AFTER_DATE, REQUEST ("..."), TAIL (status, size),
 * QUOTED (referer, user agent) and SKIP (rest of a malformed line). A malformed line yields one ERROR token and
 * then EOL, so the reader can report it and continue (UT-LEX-102).
 */
package waflite.lexer;

%%

%class HttpLogLexer
%public
%unicode
%type Token
%line
%column

%{
  private int stage = 0;        // YYINITIAL: 0 host, 1 ident, 2 user, 3 expecting '['
  private int requestStage = 0; // REQUEST: 0 method, 1 uri, 2 version
  private boolean emptyRequest = false; // the request field is a lone "-" (Apache writes it for timeouts, status 408)
  private int tailStage = 0;    // TAIL: 0 status, 1 size
  private int quoted = 0;       // number of quoted fields opened after the request (1 referer, 2 user agent)
  private boolean gotText = false;
  private int tokens = 0;

  private Token tok(String type) {
    tokens++;
    return new Token(type, yytext(), yyline + 1, yycolumn + 1);
  }

  private Token error() {
    yybegin(SKIP);
    return tok("ERROR");
  }

  private Token eol() {
    stage = 0; requestStage = 0; emptyRequest = false; tailStage = 0; quoted = 0; gotText = false; tokens = 0;
    yybegin(YYINITIAL);
    return new Token("EOL", "", yyline + 1, yycolumn + 1);
  }
%}

NL = \r?\n

%state DATE AFTER_DATE REQUEST TAIL QUOTED SKIP

%%

<YYINITIAL> {
  [^ \t\r\n\[\]\"]+   { if (stage < 3) { return tok(new String[] {"IP", "IDENT", "USER"}[stage++]); } return error(); }
  [ \t]+              { }
  "["                 { if (stage == 3) { yybegin(DATE); tokens++; } else { return error(); } }
  {NL}                { return eol(); }
}

<DATE> {
  [^\]\r\n]+          { return tok("DATE"); }
  "]"                 { yybegin(AFTER_DATE); }
}

<AFTER_DATE> {
  [ \t]+              { }
  \"                  { yybegin(REQUEST); }
}

<REQUEST> {
  ([^ \"\\\r\n] | \\ [^\r\n])+  {
        if (requestStage == 0) { requestStage++; emptyRequest = yytext().equals("-"); return tok("METHOD"); }
        if (requestStage == 1) { requestStage++; return tok("URI"); }
        if (requestStage == 2) { requestStage++; return tok("VERSION"); }
        return error(); }
  [ ]+                { }
  \"                  { if (requestStage >= 2 || (requestStage == 1 && emptyRequest)) { yybegin(TAIL); } else { return error(); } }
}

<TAIL> {
  [0-9]+ | "-"        { if (tailStage == 0) { tailStage++; return tok("STATUS"); }
                        if (tailStage == 1) { tailStage++; return tok("SIZE"); }
                        return error(); }
  [ \t]+              { }
  \"                  { if (tailStage == 2 && quoted < 2) { quoted++; gotText = false; yybegin(QUOTED); } else { return error(); } }
  {NL}                { return eol(); }
}

<QUOTED> {
  ([^\"\\\r\n] | \\ [^\r\n])+  { gotText = true; return tok(quoted == 1 ? "REFERER" : "AGENT"); }
  \"                  { yybegin(TAIL);
                        if (!gotText) { return tok(quoted == 1 ? "REFERER" : "AGENT"); } }
}

<SKIP> {
  [^\r\n]+            { }
  {NL}                { return eol(); }
}

<DATE, AFTER_DATE, REQUEST, QUOTED> {NL} { return error(); }
[^]                   { return error(); }

<<EOF>>               { if (tokens > 0) { Token t = eol(); tokens = 0; return t; } return new Token("EOF", "", yyline + 1, yycolumn + 1); }
