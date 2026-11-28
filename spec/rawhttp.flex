/*
 * rawhttp.flex - lexer for raw HTTP requests, the CSIC 2010 format (RF-05b).
 *
 *   POST http://localhost:8080/shop/login.jsp HTTP/1.1
 *   Content-Type: application/x-www-form-urlencoded
 *   Content-Length: 27
 *
 *   login=user&pwd=secret
 *
 * Token types: REQUEST_LINE, HEADER_NAME, HEADER_VALUE, BODY, END (one request finished), ERROR, EOF.
 * States: YYINITIAL (between requests), HEADERS, BODY (after a blank line when Content-Length > 0) and SKIP
 * (rest of a malformed request, up to the next blank line). The body is read as one line, which is how the
 * dataset stores form posts.
 */
package waflite.lexer;

%%

%class RawHttpLexer
%public
%unicode
%type Token
%line
%column

%{
  private long contentLength = 0;
  private boolean afterNewline = false; // the last thing read was a line terminator
  private boolean open = false;
  private String lastName = "";
  private boolean contentLengthName() { return lastName.equals("content-length"); }         // a request has started and not yet ended

  private Token tok(String type) {
    open = true;
    return new Token(type, yytext(), yyline + 1, yycolumn + 1);
  }

  private Token end() {
    contentLength = 0; lastName = ""; afterNewline = false; open = false;
    yybegin(YYINITIAL);
    return new Token("END", "", yyline + 1, yycolumn + 1);
  }

  private Token error() {
    afterNewline = false;
    yybegin(SKIP);
    return tok("ERROR");
  }
%}

NL     = \r?\n
METHOD = [A-Z]+
TARGET = [^ \t\r\n]+

%state HEADERS HCOLON HVALUE BODY SKIP

%%

<YYINITIAL> {
  {NL}                                       { }
  {METHOD} " " {TARGET} (" HTTP/" [0-9.]+)?  { afterNewline = false; yybegin(HEADERS); return tok("REQUEST_LINE"); }
}

<HEADERS> {
  [^:\r\n]+   { afterNewline = false; lastName = yytext().trim().toLowerCase(); yybegin(HCOLON); return tok("HEADER_NAME"); }
  {NL}         { if (afterNewline) {
                   afterNewline = false;
                   if (contentLength > 0) { yybegin(BODY); } else { return end(); }
                 } else { afterNewline = true; } }
}

<HCOLON> {
  ":" [ \t]*   { yybegin(HVALUE); }
}

<HVALUE> {
  [^\r\n]+    { if (yytext() != null && contentLengthName()) {
                  try { contentLength = Long.parseLong(yytext().trim()); } catch (NumberFormatException e) { return error(); }
                }
                return tok("HEADER_VALUE"); }
  {NL}         { afterNewline = true; yybegin(HEADERS); }
}

<BODY> {
  [^\r\n]+    { return tok("BODY"); }
  {NL}         { return end(); }
}

<SKIP> {
  [^\r\n]+    { afterNewline = false; }
  {NL}         { if (afterNewline) { return end(); } afterNewline = true; }
}

[^]            { return error(); }

<<EOF>>        { if (open) { return end(); } return new Token("EOF", "", yyline + 1, yycolumn + 1); }
