/* Baseline (b) helper: reads one hex-encoded input per line on stdin and prints 1 when libinjection
 * flags it as SQLi or XSS, 0 otherwise. Hex avoids problems with newlines inside decoded payloads.
 * Build: cc -O2 -I<libinjection>/src libinjection_check.c <libinjection>/src/libinjection_{sqli,xss,html5}.c -o libinjection_check
 * The inputs are inert text; nothing is executed or sent anywhere. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "libinjection.h"
#include "libinjection_sqli.h"

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

int main(void) {
    static char line[1 << 20];
    static char buf[1 << 19];
    char fp[8];
    while (fgets(line, sizeof line, stdin)) {
        size_t n = strcspn(line, "\r\n"), len = 0;
        for (size_t i = 0; i + 1 < n; i += 2) {
            buf[len++] = (char)(hexval(line[i]) * 16 + hexval(line[i + 1]));
        }
        int hit = libinjection_sqli(buf, len, fp) == LIBINJECTION_RESULT_TRUE
               || libinjection_xss(buf, len) == LIBINJECTION_RESULT_TRUE;
        puts(hit ? "1" : "0");
    }
    return 0;
}
