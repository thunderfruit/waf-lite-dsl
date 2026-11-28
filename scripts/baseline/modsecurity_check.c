/* Baseline (b) helper: runs raw requests through libmodsecurity with the OWASP CRS and prints 1 when the
 * request is blocked (an intervention), 0 otherwise.
 * stdin: one request per line, four hex fields separated by spaces: method, uri (path and query),
 * headers ("Name: value" lines) and body. Hex avoids problems with newlines inside payloads.
 * Usage: modsecurity_check <modsecurity.conf>
 * Build: cc -O2 modsecurity_check.c -lmodsecurity -o modsecurity_check
 * The inputs are inert text; nothing is executed or sent anywhere (no server, no network). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <modsecurity/modsecurity.h>
#include <modsecurity/transaction.h>
#include <modsecurity/rules_set.h>
#include <modsecurity/intervention.h>

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return 0;
}

/* Decodes the next hex field of *p into a new NUL-terminated buffer; returns its length. */
static size_t field(char **p, unsigned char **out) {
    char *s = *p;
    size_t n = strcspn(s, " \r\n"), len = n / 2;
    unsigned char *b = malloc(len + 1);
    for (size_t i = 0; i < len; i++) b[i] = (unsigned char)(hexval(s[2 * i]) * 16 + hexval(s[2 * i + 1]));
    b[len] = 0;
    *out = b;
    *p = s + n + (s[n] == ' ' ? 1 : 0);
    return len;
}

/* Rule matches go to stderr only with MSC_LOG=1 (to see which CRS rules fire). */
static void quiet(void *data, const void *message) {
    (void)data;
    if (getenv("MSC_LOG") && message) fprintf(stderr, "%s\n", (const char *)message);
}

int main(int argc, char **argv) {
    if (argc != 2) { fprintf(stderr, "usage: %s modsecurity.conf\n", argv[0]); return 2; }
    ModSecurity *ms = msc_init();
    msc_set_connector_info(ms, "waf-lite baseline");
    msc_set_log_cb(ms, quiet);
    RulesSet *rules = msc_create_rules_set();
    const char *err = NULL;
    if (msc_rules_add_file(rules, argv[1], &err) < 0) {
        fprintf(stderr, "rules error: %s\n", err ? err : "?");
        return 1;
    }
    static char line[1 << 22];
    while (fgets(line, sizeof line, stdin)) {
        char *p = line;
        unsigned char *method, *uri, *headers, *body;
        field(&p, &method);
        field(&p, &uri);
        field(&p, &headers);
        size_t blen = field(&p, &body);
        Transaction *t = msc_new_transaction(ms, rules, NULL);
        msc_process_connection(t, "127.0.0.1", 40000, "127.0.0.1", 80);
        msc_process_uri(t, (const char *)uri, (const char *)method, "1.1");
        for (char *h = strtok((char *)headers, "\n"); h; h = strtok(NULL, "\n")) {
            char *colon = strchr(h, ':');
            if (!colon) continue;
            *colon = 0;
            char *v = colon + 1;
            while (*v == ' ') v++;
            v[strcspn(v, "\r")] = 0;
            msc_add_request_header(t, (const unsigned char *)h, (const unsigned char *)v);
        }
        msc_process_request_headers(t);
        if (blen > 0) msc_append_request_body(t, body, blen);
        msc_process_request_body(t);
        ModSecurityIntervention it = {0};
        it.status = 200;
        int hit = msc_intervention(t, &it) && it.disruptive;
        puts(hit ? "1" : "0");
        msc_process_logging(t);
        msc_transaction_cleanup(t);
        free(method); free(uri); free(headers); free(body);
    }
    msc_rules_cleanup(rules);
    msc_cleanup(ms);
    return 0;
}
