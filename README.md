# WAF-Lite

[![CI](https://github.com/thunderfruit/waf-lite-dsl/actions/workflows/ci.yml/badge.svg)](https://github.com/thunderfruit/waf-lite-dsl/actions/workflows/ci.yml)

[Español](README.es.md)

A small web application firewall and log analyzer with its own rule language, built as a compiler pipeline in Java with JFlex (lexers) and JavaCUP (LALR parsers). For each HTTP request it decides whether it looks like an attack and explains why.

![Local web interface](docs/img/web.png)

**Status:** v1.0, a course project (Formal Languages and Automata). It analyzes logs and requests offline and in batches; `BLOCK` is a label in the report, it does not stop traffic. Interface and manual are in Spanish.

## Screenshots

**Verdict for each request in a log**

![Verdict for each request in a log](docs/img/analysis.png)

**One request, stage by stage**

![One request, stage by stage](docs/img/event.png)

**Rule editor and validation**

![Rule editor and validation](docs/img/rules.png)

## Features

- Analyzes access logs (combined and common formats) and raw HTTP requests, including POST parameters.
- A Snort-like rule language with errors reported by line and column, and 27 default rules (SQLi, XSS, path traversal, scanners, CRLF, SSI, sensitive files).
- Grammar-based SQL injection check: an input is an attack if it changes the syntactic structure of the query (Su and Wassermann, 2006).
- Repeated URL decoding (up to 3 passes), so double-encoded payloads are seen.
- Learns free-text fields, routes and parameter values from clean traffic.
- Local web interface that walks through each request stage by stage.
- Evaluation mode (TPR, FPR, precision, F1) with libinjection and ModSecurity + OWASP CRS baselines.

## Architecture

```
text -> tokens -> AST -> semantic check -> detection engine -> alerts and report
```

| Path | Contents |
|---|---|
| `spec/` | Lexer and grammar sources (the only files to edit for parsing changes) |
| `src/main/java/waflite/` | `lexer`, `parser`, `ast`, `semantic`, `engine`, `sql`, `report`, `eval`, `web` |
| `data/` | Rule sets and small samples |
| `scripts/` | Web server launcher, evaluation, packaging and baselines |
| `ui/` | The web interface, one HTML file without libraries |

## Getting started

Requires JDK 17 or newer; Maven is not needed.

```bash
git clone https://github.com/thunderfruit/waf-lite-dsl.git && cd waf-lite-dsl
./mvnw -q package -DskipTests
java -cp "target/classes:lib/java_cup-runtime.jar" waflite.Main --rules data/rules/default.rules --log data/samples/access-attacks.log
scripts/serve.sh      # web interface on http://127.0.0.1:8787/
```

## Usage

```
waflite.Main --rules FILE (--log ACCESS_LOG | --raw REQUESTS) [--alert N] [--block N] [--fingerprint] [--learn NORMAL_TRAFFIC]
waflite.Main --eval --rules FILE --benign REQUESTS --attacks REQUESTS [--labels FILE] [--out CSV]
waflite.Main --serve [--port N]
```

A rule adds points to a request; a total from 3 is `ALERT` and from 10 is `BLOCK` (both configurable):

```
alert http any -> any (msg:"SQLi"; uri contains "union select" nocase; score:5; id:1001;)
```

## Testing

`./mvnw verify` runs the unit and integration tests and fails if line coverage of the lexer, parser and semantic packages drops below 70%. CUP conflicts break the build. CI runs on JDK 17 and 21.

## Evaluation and limitations

The manual reports 95.3% detection on CSIC 2010. Read it with care: it is a closed-world dataset from one simulated shop, and several thresholds were chosen after seeing it. On a real log from another application the learned profile still flagged 9.1% of traffic. The datasets are not included (see `data/datasets/README.md`).

Also out of scope: TLS, IPv6, JSON and multipart bodies, and SQL beyond a MySQL-like subset. The web interface has no authentication and listens only on `127.0.0.1`.

## Documentation

[MANUAL.md](MANUAL.md) (Spanish) covers every option, the rule language, the web API and troubleshooting.

## License

[MIT](LICENSE). Libraries in `lib/` keep their own licenses.
