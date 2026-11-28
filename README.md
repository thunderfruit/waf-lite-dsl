# WAF-Lite

[Español](README.es.md)

A small web application firewall and log analyzer with its own rule language, built as a compiler pipeline in Java with JFlex (lexers) and JavaCUP (LALR parsers).

```
text -> tokens -> AST -> semantic check -> detection engine -> alerts and report
```

![Local web interface](docs/img/web.png)

**Status:** v1.0, a course project (Formal Languages and Automata). It analyzes logs and requests offline; it is not a production firewall. Interface, rules documentation and manual are in Spanish.

## Why it is interesting

- Rules are parsed with a real grammar, not regular expressions glued together.
- SQL injection is detected with an augmented SQL grammar: an input is an attack if it changes the syntactic structure of the query (Su and Wassermann, 2006).
- It can learn free-text fields, routes and values from normal traffic.

## Quick start

Requires JDK 17 or newer; Maven is not needed.

```bash
./mvnw -q package -DskipTests
java -cp "target/classes:lib/java_cup-runtime.jar" waflite.Main --rules data/rules/default.rules --log data/samples/access-attacks.log
scripts/serve.sh      # local web interface on http://127.0.0.1:8787/
```

Example rule:

```
alert http any -> any (msg:"SQLi"; uri contains "union select" nocase; score:5;)
```

Run the tests with `./mvnw verify`. Full manual (Spanish): [MANUAL.md](MANUAL.md).

## License

[MIT](LICENSE). Libraries in `lib/` keep their own licenses.
