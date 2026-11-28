# WAF-Lite

[English](README.md)

![Interfaz web local](docs/img/web.png)

Firewall de aplicaciones web (WAF) pequeño y analizador de logs, con su propio lenguaje de reglas, construido como un
pipeline de compilador en Java con **JFlex** (lexers) y **JavaCUP** (parsers LALR).

```
texto -> tokens -> AST -> chequeo semántico -> motor de detección -> alertas y reporte
```

Manual completo (para qué sirve cada parte, opciones, reglas, interfaz, scripts y solución de problemas): [MANUAL.md](MANUAL.md).

Ejemplo de regla:

```
alert http any -> any (msg:"SQLi"; uri contains "union select" nocase; score:5;)
```

Además, detecta inyección SQL con una gramática aumentada: una entrada es un ataque si cambia la estructura
sintáctica de la consulta (Su y Wassermann, 2006).

> Estado: **v1.0**. Lexers (reglas, logs, peticiones crudas, SQL), parsers LALR, AST, chequeo semántico,
> motor con puntaje, verificación SQL por gramática, aprendizaje del tráfico normal, reporte, ejecutor de evaluación
> con baselines (libinjection y ModSecurity + CRS) e interfaz web local. Evaluado con CSIC 2010.

## Capturas

**Veredicto de cada petición de un log**

![Veredicto de cada petición de un log](docs/img/analysis.png)

**Una petición, etapa por etapa**

![Una petición, etapa por etapa](docs/img/event.png)

**Editor y validación de reglas**

![Editor y validación de reglas](docs/img/rules.png)

## Uso

```bash
./mvnw -q package -DskipTests
CP="target/classes:lib/java_cup-runtime.jar"

# Analizar un log de acceso o un archivo de peticiones crudas
java -cp "$CP" waflite.Main --rules data/rules/default.rules --log data/samples/access-attacks.log
java -cp "$CP" waflite.Main --rules data/rules/default.rules --raw data/samples/requests-raw.txt [--alert 3] [--block 10] [--fingerprint]

# Evaluar (E1) con el corpus sintético; escribe results/e1.csv
scripts/run-eval.sh

# Rendimiento (E3)
java -cp "$CP" waflite.Main --bench 1000000 --rules data/rules/default.rules

# Interfaz web local (solo 127.0.0.1, sin autenticación): http://127.0.0.1:8787/
scripts/serve.sh [puerto]            # compila, arranca y abre el navegador (NO_BROWSER=1 para no abrirlo)
java -cp "$CP" waflite.Main --serve [--port 8787]

# Archivos de entrega: dist/waf-lite-source-<ref>.zip (solo archivos versionados) y el jar
scripts/package.sh [ref]
java -jar target/waf-lite-1.0.0.jar --rules data/samples/sample.rules --log data/samples/access-attacks.log   # desde la carpeta del proyecto
```

`--eval` compara cuatro detectores sobre un conjunto etiquetado y `--learn` aprende campos y valores del tráfico normal
(ver `scripts/run-eval.sh`). La interfaz web lee `data/`, `results/` y `ui/index.html` desde la carpeta del proyecto.

Veredicto: puntaje < 3 `LOG`, de 3 a 9 `ALERT`, desde 10 `BLOCK` (umbrales configurables). Una regla `log` solo
registra, una `block` fuerza `BLOCK`. Un valor que no se puede analizar como SQL (por ejemplo `O'Brien`) es
`SUSPICIOUS` y suma la mitad del puntaje de la regla `sqlcheck`.

## Requisitos

- JDK 17 o superior (el código compila con `release 17`; la CI prueba con JDK 17 y 21).
- No hace falta instalar Maven: se usa el wrapper `./mvnw`.

## Comandos

```bash
./mvnw verify              # compila, prueba y mide cobertura (usa el codigo ya generado)
./mvnw test                # solo pruebas unitarias
./generar.sh              # regenera lexers y parsers desde spec/ (necesita jflex y cup; falla si CUP ve conflictos)
```

- El código generado (lexers y parsers) sí se versiona en `src/main/java`; tras editar `spec/` corre `./generar.sh`, `./mvnw verify` y `scripts/check-generated.sh` (falla si lo versionado no coincide con `spec/` o si CUP ve un conflicto).
- La compilación **falla** si CUP encuentra conflictos shift/reduce o reduce/reduce.
- Reporte de cobertura: `target/site/jacoco/index.html`.

## Estructura

```
spec/                 rules.flex, httplog.flex, rawhttp.flex, sql.flex, rules.cup, sql.cup (editar aqui)
src/main/java/waflite lexer, parser, ast, semantic, engine, sql, report, eval, web
src/test/java/        pruebas con IDs (UT-*, IT-*) en `@DisplayName`; golden en src/test/resources/golden/
ui/                   index.html de la interfaz web
data/rules/           default.rules, el conjunto de reglas del experimento E1
data/samples/         reglas, logs y peticiones crudas de ejemplo (los ataques son texto inerte)
data/samples/eval/    corpus sintético etiquetado (scripts/gen-synthetic-corpus.py), NO es CSIC 2010
data/datasets/        datasets locales (no se versionan)
scripts/              run-eval.sh (evaluación), train-size.sh, label-csic.py, gen-synthetic-corpus.py,
                      check-generated.sh y baseline/ (libinjection y ModSecurity + CRS)
.github/workflows/    CI (JDK 17 y 21)
```

## Autor

thunderfruit. Nació como proyecto del curso de Lenguajes Formales y Autómatas.

## Seguridad

Las cadenas de ataque del repositorio son **datos de prueba inertes**. Nunca se ejecutan. Cualquier aplicación
vulnerable (por ejemplo DVWA) se usa solo en una VM aislada, nunca en una red compartida.

## Licencia

[MIT](LICENSE). Las librerías de `lib/` conservan sus propias licencias.
